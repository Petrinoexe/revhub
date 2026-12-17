package balancing_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"revhub/internal/balancing"
	"revhub/internal/gen"
	"revhub/internal/model"
	"revhub/internal/sub"
	"revhub/internal/xrayroute"
)

// These opt-in, rootless tests keep all real sockets on loopback. The logical
// HTTP destination is an assigned non-loopback IP of THIS host because Xray's
// userspace stack rejects loopback packet destinations; no Internet is used.
// Entry/exits use gen.XrayConfig, not hand-authored server routing. Client WG
// explicitly selects Xray 26.11.9's userspace TCP/IP stack.
func TestE2EXrayLegacyFirstBalancerActivation(t *testing.T) {
	if os.Getenv("REVHUB_XRAY_E2E") != "1" {
		t.Skip("set REVHUB_XRAY_E2E=1 to run real local Xray relay/activation")
	}
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Fatal(err)
	}
	version, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(version), "Xray 26.11.9 ") {
		t.Fatalf("this integration test targets Xray 26.11.9, got %s", version)
	}
	fixture := newRelayFixtureMode(t, bin, true)
	entryPID, clientPID := fixture.entry.cmd.Process.Pid, fixture.client.cmd.Process.Pid
	path := filepath.Join(fixture.dir, "entry.json")
	legacy, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var oldConfig map[string]any
	if err := json.Unmarshal(legacy, &oldConfig); err != nil {
		t.Fatal(err)
	}
	if fixture.st.BalancerStates != nil || fixture.st.ActiveBalancer("pool") || len(gen.BalancerProbes(fixture.st, "entry")) != 0 {
		t.Fatal("legacy fixture already activated the pool")
	}
	if fixture.st.Routes[0].Outbound != fixture.st.Tunnels[0].Tag() {
		t.Fatal("legacy route must use the actual physical tunnel tag")
	}
	// 7502f5a/internal/gen/xray.go has no ruleTag, including its API rule.
	// Do not manufacture tags in the fixture to satisfy Engine preflight.
	oldRules := oldConfig["routing"].(map[string]any)["rules"].([]any)
	for _, raw := range oldRules {
		if _, tagged := raw.(map[string]any)["ruleTag"]; tagged {
			t.Fatal("legacy generated rule unexpectedly tagged")
		}
	}
	for _, raw := range oldConfig["inbounds"].([]any) {
		if strings.HasPrefix(raw.(map[string]any)["tag"].(string), gen.BalancerProbePrefix) {
			t.Fatal("legacy entry already contains a service probe")
		}
	}
	for tag, port := range fixture.remap["entry"] {
		if !strings.HasPrefix(tag, gen.BalancerProbePrefix) {
			continue
		}
		conn, err := net.DialTimeout("tcp", relayAddr(port), 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("future probe %s is already listening in legacy mode", tag)
		}
	}
	t.Logf("legacy entry: %d untagged rules, no service probes, nil BalancerStates", len(oldRules))
	before := fixture.invariants(t, true)
	paths := []string{"c1-vless", "c1-wg", "c2-vless", "c2-wg"}
	for _, clientPath := range paths {
		fixture.requirePath(t, clientPath, "A", true)
	}

	// Exactly the user action under test: select the virtual route target and
	// normalize. No credential regeneration, manual rule tagging or restart.
	fixture.st.Routes[0].Outbound = fixture.st.Balancers[0].Tag()
	fixture.st.Normalize()
	if err := fixture.st.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(fixture.st.BalancerStates) != 1 || !reflect.DeepEqual(fixture.st.BalancerStates[0].Assignments, map[string]string{"c1": "tunnelA", "c2": "tunnelB"}) || len(fixture.st.BalancerStates[0].Overrides) != 0 {
		t.Fatal("first activation did not create balanced sticky homes without overrides")
	}
	if !bytes.Equal(before, fixture.invariants(t, true)) {
		t.Fatal("normalizing first activation changed existing credentials/subscriptions")
	}
	candidate, err := fixture.render("entry")
	if err != nil {
		t.Fatal(err)
	}
	var newConfig map[string]any
	if err := json.Unmarshal(candidate, &newConfig); err != nil {
		t.Fatal(err)
	}
	probes := 0
	for _, raw := range newConfig["inbounds"].([]any) {
		in := raw.(map[string]any)
		tag := in["tag"].(string)
		if strings.HasPrefix(tag, gen.BalancerProbePrefix) {
			probes++
			if int(in["port"].(float64)) != fixture.remap["entry"][tag] {
				t.Fatal("activation changed preallocated probe port remap")
			}
		}
	}
	if probes != 3 {
		t.Fatalf("first activation should add three probes, got %d", probes)
	}
	for _, raw := range newConfig["routing"].(map[string]any)["rules"].([]any) {
		if tag, _ := raw.(map[string]any)["ruleTag"].(string); tag == "" {
			t.Fatal("active generated routing rule has no stable tag")
		}
	}
	engine := xrayroute.Engine{CLI: xrayroute.XrayCLI{Binary: bin}}
	change, err := engine.Apply(path, candidate)
	if err != nil {
		t.Fatalf("LEGACY FIRST ACTIVATION BLOCKED by real Engine.Apply (no fixture tags/bypass): %v", err)
	}
	if change != xrayroute.RoutingOnly {
		t.Fatalf("first activation change=%v, want routing-only", change)
	}
	for _, clientPath := range paths {
		want := "A"
		if strings.HasPrefix(clientPath, "c2-") {
			want = "B"
		}
		fixture.requirePath(t, clientPath, want, false)
	}
	fixture.entry.requireAlive(t, entryPID)
	fixture.client.requireAlive(t, clientPID)
	if !bytes.Equal(before, fixture.invariants(t, true)) {
		t.Fatal("first activation changed UUID/WG keys, SubToken, subscriptions or client JSON")
	}
	if disk, err := os.ReadFile(path); err != nil || !bytes.Equal(disk, candidate) {
		t.Fatalf("activated candidate not persisted: %v", err)
	}
	for _, probe := range gen.BalancerProbes(fixture.st, "entry") {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := balancing.LocalProbe(ctx, "entry", fixture.remap["entry"][probe.Tag], fixture.st.Balancers[0].ProbeURLs[0])
		cancel()
		if err != nil {
			t.Fatalf("new live probe %s: %v", probe.TunnelID, err)
		}
	}
	t.Logf("first activation added three live probes and tagged rules; entry PID %d/client PID %d and credentials/subscriptions unchanged", entryPID, clientPID)
}

func TestE2EXrayStickyVLESSAndUserspaceWireGuardFailover(t *testing.T) {
	if os.Getenv("REVHUB_XRAY_E2E") != "1" {
		t.Skip("set REVHUB_XRAY_E2E=1 to run real local Xray relay/failover")
	}
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Fatal("real xray is required: ", err)
	}
	version, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(version), "Xray 26.11.9 ") {
		t.Fatalf("this integration test targets Xray 26.11.9, got %s", version)
	}
	t.Log(strings.SplitN(string(version), "\n", 2)[0])
	fixture := newRelayFixture(t, bin)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	backend := &relayBackend{fixture: fixture, engine: xrayroute.Engine{CLI: xrayroute.XrayCLI{Binary: bin}}}
	controller := balancing.New(backend, balancing.LocalProbe)
	controller.Timeout = 1200 * time.Millisecond
	controller.Threshold = 3
	if err := controller.CheckPool(ctx, "pool"); err != nil {
		t.Fatalf("initial real API/probe check: %v", err)
	}
	requireRelayHealth(t, controller, "healthy")
	before := fixture.invariants(t)
	paths := []string{"c1-vless", "c1-wg", "c2-vless", "c2-wg"}
	for _, path := range paths {
		want := "A"
		if strings.HasPrefix(path, "c2-") {
			want = "B"
		}
		fixture.requirePath(t, path, want, true)
	}

	// Keep an actual B response open throughout A's failure and hot reload.
	streamClient := fixture.httpClient("c2-vless", 40*time.Second)
	response, err := streamClient.Get(fixture.target + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	reader := bufio.NewReader(response.Body)
	prefix, err := reader.ReadString('\n')
	if err != nil || prefix != "B:begin\n" {
		t.Fatalf("B stream did not start: %q, %v", prefix, err)
	}

	entryPID := fixture.entry.cmd.Process.Pid
	clientPID := fixture.client.cmd.Process.Pid
	fixture.exits["A"].stop(t)
	// The origin remains available: it is the real VLESS tunnel endpoint that died.
	direct, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: time.Second}).Get(fixture.origins["A"].URL + "/label")
	if err != nil {
		t.Fatal("fault accidentally killed the HTTP origin: ", err)
	}
	directBody, _ := io.ReadAll(direct.Body)
	_ = direct.Body.Close()
	if string(directBody) != "A" {
		t.Fatal("A origin is no longer alive")
	}
	for _, path := range []string{"c1-vless", "c1-wg"} {
		body, err := fixture.fetch(path, 2*time.Second)
		if err == nil {
			t.Fatalf("negative control: stopped exit A still served %s: %q", path, body)
		}
		t.Logf("RED observed before controller: %s fails after exit-A process stops: %v", path, err)
	}
	for _, path := range []string{"c2-vless", "c2-wg"} {
		fixture.requirePath(t, path, "B", false)
	}

	// Negative-control rerun deliberately leaves the failed home unrecovered;
	// the exact same HTTP assertions must then fail, not pass a mock/smoke path.
	if os.Getenv("REVHUB_XRAY_E2E_NO_FAILOVER") != "1" {
		for round := 1; round <= 3; round++ {
			if err := controller.CheckPool(ctx, "pool"); err != nil {
				t.Fatalf("real controller round %d: %v", round, err)
			}
			if round < 3 && len(fixture.st.BalancerStates[0].Overrides) != 0 {
				t.Fatal("failover before three failed checks")
			}
			if fixture.st.BalancerTarget("pool", "c2") != "tun:B" {
				t.Fatal("healthy B moved")
			}
			t.Logf("controller round %d: %+v", round, controller.Health("pool").Checks)
		}
		if !reflect.DeepEqual(fixture.st.BalancerStates[0].Overrides, map[string]string{"tunnelA": "tunnelR"}) {
			t.Fatalf("wrong failover overrides: %+v", fixture.st.BalancerStates[0].Overrides)
		}
		if len(backend.switches) != 1 || backend.switches[0] != (relaySwitch{"tunnelA", "tunnelA", "tunnelR"}) {
			t.Fatalf("unexpected CAS switches: %+v", backend.switches)
		}
		if len(backend.changes) != 2 || backend.changes[0] != xrayroute.Unchanged || backend.changes[1] != xrayroute.RoutingOnly {
			t.Fatalf("expected unchanged preflight then routing-only hot apply: %+v", backend.changes)
		}
	}
	for _, path := range paths {
		want := "R"
		if strings.HasPrefix(path, "c2-") {
			want = "B"
		}
		fixture.requirePath(t, path, want, false)
	}

	close(fixture.releaseStream)
	rest, err := io.ReadAll(reader)
	if err != nil || string(rest) != "B:end\n" {
		t.Fatalf("healthy B stream interrupted: %q, %v", rest, err)
	}
	t.Log("healthy B HTTP stream completed across A failure and live rule replacement")
	if after := fixture.invariants(t); !bytes.Equal(before, after) {
		t.Fatal("failover changed homes, UUID/WG keys, SubToken or subscription payloads")
	}
	if candidate, err := fixture.render("entry"); err != nil {
		t.Fatal(err)
	} else if disk, err := os.ReadFile(filepath.Join(fixture.dir, "entry.json")); err != nil || !bytes.Equal(candidate, disk) {
		t.Fatalf("live-verified generated candidate was not persisted: %v", err)
	}

	// Restore the actual VLESS endpoint using identical generated configuration
	// and port remaps. Healthy home must not pull accounts off healthy fallback.
	data, err := fixture.render("exitA")
	if err != nil {
		t.Fatal(err)
	}
	fixture.exits["A"] = startRelayXray(t, bin, fixture.write(t, "exitA-recovered.json", data), fixture.remap["exitA"]["api"])
	for round := 1; round <= 3; round++ {
		if err := controller.CheckPool(ctx, "pool"); err != nil {
			t.Fatalf("A recovery health round %d: %v", round, err)
		}
		requireRelayHealth(t, controller, "healthy")
		if fixture.st.BalancerTarget("pool", "c1") != "tun:R" || fixture.st.BalancerTarget("pool", "c2") != "tun:B" {
			t.Fatal("automatic return/reshuffle after home recovery")
		}
	}
	for _, path := range paths {
		want := "R"
		if strings.HasPrefix(path, "c2-") {
			want = "B"
		}
		fixture.requirePath(t, path, want, false)
	}
	if len(backend.switches) != 1 || len(backend.changes) != 2 {
		t.Fatal("healthy recovery caused an unrequested switch/hot apply")
	}
	t.Log("A/B/R health confirmed; c1 stays on R without auto-return; c2 stays on B")
	fixture.entry.requireAlive(t, entryPID)
	fixture.client.requireAlive(t, clientPID)
	if after := fixture.invariants(t); !bytes.Equal(before, after) {
		t.Fatal("assignments, credentials, or subscriptions changed")
	}
	t.Logf("entry PID %d and client PID %d unchanged; homes, UUIDs, WG keys/addresses, SubToken and sub.Payload are byte-identical", entryPID, clientPID)
}

type relaySwitch struct{ home, previous, next string }

// Test adapter implements only persistence/CAS glue. Health decisions, SOCKS
// probing, compilation, CLI validation, gRPC API mutation and read-back are all
// production code, with no fake probe results or fabricated API replies.
type relayBackend struct {
	mu       sync.Mutex
	fixture  *relayFixture
	engine   xrayroute.Engine
	switches []relaySwitch
	changes  []xrayroute.Change
}

func (b *relayBackend) Pools() []balancing.Pool {
	b.mu.Lock()
	defer b.mu.Unlock()
	var pools []balancing.Pool
	for _, pool := range b.fixture.st.Balancers {
		if !b.fixture.st.ActiveBalancer(pool.ID) {
			continue
		}
		ports := map[string]int{}
		for _, probe := range gen.BalancerProbes(b.fixture.st, pool.NodeID) {
			ports[probe.TunnelID] = b.fixture.remap[pool.NodeID][probe.Tag]
		}
		targets := map[string]string{}
		for _, home := range pool.PrimaryTunnelIDs {
			targets[home] = home
		}
		for _, runtime := range b.fixture.st.BalancerStates {
			if runtime.BalancerID == pool.ID {
				for home, target := range runtime.Overrides {
					targets[home] = target
				}
			}
		}
		pools = append(pools, balancing.Pool{ID: pool.ID, NodeID: pool.NodeID, Primaries: append([]string{}, pool.PrimaryTunnelIDs...), Fallback: pool.FallbackTunnelID, Ports: ports, Targets: targets, URLs: append([]string{}, pool.ProbeURLs...)})
	}
	return pools
}
func (b *relayBackend) Switch(pool balancing.Pool, home, previous, next string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.fixture.st.ActiveBalancer(pool.ID) {
		return false, nil
	}
	current := home
	for _, runtime := range b.fixture.st.BalancerStates {
		if runtime.BalancerID == pool.ID {
			if override, ok := runtime.Overrides[home]; ok {
				current = override
			}
		}
	}
	if current != previous {
		return false, nil
	}
	if err := b.fixture.st.SetBalancerTarget(pool.ID, home, next); err != nil {
		return false, err
	}
	if err := b.fixture.st.Validate(); err != nil {
		return false, err
	}
	b.switches = append(b.switches, relaySwitch{home, previous, next})
	return true, nil
}
func (b *relayBackend) Apply(node string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, err := b.fixture.render(node)
	if err != nil {
		return err
	}
	change, err := b.engine.Apply(filepath.Join(b.fixture.dir, node+".json"), data)
	if err == nil {
		b.changes = append(b.changes, change)
	}
	return err
}
func requireRelayHealth(t *testing.T, controller *balancing.Controller, want string) {
	t.Helper()
	health := controller.Health("pool")
	if len(health.Checks) != 3 || health.Reason != "" {
		t.Fatalf("incomplete/failed live health: %+v", health)
	}
	for _, check := range health.Checks {
		if check.State != want || !check.Alive {
			t.Fatalf("tunnel not confirmed %s through real HTTP probe: %+v", want, check)
		}
	}
}

type relayFixture struct {
	bin, dir, target string
	st               model.State
	remap            map[string]map[string]int
	origins          map[string]*httptest.Server
	exits            map[string]*relayXray
	entry, client    *relayXray
	socks            map[string]int
	releaseStream    chan struct{}
	ports            map[int]bool
}

func newRelayFixture(t *testing.T, bin string) *relayFixture {
	t.Helper()
	return newRelayFixtureMode(t, bin, false)
}

func newRelayFixtureMode(t *testing.T, bin string, legacy bool) *relayFixture {
	return newRelayFixtureInitial(t, bin, legacy, false)
}
func newRelayFixtureInitial(t *testing.T, bin string, legacy, oneClient bool) *relayFixture {
	t.Helper()
	f := &relayFixture{bin: bin, dir: t.TempDir(), remap: map[string]map[string]int{}, origins: map[string]*httptest.Server{}, exits: map[string]*relayXray{}, socks: map[string]int{}, releaseStream: make(chan struct{}), ports: map[int]bool{}}
	// Cleanup ordering stops Xray clients before shutting down origins. Cancel
	// blocked streams even when a test fails before the normal release point.

	for _, label := range []string{"A", "B", "R"} {
		label := label
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/stream" {
				_, _ = fmt.Fprintf(w, "%s:begin\n", label)
				w.(http.Flusher).Flush()
				select {
				case <-f.releaseStream:
					_, _ = fmt.Fprintf(w, "%s:end\n", label)
				case <-r.Context().Done():
				}
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, label)
		}))
		f.origins[label] = origin
		t.Cleanup(origin.Close)
	}
	// Xray's userspace stack intentionally drops loopback packet destinations
	// (proxy/tun/stack.go input in v26.11.9). Use an address assigned to THIS
	// host as the logical client destination, never an Internet destination.
	// Nothing needs to listen on that address: each generated exit's test-only
	// direct redirect relays the unchanged HTTP request to its loopback origin.
	// Health probes use the real origin URL itself, exactly as exit A's redirect.
	target, _ := url.Parse(f.origins["A"].URL)
	target.Host = net.JoinHostPort(relayLocalIPv4(t), target.Port())
	f.target = target.String()
	f.st = model.State{Nodes: []model.Node{{ID: "entry", Name: "Entry", PublicAddr: "127.0.0.1", Role: "entry"}}, Inbounds: []model.Inbound{
		{ID: "vless", NodeID: "entry", Tag: "users-vless", Kind: model.InboundVLESS, Listen: "127.0.0.1", Port: f.freePort(t, "tcp"), Enabled: true, Transport: "tcp", Security: "none", Flow: "none"},
		{ID: "wg", NodeID: "entry", Tag: "users-wg", Kind: model.InboundWireGuard, Listen: "127.0.0.1", Port: f.freePort(t, "udp"), Enabled: true},
	}, Clients: []model.Client{{ID: "c1", Email: "c1@test.invalid", Enabled: true, Inbounds: []string{"vless", "wg"}}, {ID: "c2", Email: "c2@test.invalid", Enabled: true, Inbounds: []string{"vless", "wg"}}}}
	for _, label := range []string{"A", "B", "R"} {
		f.st.Nodes = append(f.st.Nodes, model.Node{ID: "exit" + label, Name: label, PublicAddr: "127.0.0.1", Role: "exit"})
		f.st.Tunnels = append(f.st.Tunnels, model.Tunnel{ID: "tunnel" + label, Name: label, Kind: model.TunnelVLESS, FromNode: "entry", ToNode: "exit" + label, Enabled: true, Security: "none", Transport: "tcp", Flow: "none", ListenPortT: f.freePort(t, "tcp")})
	}
	f.st.Balancers = []model.Balancer{{ID: "pool", Name: "Sticky", NodeID: "entry", PrimaryTunnelIDs: []string{"tunnelA", "tunnelB"}, FallbackTunnelID: "tunnelR", ProbeURLs: []string{f.origins["A"].URL + "/health"}}}
	f.st.Routes = []model.Rule{{ID: "sticky", Name: "Sticky", NodeID: "entry", Enabled: true, Inbound: []string{"users-vless", "users-wg"}, Outbound: "bal:pool"}}
	if legacy {
		f.st.Routes[0].Outbound = f.st.Tunnels[0].Tag()
	}
	f.st.Normalize()
	if err := f.st.Validate(); err != nil {
		t.Fatal(err)
	}
	if legacy && f.st.BalancerStates != nil {
		t.Fatal("unselected legacy fixture acquired runtime")
	}
	if !legacy {
		if got := f.st.BalancerStates[0].Assignments; !reflect.DeepEqual(got, map[string]string{"c1": "tunnelA", "c2": "tunnelB"}) {
			t.Fatalf("unexpected initial homes: %+v", got)
		}
	}
	for _, node := range f.st.Nodes {
		f.remap[node.ID] = map[string]int{"api": f.freePort(t, "tcp")}
	}
	// Reserve future service-port remaps BEFORE starting legacy entry, but plan
	// in a detached state: do not activate or add probes to the actual fixture.
	plannedJSON, err := json.Marshal(f.st)
	if err != nil {
		t.Fatal(err)
	}
	var planning model.State
	if err := json.Unmarshal(plannedJSON, &planning); err != nil {
		t.Fatal(err)
	}
	planning.Routes[0].Outbound = planning.Balancers[0].Tag()
	planning.Normalize()
	for _, probe := range gen.BalancerProbes(planning, "entry") {
		f.remap["entry"][probe.Tag] = f.freePort(t, "tcp")
	}
	for _, label := range []string{"A", "B", "R"} {
		node := "exit" + label
		data, err := f.render(node)
		if err != nil {
			t.Fatal(err)
		}
		path := f.write(t, node+".json", data)
		f.exits[label] = startRelayXray(t, bin, path, f.remap[node]["api"])
	}
	if oneClient {
		f.st.Clients[1].Enabled = false
	}
	data, err := f.render("entry")
	if oneClient {
		f.st.Clients[1].Enabled = true
	}
	if err != nil {
		t.Fatal(err)
	}
	f.entry = startRelayXray(t, bin, f.write(t, "entry.json", data), f.remap["entry"]["api"])
	client := f.clientConfig(t)
	data, err = json.MarshalIndent(client, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f.client = startRelayXray(t, bin, f.write(t, "client.json", data), f.socks["c1-vless"])
	t.Cleanup(func() {
		select {
		case <-f.releaseStream:
		default:
			close(f.releaseStream)
		}
	})
	return f
}

func (f *relayFixture) render(node string) ([]byte, error) {
	cfg, err := gen.XrayConfig(f.st, node)
	if err != nil {
		return nil, err
	}
	for _, raw := range cfg["inbounds"].([]any) {
		in := raw.(map[string]any)
		in["listen"] = "127.0.0.1"
		if port, ok := f.remap[node][in["tag"].(string)]; ok {
			in["port"] = port
		}
	}
	if strings.HasPrefix(node, "exit") {
		label := strings.TrimPrefix(node, "exit")
		for _, raw := range cfg["outbounds"].([]any) {
			out := raw.(map[string]any)
			if out["tag"] == model.TagDirect {
				out["settings"] = map[string]any{"redirect": strings.TrimPrefix(f.origins[label].URL, "http://"), "finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}
			}
		}
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func (f *relayFixture) clientConfig(t *testing.T) map[string]any {
	var ins, outs, rules []any
	for _, c := range f.st.Clients {
		for _, kind := range []string{"vless", "wg"} {
			tag := c.ID + "-" + kind
			port := f.freePort(t, "tcp")
			f.socks[tag] = port
			ins = append(ins, map[string]any{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": false}})
			var out map[string]any
			if kind == "vless" {
				out = map[string]any{"tag": tag, "protocol": "vless", "settings": map[string]any{"address": "127.0.0.1", "port": f.st.Inbounds[0].Port, "id": c.UUID, "encryption": "none"}, "streamSettings": map[string]any{"network": "tcp", "security": "none"}}
			} else {
				server := f.st.Inbounds[1]
				peer := c.WireGuard[server.ID]
				out = map[string]any{"tag": tag, "protocol": "wireguard", "settings": map[string]any{"secretKey": peer.PrivateKey, "address": []string{peer.Address}, "noKernelTun": true, "mtu": model.DefaultWireGuardMTU, "peers": []any{map[string]any{"publicKey": server.WireGuard.PublicKey, "preSharedKey": peer.PresharedKey, "endpoint": relayAddr(server.Port), "allowedIPs": []string{"0.0.0.0/0"}, "keepAlive": 0}}}}
			}
			outs = append(outs, out)
			rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{tag}, "outboundTag": tag})
		}
	}
	return map[string]any{"log": map[string]any{"loglevel": "warning"}, "inbounds": ins, "outbounds": outs, "routing": map[string]any{"domainStrategy": "AsIs", "rules": rules}}
}

func (f *relayFixture) invariants(t *testing.T, omitHomes ...bool) []byte {
	t.Helper()
	clientJSON, err := os.ReadFile(filepath.Join(f.dir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	payloads := map[string]string{}
	for _, c := range f.st.Clients {
		links := sub.Links(f.st, c)
		if len(links) != 2 {
			t.Fatal("each account must retain VLESS + WG subscription links")
		}
		payloads[c.ID] = sub.Payload(links)
	}
	// Includes UUID, WG keys/addresses, SubToken and server keys, not only homes.
	var homes map[string]string
	if len(omitHomes) == 0 || !omitHomes[0] {
		if len(f.st.BalancerStates) > 0 {
			homes = f.st.BalancerStates[0].Assignments
		}
	}
	data, err := json.Marshal(struct {
		Homes      map[string]string
		Clients    []model.Client
		Inbounds   []model.Inbound
		Tunnels    []model.Tunnel
		Payloads   map[string]string
		ClientJSON []byte
	}{homes, f.st.Clients, f.st.Inbounds, f.st.Tunnels, payloads, clientJSON})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (f *relayFixture) httpClient(path string, timeout time.Duration) *http.Client {
	proxy := &url.URL{Scheme: "socks5", Host: relayAddr(f.socks[path])}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: timeout}
}
func (f *relayFixture) fetch(path string, timeout time.Duration) (string, error) {
	client := f.httpClient(path, timeout)
	defer client.CloseIdleConnections()
	response, err := client.Get(f.target + "/label")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d: %s", response.StatusCode, body)
	}
	return string(body), nil
}
func (f *relayFixture) requirePath(t *testing.T, path, want string, startup bool) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		body, err := f.fetch(path, 2*time.Second)
		if err == nil {
			if body != want {
				t.Fatalf("%s relayed label %q, want %q", path, body, want)
			}
			t.Logf("HTTP 200: %s -> %s", path, want)
			return
		}
		if !startup || time.Now().After(deadline) {
			t.Fatalf("%s HTTP relay -> %s failed: %v", path, want, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
func (f *relayFixture) freePort(t *testing.T, network string) int {
	t.Helper()
	for {
		var port int
		if network == "udp" {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port = conn.LocalAddr().(*net.UDPAddr).Port
			_ = conn.Close()
		} else {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port = listener.Addr().(*net.TCPAddr).Port
			_ = listener.Close()
		}
		if !f.ports[port] {
			f.ports[port] = true
			return port
		}
	}
}
func (f *relayFixture) write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func relayAddr(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

func relayLocalIPv4(t *testing.T) string {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	// Prefer an entirely host-local container bridge over the host's LAN IP.
	for _, bridgeOnly := range []bool{true, false} {
		for _, iface := range interfaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			if bridgeOnly && !strings.HasPrefix(iface.Name, "br-") && iface.Name != "docker0" {
				continue
			}
			addresses, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, address := range addresses {
				ip, _, err := net.ParseCIDR(address.String())
				if err == nil && ip.To4() != nil && ip.IsGlobalUnicast() && !ip.IsLoopback() {
					return ip.String()
				}
			}
		}
	}
	t.Fatal("rootless WG relay test needs an assigned non-loopback local IPv4 address")
	return ""
}

type relayXray struct {
	cmd     *exec.Cmd
	done    chan struct{}
	err     error
	logPath string
	once    sync.Once
}

func startRelayXray(t *testing.T, bin, path string, readyPort int) *relayXray {
	t.Helper()
	if output, err := exec.Command(bin, "run", "-test", "-c", path).CombinedOutput(); err != nil {
		t.Fatalf("real Xray rejected test config: %v\n%s", err, output)
	}
	logPath := path + ".log"
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	process := &relayXray{cmd: exec.Command(bin, "run", "-c", path), done: make(chan struct{}), logPath: logPath}
	process.cmd.Stdout = log
	process.cmd.Stderr = log
	if err := process.cmd.Start(); err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	go func() { process.err = process.cmd.Wait(); _ = log.Close(); close(process.done) }()
	t.Cleanup(func() {
		process.stop(t)
		if t.Failed() {
			data, _ := os.ReadFile(logPath)
			t.Logf("%s log:\n%s", filepath.Base(path), data)
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case <-process.done:
			data, _ := os.ReadFile(logPath)
			t.Fatalf("Xray exited during startup: %v\n%s", process.err, data)
		default:
		}
		conn, err := net.DialTimeout("tcp", relayAddr(readyPort), 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return process
		}
		if time.Now().After(deadline) {
			t.Fatal("Xray listener did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func (p *relayXray) stop(t *testing.T) {
	t.Helper()
	p.once.Do(func() {
		_ = p.cmd.Process.Kill()
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			t.Error("Xray process did not terminate")
		}
	})
}
func (p *relayXray) requireAlive(t *testing.T, wantPID int) {
	t.Helper()
	select {
	case <-p.done:
		t.Fatalf("entry PID %d exited: %v", wantPID, p.err)
	default:
	}
	if p.cmd.Process.Pid != wantPID {
		t.Fatal("entry PID changed")
	}
}
func TestE2EXrayLiveClientAddition(t *testing.T) {
	if os.Getenv("REVHUB_XRAY_E2E") != "1" {
		t.Skip("requires real Xray")
	}
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Fatal(err)
	}
	f := newRelayFixtureInitial(t, bin, false, true)
	pid := f.entry.cmd.Process.Pid
	path := filepath.Join(f.dir, "entry.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := f.render("entry")
	if err != nil {
		t.Fatal(err)
	}
	f.requirePath(t, "c1-wg", "A", true)
	resp, err := f.httpClient("c1-vless", 30*time.Second).Get(f.target + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	r := bufio.NewReader(resp.Body)
	if s, err := r.ReadString('\n'); err != nil || s != "A:begin\n" {
		t.Fatal(s, err)
	}
	e := xrayroute.Engine{CLI: xrayroute.XrayCLI{Binary: bin}}
	// Force a failure after at least one real API insertion. Undo the first
	// account before retrying, without tearing down the established stream.
	var added, removed int
	e.CLI.BeforeAlter = func(tag, email string, remove bool) error {
		if remove {
			removed++
			return nil
		}
		if added > 0 {
			return fmt.Errorf("second insertion rejected")
		}
		added++
		return nil
	}
	if _, err = e.Apply(path, candidate); err == nil || !strings.Contains(err.Error(), "second insertion rejected") || strings.Contains(err.Error(), "ROLLBACK FAILED") || removed != 1 {
		t.Fatalf("rollback: %v, removals %d", err, removed)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, before) {
		t.Fatal("partial apply leaked to disk")
	}
	t.Log("second insertion failed: previous accounts and config restored")
	e.CLI.BeforeAlter = nil
	if _, err = e.Apply(path, candidate); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"c2-vless", "c2-wg"} {
		f.requirePath(t, k, "B", true)
	}
	f.requirePath(t, "c1-wg", "A", false)
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, candidate) {
		t.Fatal("wrong installed config")
	}
	if b, err := os.ReadFile(path + ".last-good"); err != nil || !bytes.Equal(b, before) {
		t.Fatal("wrong backup")
	}
	if c, err := e.Apply(path, candidate); err != nil || c != xrayroute.Unchanged {
		t.Fatal("retry", c, err)
	}
	removed, added = 0, 0
	e.CLI.BeforeAlter = func(tag, email string, remove bool) error {
		if !remove {
			added++
			return nil
		}
		if removed > 0 {
			return fmt.Errorf("second removal rejected")
		}
		removed++
		return nil
	}
	if _, err = e.Apply(path, before); err == nil || !strings.Contains(err.Error(), "second removal rejected") || strings.Contains(err.Error(), "ROLLBACK FAILED") || added != 1 {
		t.Fatalf("removal rollback: %v, restored %d", err, added)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, candidate) {
		t.Fatal("partial removal on disk")
	}
	for _, k := range []string{"c2-vless", "c2-wg"} {
		f.requirePath(t, k, "B", true)
	}
	e.CLI.BeforeAlter = nil
	if _, err = e.Apply(path, before); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"c2-vless", "c2-wg"} {
		if got, err := f.fetch(k, 1200*time.Millisecond); err == nil {
			t.Fatalf("%s still has access: %s", k, got)
		}
		t.Logf("%s: fresh connection denied", k)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, before) {
		t.Fatal("removal not persisted")
	}
	f.requirePath(t, "c1-wg", "A", false)
	close(f.releaseStream)
	if s, err := r.ReadString('\n'); err != nil || s != "A:end\n" {
		t.Fatal(s, err)
	}
	f.entry.requireAlive(t, pid)
	t.Logf("PID %d unchanged; first stream survived addition, removal and both rollbacks", pid)
}
