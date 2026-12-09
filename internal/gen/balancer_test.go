package gen

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"revhub/internal/model"
)

func stickyState() model.State {
	st := model.State{Nodes: []model.Node{{ID: "hub"}, {ID: "exit"}}, Inbounds: []model.Inbound{{ID: "in", NodeID: "hub", Tag: "users", Kind: model.InboundVLESS, Security: "none", Port: 30001, Enabled: true}}}
	for i, id := range []string{"a", "b", "r"} {
		st.Tunnels = append(st.Tunnels, model.Tunnel{ID: id, Name: id, FromNode: "hub", ToNode: "exit", Kind: model.TunnelVLESS, Security: "none", ListenPortT: 31000 + i, Enabled: true})
	}
	st.Clients = []model.Client{{ID: "c1", Email: "one", Enabled: true, Inbounds: []string{"in"}}, {ID: "c2", Email: "two", Enabled: true, Inbounds: []string{"in"}}, {ID: "c3", Email: "three", Enabled: true, Inbounds: []string{"in"}}}
	st.Balancers = []model.Balancer{{ID: "pool", Name: "Pool", NodeID: "hub", PrimaryTunnelIDs: []string{"a", "b"}, FallbackTunnelID: "r"}}
	st.Routes = []model.Rule{{ID: "before", NodeID: "hub", Enabled: true, Domain: []string{"full:bypass.test"}, Outbound: "direct"}, {ID: "sticky", NodeID: "hub", Enabled: true, Inbound: []string{"users"}, Domain: []string{"domain:example.org"}, IP: []string{"203.0.113.0/24"}, Port: "80,443", Network: "tcp", Outbound: "bal:pool"}, {ID: "after", NodeID: "hub", Enabled: true, Outbound: "direct"}}
	st.Normalize()
	return st
}

func TestBalancerWireGuardUsesInboundAndPeerSourceTranslatingUserFilter(t *testing.T) {
	st := stickyState()
	st.Inbounds = append(st.Inbounds, model.Inbound{ID: "wg", NodeID: "hub", Tag: "wg-users", Kind: model.InboundWireGuard, Port: 30002, Enabled: true})
	for i := range st.Clients {
		st.Clients[i].Inbounds = append(st.Clients[i].Inbounds, "wg")
	}
	st.Routes[1].Inbound = []string{"users", "wg-users"}
	st.Routes[1].User = []string{"one"}
	st.Normalize()
	rules, err := buildRules(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	var branches []map[string]any
	for _, raw := range rules {
		r := raw.(map[string]any)
		if reflect.DeepEqual(r["inboundTag"], []string{"wg-users"}) && reflect.DeepEqual(r["domain"], st.Routes[1].Domain) {
			branches = append(branches, r)
		}
	}
	if len(branches) != 2 {
		t.Fatalf("want home + filtered guard: %+v", branches)
	}
	for _, r := range branches {
		if r["user"] != nil || !reflect.DeepEqual(r["source"], []string{st.Clients[0].WireGuard["wg"].Address}) || !reflect.DeepEqual(r["ip"], st.Routes[1].IP) || r["port"] != "80,443" || r["network"] != "tcp" {
			t.Fatalf("WG user not translated into scoped peer identity: %+v", r)
		}
	}
	st.Routes[1].User = nil
	rules, err = buildRules(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	var guard map[string]any
	for _, raw := range rules {
		r := raw.(map[string]any)
		if reflect.DeepEqual(r["inboundTag"], []string{"wg-users"}) && r["outboundTag"] == "block" {
			guard = r
		}
	}
	if guard == nil || guard["source"] != nil || guard["user"] != nil {
		t.Fatalf("unknown WG peer must block within unfiltered rule: %+v", guard)
	}
	cfg, err := XrayConfig(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range cfg["inbounds"].([]any) {
		in := raw.(map[string]any)
		if in["tag"] == "wg-users" {
			sniff := in["sniffing"].(map[string]any)
			if sniff["routeOnly"] != true || sniff["enabled"] != true {
				t.Fatal("WG sniffing regressed")
			}
		}
	}
}

func TestBalancerCompilerRejectsUnusableIdentityInsteadOfLeaking(t *testing.T) {
	for _, address := range []string{"", "10.88.0.2/24", "not-an-ip"} {
		t.Run(address, func(t *testing.T) {
			st := stickyState()
			st.Inbounds[0].Kind = model.InboundWireGuard
			st.Normalize()
			peer := st.Clients[0].WireGuard["in"]
			peer.Address = address
			st.Clients[0].WireGuard["in"] = peer
			if _, err := buildRules(st, "hub"); err == nil {
				t.Fatal("unusable WG source identity accepted")
			}
		})
	}
	st := stickyState()
	st.Clients[0].Email = ""
	if _, err := buildRules(st, "hub"); err == nil {
		t.Fatal("empty VLESS identity accepted")
	}
}

func TestBalancerActivePoolsGenerateLoopbackSOCKSProbesBeforeUserRules(t *testing.T) {
	st := stickyState()
	st.Inbounds[0].Port = 62790
	st.Tunnels = append(st.Tunnels, model.Tunnel{ID: "listener", Name: "listener", FromNode: "exit", ToNode: "hub", Kind: model.TunnelVLESS, Security: "none", ListenPortT: 62791, Enabled: true})
	st.Balancers = append(st.Balancers, model.Balancer{ID: "second", Name: "Second", NodeID: "hub", PrimaryTunnelIDs: []string{"b"}, FallbackTunnelID: "r"})
	st.Routes = append(st.Routes, model.Rule{ID: "second-rule", NodeID: "hub", Enabled: true, Inbound: []string{"users"}, Outbound: "bal:second"})
	st.Normalize()
	cfg, err := XrayConfig(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	probes := map[string]int{}
	for _, raw := range cfg["inbounds"].([]any) {
		in := raw.(map[string]any)
		tag := in["tag"].(string)
		if !strings.HasPrefix(tag, "revhub-probe:") {
			continue
		}
		if in["listen"] != "127.0.0.1" || in["protocol"] != "socks" || !reflect.DeepEqual(in["settings"], map[string]any{"auth": "noauth", "udp": false}) {
			t.Fatalf("unsafe service probe: %+v", in)
		}
		probes[strings.TrimPrefix(tag, "revhub-probe:")] = in["port"].(int)
	}
	if !reflect.DeepEqual(probes, map[string]int{"a": 62792, "b": 62793, "r": 62794}) {
		t.Fatalf("unique sorted collision-free probes missing: %+v", probes)
	}
	routing := cfg["routing"].(map[string]any)
	if routing["balancers"] != nil {
		t.Fatal("native Xray balancers not needed")
	}
	userStarted := false
	seen := map[string]bool{}
	for _, raw := range routing["rules"].([]any) {
		r := raw.(map[string]any)
		tags, _ := r["inboundTag"].([]string)
		if len(tags) == 1 && strings.HasPrefix(tags[0], "revhub-probe:") {
			if userStarted {
				t.Fatal("probe rule after user rule")
			}
			id := strings.TrimPrefix(tags[0], "revhub-probe:")
			if r["outboundTag"] != "tun:"+id {
				t.Fatal("probe not routed to physical tunnel")
			}
			seen[id] = true
		} else if r["domain"] != nil {
			userStarted = true
		}
	}
	if len(seen) != 3 {
		t.Fatalf("missing probe routes: %+v", seen)
	}
	st.Routes = nil
	st.Normalize()
	cfg, err = XrayConfig(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(cfg)
	if strings.Contains(string(raw), "revhub-probe:") {
		t.Fatal("unselected pools generated probes")
	}
}

func TestBalancerProbesNeverFallThroughWhenTunnelMissingOrPortsExhausted(t *testing.T) {
	for _, scenario := range []string{"missing tunnel", "disabled tunnel", "exhausted ports"} {
		t.Run(scenario, func(t *testing.T) {
			st := stickyState()
			switch scenario {
			case "missing tunnel":
				st.Tunnels = st.Tunnels[1:]
			case "disabled tunnel":
				st.Tunnels[0].Enabled = false
			case "exhausted ports":
				for port := 62790; port <= 65535; port++ {
					st.Inbounds = append(st.Inbounds, model.Inbound{NodeID: "hub", Port: port})
				}
			}
			if _, err := XrayConfig(st, "hub"); err == nil {
				t.Fatal("unusable probe would leak through default outbound or be omitted")
			}
		})
	}
}

func TestBalancerVirtualTagIsNeverAcceptedAsImplicitEgress(t *testing.T) {
	st := stickyState()
	st.Routes = nil
	st.Inbounds[0].Kind = model.InboundWireGuard
	st.Normalize()
	before, err := XrayJSON(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	st.Inbounds[0].Egress = "bal:pool"
	st.Clients[0].Egress = "bal:pool"
	after, err := XrayJSON(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("route-only virtual tag was compiled as implicit egress")
	}
}

func TestBalancerRetainedRuntimeHasNoEffectWithoutSelectedRoute(t *testing.T) {
	st := stickyState()
	st.Routes[1].Outbound = "tun:a"
	st.ConfigRevision = 18
	if err := st.SetBalancerTarget("pool", "a", "r"); err != nil {
		t.Fatal(err)
	}
	withRuntime, err := XrayJSON(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	st.Balancers = nil
	st.BalancerStates = nil
	st.ConfigRevision = 0
	legacy, err := XrayJSON(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	if string(withRuntime) != string(legacy) {
		t.Fatal("unselected runtime changed legacy render bytes")
	}
}

func TestBalancerProbesExposeDeterministicControllerContract(t *testing.T) {
	st := stickyState()
	probes := BalancerProbes(st, "hub")
	want := []BalancerProbe{{TunnelID: "a", Tag: BalancerProbePrefix + "a", Port: 62790}, {TunnelID: "b", Tag: BalancerProbePrefix + "b", Port: 62791}, {TunnelID: "r", Tag: BalancerProbePrefix + "r", Port: 62792}}
	if !reflect.DeepEqual(probes, want) {
		t.Fatalf("controller probe contract: %+v", probes)
	}
	st.Tunnels[0], st.Tunnels[2] = st.Tunnels[2], st.Tunnels[0]
	if !reflect.DeepEqual(BalancerProbes(st, "hub"), want) || len(BalancerProbes(st, "exit")) != 0 {
		t.Fatal("probe order/node scope unstable")
	}
	st.Routes[1].Enabled = false
	if len(BalancerProbes(st, "hub")) != 0 {
		t.Fatal("inactive pool produced controller probes")
	}
}

func TestBalancerGeneratedVLESSAndWireGuardConfigsPassRealXray(t *testing.T) {
	binary, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray not in PATH")
	}
	for _, kind := range []string{model.InboundVLESS, model.InboundWireGuard} {
		t.Run(kind, func(t *testing.T) {
			st := stickyState()
			st.Inbounds[0].Kind = kind
			st.Normalize()
			if err := st.SetBalancerTarget("pool", "a", "block"); err != nil {
				t.Fatal(err)
			}
			if err := st.Validate(); err != nil {
				t.Fatal(err)
			}
			data, err := XrayJSON(st, "hub")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "xray.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			output, err := exec.Command(binary, "run", "-test", "-c", path).CombinedOutput()
			if err != nil {
				t.Fatalf("xray rejected %s config: %v\n%s", kind, err, output)
			}
			t.Log(strings.TrimSpace(string(output)))
		})
	}
}

func TestBalancerVLESSCompiledInPlaceWithFiltersAndFailClosedGuard(t *testing.T) {
	st := stickyState()
	if err := st.SetBalancerTarget("pool", "a", "r"); err != nil {
		t.Fatal(err)
	}
	rules, err := buildRules(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	first, last := -1, -1
	var branches []map[string]any
	seenTags := map[string]bool{}
	for i, raw := range rules {
		rule := raw.(map[string]any)
		tag, _ := rule["ruleTag"].(string)
		if tag == "" || seenTags[tag] {
			t.Fatalf("missing/duplicate stable ruleTag: %+v", rule)
		}
		seenTags[tag] = true
		if reflect.DeepEqual(rule["domain"], []string{"full:bypass.test"}) {
			first = i
		}
		if reflect.DeepEqual(rule["domain"], st.Routes[1].Domain) {
			branches = append(branches, rule)
			last = i
		}
		if strings.HasPrefix(rule["outboundTag"].(string), "bal:") {
			t.Fatal("virtual outbound leaked into Xray")
		}
	}
	if len(branches) != 3 {
		t.Fatalf("want two physical groups + final block, got %+v", branches)
	}
	if first < 0 || first >= last || rules[len(rules)-1].(map[string]any)["outboundTag"] != "direct" {
		t.Fatal("ordered rule list changed")
	}
	for _, rule := range branches {
		if !reflect.DeepEqual(rule["inboundTag"], []string{"users"}) || !reflect.DeepEqual(rule["ip"], st.Routes[1].IP) || rule["port"] != "80,443" || rule["network"] != "tcp" {
			t.Fatalf("filters lost: %+v", rule)
		}
	}
	if branches[0]["outboundTag"] != "tun:r" || !reflect.DeepEqual(branches[0]["user"], []string{"one", "three"}) {
		t.Fatalf("effective grouping wrong: %+v", branches[0])
	}
	guard := branches[len(branches)-1]
	if guard["outboundTag"] != "block" || guard["user"] != nil {
		t.Fatalf("unrecognized identities can fall through: %+v", guard)
	}
	// A rename must use current email and must not alter any credentials.
	credentials, _ := json.Marshal(st.Clients)
	st.Clients[0].Email = "renamed"
	rules, err = buildRules(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	rendered, _ := json.Marshal(rules)
	if strings.Contains(string(rendered), `"one"`) || !strings.Contains(string(rendered), `"renamed"`) {
		t.Fatal("email identity stale")
	}
	st.Clients[0].Email = "one"
	after, _ := json.Marshal(st.Clients)
	if string(credentials) != string(after) {
		t.Fatal("compiler modified client settings")
	}
}
