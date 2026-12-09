package api

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"testing"

	"revhub/internal/balancing"
	"revhub/internal/model"
)

// Production Pools/Switch with deterministic installation of a fresh saved
// snapshot. Hooks place real Store writes at precise apply/probe boundaries.
type readonlyReviewLive struct {
	id     string
	broken bool
}
type readonlyReviewBackend struct {
	balancerBackend
	beforeSnapshot func()
	afterSnapshot  func()
	afterPools     func()
	duringProbe    func()
	mu             sync.Mutex
	live           map[int]readonlyReviewLive
	installed      []map[int]readonlyReviewLive
	applied        []uint64
	observed       map[int]string
	switches       []string
}

func (b *readonlyReviewBackend) Pools() []balancing.Pool {
	pools := b.balancerBackend.Pools()
	if hook := b.afterPools; hook != nil {
		b.afterPools = nil
		hook()
	}
	return pools
}
func (b *readonlyReviewBackend) Apply(node string) error {
	if hook := b.beforeSnapshot; hook != nil {
		b.beforeSnapshot = nil
		hook()
	}
	st := b.s.Store.Snapshot()
	live := map[int]readonlyReviewLive{}
	for _, cfg := range st.Balancers {
		if cfg.NodeID != node || !st.ActiveBalancer(cfg.ID) {
			continue
		}
		for id, port := range poolFor(st, cfg).Ports {
			for _, tun := range st.Tunnels {
				if tun.ID == id {
					live[port] = readonlyReviewLive{id, tun.ListenPortT == 33002}
				}
			}
		}
	}
	b.mu.Lock()
	b.live = live
	b.installed = append(b.installed, live)
	b.applied = append(b.applied, st.ConfigRevision)
	b.mu.Unlock()
	if hook := b.afterSnapshot; hook != nil {
		b.afterSnapshot = nil
		hook()
	}
	return nil
}
func (b *readonlyReviewBackend) probe(_ context.Context, _ string, port int, _ string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if hook := b.duringProbe; hook != nil {
		b.duringProbe = nil
		hook()
	}
	p, ok := b.live[port]
	b.observed[port] = p.id
	if !ok {
		return balancing.ErrControlUnavailable
	}
	if p.broken {
		return fmt.Errorf("physical tunnel %s endpoint is down", p.id)
	}
	return nil
}
func (b *readonlyReviewBackend) Switch(p balancing.Pool, home, from, to string) (bool, error) {
	did, err := b.balancerBackend.Switch(p, home, from, to)
	if did {
		b.switches = append(b.switches, fmt.Sprintf("%s:%s->%s", home, from, to))
	}
	return did, err
}
func readonlyReviewSetup(t *testing.T, target string, broken bool) (*Server, http.Handler, *readonlyReviewBackend, *balancing.Controller) {
	t.Helper()
	s, h := balancerTestServer(t)
	s.Apply = nil
	st := s.Store.Snapshot()
	st.ConfigRevision = 100
	st.Balancers = []model.Balancer{{ID: "target", Name: "Target", NodeID: "hub", PrimaryTunnelIDs: []string{"tun-b"}, FallbackTunnelID: "tun-r", ProbeURLs: []string{"http://probe.test/"}}}
	st.Routes[0].Outbound = "bal:target"
	for i := range st.Tunnels {
		if broken && st.Tunnels[i].ID == "tun-b" {
			st.Tunnels[i].ListenPortT = 33002
		}
	}
	st.Normalize()
	if err := st.SetBalancerTarget("target", "tun-b", target); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.Replace(st); err != nil {
		t.Fatal(err)
	}
	b := &readonlyReviewBackend{balancerBackend: balancerBackend{s}, observed: map[int]string{}}
	c := balancing.New(b, b.probe)
	s.BalancerHealth = c
	return s, h, b, c
}
func readonlyReviewSaveB(t *testing.T, s *Server) {
	t.Helper()
	if err := s.Store.Patch(func(st *model.State) error {
		st.Balancers = append(st.Balancers, model.Balancer{ID: "added", Name: "Added", NodeID: "hub", PrimaryTunnelIDs: []string{"tun-a"}, FallbackTunnelID: "tun-r"})
		st.Routes = append(st.Routes, model.Rule{ID: "added-route", NodeID: "hub", Enabled: true, Outbound: "bal:added"})
		st.ConfigRevision++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func readonlyReviewRestoreA(t *testing.T, s *Server) {
	t.Helper()
	if err := s.Store.Patch(func(st *model.State) error {
		st.Balancers = st.Balancers[:1]
		st.Routes = st.Routes[:1]
		st.ConfigRevision++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
func readonlyReviewEndpoint(t *testing.T, s *Server, port int) {
	t.Helper()
	if err := s.Store.Patch(func(st *model.State) error {
		for i := range st.Tunnels {
			if st.Tunnels[i].ID == "tun-b" {
				st.Tunnels[i].ListenPortT = port
			}
		}
		return nil // Deliberately do not bump the public ConfigRevision.
	}); err != nil {
		t.Fatal(err)
	}
}
func readonlyReviewOverride(s *Server) string {
	for _, runtime := range s.Store.Snapshot().BalancerStates {
		if runtime.BalancerID == "target" {
			return runtime.Overrides["tun-b"]
		}
	}
	panic("missing target runtime")
}
func readonlyReviewHome(c *balancing.Controller) balancing.Check {
	for _, check := range c.Health("target").Checks {
		if check.TunnelID == "tun-b" {
			return check
		}
	}
	panic("missing home check")
}
func readonlyReviewUnknown(t *testing.T, c *balancing.Controller) {
	t.Helper()
	for _, check := range c.Health("target").Checks {
		if check.State != "unknown" || check.Alive || check.Failures != 0 || check.LastCheck != "" {
			t.Fatalf("stale sample still establishes tunnel health: %+v", check)
		}
	}
}
func readonlyReviewRejectReturn(t *testing.T, s *Server, h http.Handler) {
	t.Helper()
	w := balancerRequest(h, http.MethodPost, "/api/balancers/target/return", `{"primary_tunnel_ids":["tun-b"]}`)
	if w.Code != http.StatusUnprocessableEntity || readonlyReviewOverride(s) != "tun-r" {
		t.Fatalf("stale sample authorized return: HTTP=%d override=%q", w.Code, readonlyReviewOverride(s))
	}
}

func TestReadOnlyReviewUnchangedConfigurationControls(t *testing.T) {
	for _, broken := range []bool{false, true} {
		t.Run(fmt.Sprintf("broken_home_%v", broken), func(t *testing.T) {
			s, h, _, c := readonlyReviewSetup(t, "tun-r", broken)
			if err := c.CheckPool(context.Background(), "target"); err != nil {
				t.Fatal(err)
			}
			w := balancerRequest(h, http.MethodPost, "/api/balancers/target/return", `{"primary_tunnel_ids":["tun-b"]}`)
			if broken {
				if w.Code != http.StatusUnprocessableEntity || readonlyReviewOverride(s) != "tun-r" {
					t.Fatalf("known dead home was returned: HTTP=%d", w.Code)
				}
			} else if w.Code != http.StatusOK || readonlyReviewOverride(s) != "" {
				t.Fatalf("unchanged healthy home was rejected: HTTP=%d", w.Code)
			}
		})
	}
}
func TestReadOnlyReviewSuccessfulNewerSnapshotCannotAuthorizeReturn(t *testing.T) {
	s, h, b, c := readonlyReviewSetup(t, "tun-r", true)
	original := b.Pools()[0]
	b.beforeSnapshot = func() { readonlyReviewSaveB(t, s) }
	_ = c.CheckPool(context.Background(), "target")
	if got := readonlyReviewOverride(s); got != "tun-r" {
		t.Fatalf("setup unexpectedly switched target: %q", got)
	}
	if len(b.applied) != 1 || b.applied[0] != 101 || b.installed[0][original.Ports["tun-b"]].id != "tun-a" {
		t.Fatalf("fixture did not actually install newer saved mapping B: %v %+v", b.applied, b.installed)
	}
	if did, err := b.balancerBackend.Switch(original, "tun-b", "tun-r", "tun-b"); err != nil || did {
		t.Fatalf("non-ABA Switch guard failed: changed=%v err=%v", did, err)
	}
	readonlyReviewRejectReturn(t, s, h)
	readonlyReviewUnknown(t, c)
	if len(b.observed) != 0 {
		t.Fatalf("round sampled unconfirmed mapping: %v", b.observed)
	}
	if err := c.CheckPool(context.Background(), "target"); err != nil {
		t.Fatal(err)
	}
	if len(b.applied) != 2 || b.applied[1] != 101 || b.observed[b.Pools()[0].Ports["tun-b"]] != "tun-b" {
		t.Fatal("queued retry did not confirm and sample installed B")
	}
	readonlyReviewRejectReturn(t, s, h)
}
func TestReadOnlyReviewABACannotSwitchUsingAnotherTunnelSample(t *testing.T) {
	s, _, b, c := readonlyReviewSetup(t, model.TagBlock, true)
	original := b.Pools()[0]
	b.beforeSnapshot = func() { readonlyReviewSaveB(t, s) }
	b.afterSnapshot = func() { readonlyReviewRestoreA(t, s) }
	_ = c.CheckPool(context.Background(), "target")
	if s.Store.Snapshot().ConfigRevision != 102 || !reflect.DeepEqual(original.Ports, b.Pools()[0].Ports) {
		t.Fatal("ABA did not restore original desired mapping")
	}
	if b.installed[0][original.Ports["tun-b"]].id != "tun-a" {
		t.Fatal("fixture did not actually install B during ABA")
	}
	if got := readonlyReviewOverride(s); got != model.TagBlock {
		t.Fatalf("ABA bypassed structural Switch guard and unblocked dead home: %q", got)
	}
	readonlyReviewUnknown(t, c)
	if len(b.observed) != 0 {
		t.Fatalf("ABA round sampled unconfirmed mapping: %v", b.observed)
	}
	if did, err := b.balancerBackend.Switch(original, "tun-b", model.TagBlock, "tun-b"); err != nil || did {
		t.Fatalf("ABA bypassed atomic Switch generation guard: changed=%v err=%v", did, err)
	}
}
func TestReadOnlyReviewCachedReturnRejectsChangedSavedConfiguration(t *testing.T) {
	for _, portsChange := range []bool{false, true} {
		t.Run(fmt.Sprintf("shift_probe_ports_%v", portsChange), func(t *testing.T) {
			s, h, b, c := readonlyReviewSetup(t, "tun-r", false)
			if err := c.CheckPool(context.Background(), "target"); err != nil {
				t.Fatal(err)
			}
			oldPorts := b.Pools()[0].Ports
			if got := readonlyReviewHome(c); got.State != "healthy" || got.Failures != 0 {
				t.Fatalf("missing healthy baseline: %+v", got)
			}
			readonlyReviewEndpoint(t, s, 33002)
			if portsChange {
				readonlyReviewSaveB(t, s)
			}
			if err := c.ApplyPending(context.Background(), "hub"); err != nil {
				t.Fatal(err)
			}
			newPorts := b.Pools()[0].Ports
			if portsChange == reflect.DeepEqual(oldPorts, newPorts) {
				t.Fatalf("unexpected mapping change: old=%v new=%v", oldPorts, newPorts)
			}
			if err := b.probe(context.Background(), "hub", newPorts["tun-b"], "http://probe.test/"); err == nil {
				t.Fatal("newly saved home endpoint was not down")
			}
			readonlyReviewRejectReturn(t, s, h)
			readonlyReviewUnknown(t, c)
		})
	}
}
func TestReadOnlyReviewSavedChangesInvalidateHealthWithoutRevisionBump(t *testing.T) {
	for _, change := range []string{"endpoint", "node", "probe URLs", "panel port"} {
		t.Run(change, func(t *testing.T) {
			s, h, _, c := readonlyReviewSetup(t, "tun-r", false)
			if err := c.CheckPool(context.Background(), "target"); err != nil {
				t.Fatal(err)
			}
			if err := s.Store.Patch(func(st *model.State) error {
				switch change {
				case "endpoint":
					st.Tunnels[1].ListenPortT = 33002
				case "node":
					st.Nodes[1].PublicAddr = "192.0.2.77"
				case "probe URLs":
					st.Balancers[0].ProbeURLs = []string{"http://new-probe.test/"}
				case "panel port":
					st.Panel.Listen = "127.0.0.1:62790"
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if s.Store.Snapshot().ConfigRevision != 100 {
				t.Fatal("internal provenance changed public ConfigRevision")
			}
			readonlyReviewUnknown(t, c)
			readonlyReviewRejectReturn(t, s, h)
		})
	}
}
func TestReadOnlyReviewReturnRechecksGenerationInsidePatch(t *testing.T) {
	for _, aba := range []bool{false, true} {
		t.Run(fmt.Sprintf("ABA_%v", aba), func(t *testing.T) {
			s, h, b, c := readonlyReviewSetup(t, "tun-r", false)
			if err := c.CheckPool(context.Background(), "target"); err != nil {
				t.Fatal(err)
			}
			oldPort := s.Store.Snapshot().Tunnels[1].ListenPortT
			// Pools has already captured A for Health. Persist B (and optionally
			// A again) before return reaches Store.Patch's critical section.
			b.afterPools = func() {
				readonlyReviewEndpoint(t, s, 33002)
				if aba {
					readonlyReviewEndpoint(t, s, oldPort)
				}
			}
			readonlyReviewRejectReturn(t, s, h)
			if s.Store.Snapshot().ConfigRevision != 100 {
				t.Fatal("test accidentally relied on public ConfigRevision")
			}
		})
	}
}
func TestReadOnlyReviewConcurrentProbeChangeCannotSwitchOrPublishHealth(t *testing.T) {
	s, _, b, c := readonlyReviewSetup(t, model.TagBlock, false)
	b.duringProbe = func() { readonlyReviewEndpoint(t, s, 33002) }
	_ = c.CheckPool(context.Background(), "target")
	if readonlyReviewOverride(s) != model.TagBlock || len(b.switches) != 0 {
		t.Fatal("sample crossing a saved generation switched clients")
	}
	readonlyReviewUnknown(t, c)
	if err := c.CheckPool(context.Background(), "target"); err != nil {
		t.Fatal(err)
	}
	if len(b.applied) < 2 || readonlyReviewOverride(s) != "tun-r" {
		t.Fatal("queued retry did not reconcile current generation and recover to confirmed fallback")
	}
}
func TestReadOnlyReviewEndpointABARejectsDirectSwitchWithoutRevisionBump(t *testing.T) {
	s, _, b, _ := readonlyReviewSetup(t, model.TagBlock, false)
	original := b.Pools()[0]
	oldPort := s.Store.Snapshot().Tunnels[1].ListenPortT
	readonlyReviewEndpoint(t, s, 33002)
	readonlyReviewEndpoint(t, s, oldPort)
	if did, err := b.balancerBackend.Switch(original, "tun-b", model.TagBlock, "tun-b"); err != nil || did {
		t.Fatalf("endpoint ABA reused stale generation: changed=%v err=%v", did, err)
	}
	if readonlyReviewOverride(s) != model.TagBlock || s.Store.Snapshot().ConfigRevision != 100 {
		t.Fatal("stale CAS modified override or public revision")
	}
}
func TestReadOnlyReviewRuntimeMetadataControlsDoNotReapplyOrRebalance(t *testing.T) {
	s, h, b, c := readonlyReviewSetup(t, "tun-r", false)
	if err := c.CheckPool(context.Background(), "target"); err != nil {
		t.Fatal(err)
	}
	before := s.Store.Snapshot()
	for round := 0; round < 3; round++ {
		if err := s.Store.Patch(func(st *model.State) error {
			st.Balancers[0].Name = fmt.Sprintf("Renamed %d", round)
			st.Nodes[0].Name = "metadata-only node rename"
			st.Nodes[0].Status = "alive"
			st.Nodes[0].LatencyMS = round
			st.Nodes[0].LastCheck = fmt.Sprintf("sample %d", round)
			st.Nodes[0].HandshakeAge = round
			st.Nodes[0].LastBootstrap = "recently"
			st.Nodes[0].BootstrapLog = "metadata"
			st.Nodes[0].MgmtVia = "direct"
			st.ConfigRevision++ // A public revision bump alone is not physical change.
			return st.SetBalancerTarget("target", "tun-b", "tun-r")
		}); err != nil {
			t.Fatal(err)
		}
		if got := readonlyReviewHome(c); got.State != "healthy" || !got.Alive {
			t.Fatalf("metadata invalidated real health: %+v", got)
		}
		if err := c.CheckPool(context.Background(), "target"); err != nil {
			t.Fatal(err)
		}
	}
	if len(b.applied) != 1 || len(b.switches) != 0 || readonlyReviewOverride(s) != "tun-r" {
		t.Fatalf("metadata caused apply or rebalance: applies=%v switches=%v", b.applied, b.switches)
	}
	if !reflect.DeepEqual(before.BalancerStates[0].Assignments, s.Store.Snapshot().BalancerStates[0].Assignments) {
		t.Fatal("metadata/status writes reassigned homes")
	}
	w := balancerRequest(h, http.MethodPost, "/api/balancers/target/return", `{"primary_tunnel_ids":["tun-b"]}`)
	if w.Code != http.StatusOK || readonlyReviewOverride(s) != "" {
		t.Fatalf("unchanged physical configuration cannot return after metadata: HTTP=%d", w.Code)
	}
}

func TestReadOnlyReviewConcurrentSuccessfulApplyEndpointABAWithoutRevisionBump(t *testing.T) {
	s, _, b, c := readonlyReviewSetup(t, model.TagBlock, false)
	before := s.Store.Snapshot()
	original := b.Pools()[0]
	oldPort := before.Tunnels[1].ListenPortT
	writeEndpoint := func(port int) error {
		return s.Store.Patch(func(st *model.State) error {
			st.Tunnels[1].ListenPortT = port
			return nil
		})
	}
	saved, restored := make(chan error, 1), make(chan error, 1)
	restore := make(chan struct{})
	b.beforeSnapshot = func() {
		// A separate writer commits B while Apply is in progress. It then
		// restores A only AFTER Apply has actually installed the broken B.
		go func() {
			saved <- writeEndpoint(33002)
			<-restore
			restored <- writeEndpoint(oldPort)
		}()
		if err := <-saved; err != nil {
			t.Error(err)
		}
	}
	b.afterSnapshot = func() {
		close(restore)
		if err := <-restored; err != nil {
			t.Error(err)
		}
	}
	_ = c.CheckPool(context.Background(), "target")
	after := s.Store.Snapshot()
	if after.ConfigRevision != before.ConfigRevision || after.BalancerInputsFingerprint() != before.BalancerInputsFingerprint() || after.BalancerGeneration != before.BalancerGeneration+2 {
		t.Fatal("fixture did not complete physical ABA with an unchanged public revision and final fingerprint")
	}
	if len(b.installed) != 1 || !b.installed[0][original.Ports["tun-b"]].broken {
		t.Fatal("fixture did not install B during successful Apply")
	}
	if len(b.observed) != 0 || len(b.switches) != 0 || readonlyReviewOverride(s) != model.TagBlock {
		t.Fatal("concurrent successful Apply ABA was sampled or switched")
	}
	readonlyReviewUnknown(t, c)
	if err := c.CheckPool(context.Background(), "target"); err != nil {
		t.Fatal(err)
	}
	if len(b.applied) < 2 || readonlyReviewHome(c).State != "healthy" || readonlyReviewOverride(s) != "" {
		t.Fatal("queued retry did not confirm A with fresh samples before recovering blocked clients")
	}
}
