package balancing

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"revhub/internal/gen"
	"revhub/internal/model"
)

func TestReviewFailedPortReconcileMustNotSwitchUsingOtherTunnelProbe(t *testing.T) {
	st := model.State{Nodes: []model.Node{{ID: "hub"}, {ID: "exit"}}, Inbounds: []model.Inbound{{ID: "in", NodeID: "hub", Tag: "users", Kind: model.InboundVLESS, Security: "none", Port: 30001, Enabled: true}}, Clients: []model.Client{{ID: "client", Email: "client", Enabled: true, Inbounds: []string{"in"}}}}
	for i, id := range []string{"a", "b", "c", "d", "r"} {
		st.Tunnels = append(st.Tunnels, model.Tunnel{ID: id, Name: id, FromNode: "hub", ToNode: "exit", Kind: model.TunnelVLESS, Security: "none", ListenPortT: 31000 + i, Enabled: true})
	}
	st.Balancers = []model.Balancer{{ID: "target", Name: "Target", NodeID: "hub", PrimaryTunnelIDs: []string{"b"}, FallbackTunnelID: "c"}, {ID: "other", Name: "Other", NodeID: "hub", PrimaryTunnelIDs: []string{"d"}, FallbackTunnelID: "r"}}
	st.Routes = []model.Rule{{ID: "one", NodeID: "hub", Enabled: true, Inbound: []string{"users"}, Outbound: "bal:target"}, {ID: "two", NodeID: "hub", Enabled: true, Inbound: []string{"users"}, Outbound: "bal:other"}}
	st.Normalize()
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	livePorts := map[int]string{}
	for _, p := range gen.BalancerProbes(st, "hub") {
		livePorts[p.Port] = p.TunnelID
	}
	// A new pool inserts a lexically earlier physical tunnel. Its installation fails,
	// so the actual loopback listeners retain the old mapping.
	st.Balancers = append(st.Balancers, model.Balancer{ID: "added", Name: "Added", NodeID: "hub", PrimaryTunnelIDs: []string{"a"}, FallbackTunnelID: "r"})
	st.Routes = append(st.Routes, model.Rule{ID: "three", NodeID: "hub", Enabled: true, Inbound: []string{"users"}, Outbound: "bal:added"})
	st.Normalize()
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	desiredPorts := map[string]int{}
	for _, p := range gen.BalancerProbes(st, "hub") {
		desiredPorts[p.TunnelID] = p.Port
	}
	b := &memoryBackend{pool: Pool{ID: "target", NodeID: "hub", Primaries: []string{"b"}, Fallback: "c", Ports: desiredPorts, Targets: map[string]string{}, URLs: []string{"http://probe.test/"}}, applyErr: errors.New("candidate installation failed; old probe listeners remain live")}
	controller := New(b, func(_ context.Context, _ string, port int, _ string) error {
		// In reality only c is down. In particular b is still a working primary.
		if livePorts[port] == "c" {
			return errors.New("c is down")
		}
		if livePorts[port] == "" {
			return ErrControlUnavailable
		}
		return nil
	})
	for i := 0; i < 3; i++ {
		_ = controller.CheckPool(context.Background(), "target")
	}
	if got := b.Pools()[0].Targets["b"]; got != "" {
		t.Fatalf("healthy b was changed to %q using stale-port probe for %q after failed Apply; desired fallback c is actually down", got, livePorts[desiredPorts["b"]])
	}
}

func TestReviewFailedReconcileInvalidatesHealthAndRetriesBeforeProbing(t *testing.T) {
	b := testBackend()
	var probes atomic.Int32
	c := New(b, func(context.Context, string, int, string) error {
		probes.Add(1)
		return nil
	})
	ctx := context.Background()
	if err := c.CheckPool(ctx, "pool"); err != nil {
		t.Fatal(err)
	}
	if got := c.Health("pool").Checks[0]; got.State != "healthy" {
		t.Fatalf("healthy baseline missing: %+v", got)
	}
	b.pool.Ports = map[string]int{"a": 2, "b": 3, "r": 4}
	b.applyErr = errors.New("old listeners remain live")
	for round := 0; round < 3; round++ {
		if err := c.CheckPool(ctx, "pool"); err == nil {
			t.Fatal("failed reconciliation was not reported")
		}
		for _, got := range c.Health("pool").Checks {
			if got.State != "unknown" || got.Alive || got.Failures != 0 || got.LastCheck != "" {
				t.Fatalf("failed reconciliation retained or fabricated tunnel health: %+v", got)
			}
		}
		if c.Health("pool").Reason == "" {
			t.Fatal("failed reconciliation lost its reason")
		}
	}
	if got := probes.Load(); got != 3 {
		t.Fatalf("uninstalled mapping was probed: calls=%d, want initial 3 only", got)
	}
	if len(b.Pools()[0].Targets) != 0 || !c.pending["entry"] {
		t.Fatal("failed reconciliation moved clients or lost queued retry")
	}
	b.applyErr = nil
	if err := c.CheckPool(ctx, "pool"); err != nil {
		t.Fatal(err)
	}
	if got := probes.Load(); got != 6 || b.applyCalls != 5 || c.pending["entry"] {
		t.Fatalf("successful retry did not resume probing: probes=%d applies=%d pending=%v", got, b.applyCalls, c.pending)
	}
	for _, got := range c.Health("pool").Checks {
		if got.State != "healthy" || !got.Alive || got.Failures != 0 || got.Error != "" {
			t.Fatalf("successful retry did not refresh health: %+v", got)
		}
	}
}

type reviewNodesBackend []*memoryBackend

func (b reviewNodesBackend) Pools() []Pool {
	var pools []Pool
	for _, backend := range b {
		pools = append(pools, backend.Pools()...)
	}
	return pools
}
func (b reviewNodesBackend) Apply(node string) error {
	for _, backend := range b {
		if backend.pool.NodeID == node {
			return backend.Apply(node)
		}
	}
	return errors.New("unknown node")
}
func (b reviewNodesBackend) Switch(pool Pool, home, from, to string) (bool, error) {
	for _, backend := range b {
		if backend.pool.ID == pool.ID {
			return backend.Switch(pool, home, from, to)
		}
	}
	return false, errors.New("unknown pool")
}

func TestReviewFailedApplyPendingInvalidatesAllPoolsOnOnlyThatNode(t *testing.T) {
	first, shared, other := testBackend(), testBackend(), testBackend()
	shared.pool.ID = "shared"
	other.pool.ID, other.pool.NodeID = "other", "other-node"
	c := New(reviewNodesBackend{first, shared, other}, testProbe(nil))
	ctx := context.Background()
	if err := c.CheckAll(ctx); err != nil {
		t.Fatal(err)
	}
	first.applyErr = errors.New("routing reconciliation failed")
	if err := c.ApplyPending(ctx, "entry"); err == nil {
		t.Fatal("failed explicit apply not reported")
	}
	for _, id := range []string{"pool", "shared"} {
		for _, got := range c.Health(id).Checks {
			if got.State != "unknown" || got.Alive || got.Failures != 0 || got.LastCheck != "" {
				t.Fatalf("pool %s retained stale health after node apply failure: %+v", id, got)
			}
		}
	}
	if err := c.CheckAll(ctx); err == nil {
		t.Fatal("failed node retry not reported")
	}
	for _, got := range c.Health("other").Checks {
		if got.State != "healthy" || !got.Alive {
			t.Fatalf("failed node invalidated another node's health: %+v", got)
		}
	}
}
