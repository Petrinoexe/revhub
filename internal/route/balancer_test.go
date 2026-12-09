package route

import (
	"encoding/json"
	"strings"
	"testing"

	"revhub/internal/model"
)

func stickyRouteState() model.State {
	st := model.State{Nodes: []model.Node{{ID: "hub"}, {ID: "exit"}}, Inbounds: []model.Inbound{{ID: "in", NodeID: "hub", Tag: "users", Kind: model.InboundVLESS, Security: "none", Port: 30001, Enabled: true}}, Clients: []model.Client{{ID: "one", Email: "one@example.org", Enabled: true, Inbounds: []string{"in"}}, {ID: "two", Email: "two@example.org", Enabled: true, Inbounds: []string{"in"}}}}
	for i, id := range []string{"a", "b", "r"} {
		st.Tunnels = append(st.Tunnels, model.Tunnel{ID: id, Name: id, FromNode: "hub", ToNode: "exit", Kind: model.TunnelVLESS, Security: "none", ListenPortT: 31000 + i, Enabled: true})
	}
	st.Balancers = []model.Balancer{{ID: "pool", Name: "Pool", NodeID: "hub", PrimaryTunnelIDs: []string{"a", "b"}, FallbackTunnelID: "r"}}
	st.Routes = []model.Rule{{ID: "bypass", NodeID: "hub", Enabled: true, Domain: []string{"full:bypass.test"}, Outbound: "direct"}, {ID: "bal-rule", NodeID: "hub", Enabled: true, Inbound: []string{"users"}, Domain: []string{"domain:example.org"}, Port: "443", Network: "tcp", Outbound: "bal:pool"}, {ID: "default", NodeID: "hub", Enabled: true, Outbound: "direct"}}
	st.Normalize()
	return st
}

func TestBalancerDryRunWireGuardTranslatesSourceIntoAccountBeforeUserFilter(t *testing.T) {
	st := stickyRouteState()
	st.Inbounds[0].Kind = model.InboundWireGuard
	st.Routes[1].User = []string{"one@example.org"}
	st.Normalize()
	if err := st.SetBalancerTarget("pool", "a", "r"); err != nil {
		t.Fatal(err)
	}
	q := Query{Node: "hub", Inbound: "users", Domain: "example.org", Port: "443", Network: "tcp"}
	raw, _ := json.Marshal(map[string]string{"source": strings.TrimSuffix(st.Clients[0].WireGuard["in"].Address, "/32")})
	if err := json.Unmarshal(raw, &q); err != nil {
		t.Fatal(err)
	}
	if d := Check(st, q); d.Outbound != "tun:r" {
		t.Fatalf("WG source identity lost: %+v", d)
	}
	q.User = "two@example.org"
	if d := Check(st, q); d.Outbound != "tun:r" {
		t.Fatalf("source must override synthetic email: %+v", d)
	}
	raw, _ = json.Marshal(map[string]string{"source": "10.88.0.199"})
	_ = json.Unmarshal(raw, &q)
	if d := Check(st, q); d.Outbound != "direct" {
		t.Fatalf("filtered rule matched unknown peer: %+v", d)
	}
	st.Routes[1].User = nil
	if d := Check(st, q); d.Outbound != "block" {
		t.Fatalf("unfiltered unknown peer did not block: %+v", d)
	}
}

func TestBalancerDryRunNeverTreatsVirtualTagAsImplicitEgress(t *testing.T) {
	st := stickyRouteState()
	st.Routes = nil
	st.Inbounds[0].Kind = model.InboundWireGuard
	st.Normalize()
	st.Inbounds[0].Egress = "bal:pool"
	st.Clients[0].Egress = "bal:pool"
	if d := Check(st, Query{Node: "hub", Inbound: "users", User: "one@example.org"}); d.Outbound != "direct" {
		t.Fatalf("implicit virtual egress accepted: %+v", d)
	}
}

func TestBalancerDryRunReportsEffectivePhysicalTunnelAndBlocksMissingIdentity(t *testing.T) {
	st := stickyRouteState()
	if err := st.SetBalancerTarget("pool", "a", "r"); err != nil {
		t.Fatal(err)
	}
	q := Query{Node: "hub", Inbound: "users", User: "one@example.org", Domain: "example.org", Port: "443", Network: "tcp"}
	if d := Check(st, q); d.Outbound != "tun:r" {
		t.Fatalf("effective fallback missing: %+v", d)
	}
	q.User = "two@example.org"
	if d := Check(st, q); d.Outbound != "tun:b" {
		t.Fatalf("other home changed: %+v", d)
	}
	q.User = "unknown"
	if d := Check(st, q); d.Outbound != "block" || !d.Matched {
		t.Fatalf("unknown identity fell through direct: %+v", d)
	}
	q.User = "one@example.org"
	delete(st.BalancerStates[0].Assignments, "one")
	if d := Check(st, q); d.Outbound != "block" {
		t.Fatalf("missing assignment leaked: %+v", d)
	}
	q.Domain = "bypass.test"
	if d := Check(st, q); d.Outbound != "direct" {
		t.Fatal("ordered exception ignored")
	}
	q.Domain = "example.org"
	q.Inbound = "foreign"
	if d := Check(st, q); d.Outbound != "direct" {
		t.Fatal("inbound identity boundary ignored")
	}
}
