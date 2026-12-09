package model

import (
	"encoding/json"
	"reflect"
	"testing"
)

func activeBalancerState() State {
	st := stateWithBalancer()
	st.Inbounds = []Inbound{{ID: "in", NodeID: "hub", Tag: "vless", Kind: InboundVLESS, Security: "none", Port: 30443, Enabled: true}}
	st.Clients = []Client{{ID: "cl-c", Email: "c", Enabled: true, Inbounds: []string{"in"}}, {ID: "cl-a", Email: "a", Enabled: false, Inbounds: []string{"in"}}, {ID: "cl-b", Email: "b", Enabled: true, ExpiresAt: "2000-01-01T00:00:00Z", Inbounds: []string{"in"}}}
	st.Routes = []Rule{{ID: "route", NodeID: "hub", Enabled: true, Inbound: []string{"vless"}, Outbound: "bal:bal-test"}}
	return st
}

func TestBalancerReconcilePreservesHomesAndPrunesOnlyDeletedOrForeign(t *testing.T) {
	st := activeBalancerState()
	st.Normalize()
	before := map[string]string{}
	for id, home := range st.BalancerStates[0].Assignments {
		before[id] = home
	}
	// New IDs do not shift existing homes, even after rename, order, expiry and restart.
	st.Balancers[0].PrimaryTunnelIDs = []string{"b", "a"}
	st.Tunnels[0].Name = "renamed"
	st.Clients[0].Enabled = false
	st.Clients = append(st.Clients, Client{ID: "0", Email: "new", Inbounds: []string{"in"}})
	raw, _ := json.Marshal(st)
	var reopened State
	if err := json.Unmarshal(raw, &reopened); err != nil {
		t.Fatal(err)
	}
	st = reopened
	st.Normalize()
	for id, home := range before {
		if st.BalancerStates[0].Assignments[id] != home {
			t.Fatalf("home shifted for %s", id)
		}
	}
	if st.BalancerStates[0].Assignments["0"] != "b" {
		t.Fatal("new account did not choose smaller group")
	}
	st.Routes[0].Enabled = false
	st.Inbounds[0].Enabled = false
	st.Normalize()
	if len(st.BalancerStates[0].Assignments) != 4 {
		t.Fatal("temporary disable destroyed assignments")
	}
	// Deleted account c and foreign account b are removed even while inactive.
	st.Clients = st.Clients[1:]
	st.Clients[1].Inbounds = nil
	st.Normalize()
	if len(st.BalancerStates[0].Assignments) != 2 {
		t.Fatalf("stale assignments retained: %+v", st.BalancerStates[0])
	}
	st.Balancers = nil
	st.Routes = nil
	st.Normalize()
	if len(st.BalancerStates) != 0 {
		t.Fatal("deleted unreferenced pool left runtime")
	}
}

func TestBalancerRouteScopeAndIdentity(t *testing.T) {
	st := activeBalancerState()
	st.Normalize()
	if !st.ValidTags("hub")[st.Balancers[0].Tag()] || st.ValidTags("exit")[st.Balancers[0].Tag()] {
		t.Fatal("virtual tag missing or exposed outside entry")
	}
	if err := st.Validate(); err != nil {
		t.Fatalf("valid active route rejected: %v", err)
	}
	tests := []struct {
		name string
		edit func(*State)
	}{
		{"wrong node", func(s *State) { s.Routes[0].NodeID = "exit" }},
		{"unknown inbound", func(s *State) { s.Routes[0].Inbound = []string{"missing"} }},
		{"tunnel inbound", func(s *State) {
			s.Tunnels = append(s.Tunnels, Tunnel{ID: "incoming", Name: "incoming", Kind: TunnelVLESS, FromNode: "exit", ToNode: "hub", Enabled: true, Security: "none", ListenPortT: 31000})
			s.Routes[0].Inbound = []string{"tun:incoming"}
		}},
		{"ambiguous email", func(s *State) { s.Clients[1].Email = s.Clients[0].Email }},
		{"no inbound scope includes tunnel", func(s *State) {
			s.Routes[0].Inbound = nil
			s.Tunnels = append(s.Tunnels, Tunnel{ID: "incoming", Name: "incoming", Kind: TunnelVLESS, FromNode: "exit", ToNode: "hub", Enabled: true, Security: "none", ListenPortT: 31000})
		}},
		{"vless inbound virtual egress", func(s *State) { s.Inbounds[0].Egress = s.Balancers[0].Tag() }},
		{"vless client virtual egress", func(s *State) { s.Clients[0].Egress = s.Balancers[0].Tag() }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := activeBalancerState()
			s.Normalize()
			tc.edit(&s)
			s.Normalize()
			if err := s.Validate(); err == nil {
				t.Fatal("unsafe scope accepted")
			}
		})
	}
}

func TestBalancerTargetsAreOwnHomeFallbackOrBlock(t *testing.T) {
	st := activeBalancerState()
	st.Normalize()
	runtime, ok := any(&st).(interface {
		SetBalancerTarget(string, string, string) error
		BalancerTarget(string, string) string
	})
	if !ok {
		t.Fatal("sticky target API is missing")
	}
	if got := runtime.BalancerTarget("bal-test", "cl-c"); got != "tun:a" {
		t.Fatalf("home=%s", got)
	}
	if err := runtime.SetBalancerTarget("bal-test", "a", "r"); err != nil {
		t.Fatal(err)
	}
	if got := runtime.BalancerTarget("bal-test", "cl-c"); got != "tun:r" {
		t.Fatalf("fallback=%s", got)
	}
	st.Normalize()
	if runtime.BalancerTarget("bal-test", "cl-c") != "tun:r" {
		t.Fatal("Normalize returned healthy fallback home")
	}
	if err := runtime.SetBalancerTarget("bal-test", "a", "b"); err == nil {
		t.Fatal("foreign primary accepted")
	}
	if err := runtime.SetBalancerTarget("missing", "a", "r"); err == nil {
		t.Fatal("missing pool accepted")
	}
	if err := runtime.SetBalancerTarget("bal-test", "r", "block"); err == nil {
		t.Fatal("fallback accepted as home")
	}
	if err := runtime.SetBalancerTarget("bal-test", "a", "block"); err != nil {
		t.Fatal(err)
	}
	if runtime.BalancerTarget("bal-test", "cl-c") != "block" {
		t.Fatal("explicit block ignored")
	}
	if runtime.BalancerTarget("bal-test", "missing") != "block" || runtime.BalancerTarget("missing", "cl-c") != "block" {
		t.Fatal("missing assignment must block")
	}
	if err := runtime.SetBalancerTarget("bal-test", "a", "a"); err != nil {
		t.Fatal(err)
	}
	if len(st.BalancerStates[0].Overrides) != 0 {
		t.Fatal("explicit home return must clear override")
	}
	st.Tunnels[0].Name = "new-name"
	if runtime.BalancerTarget("bal-test", "cl-c") != "tun:new-name" {
		t.Fatal("target depends on stale tunnel name")
	}
}

func TestBalancerRejectsEditsThatInvalidatePersistentHomesOrUsedFallback(t *testing.T) {
	tests := []struct {
		name string
		edit func(*State)
	}{
		{"remove assigned primary", func(s *State) { s.Balancers[0].PrimaryTunnelIDs = []string{"b"} }},
		{"change used fallback", func(s *State) {
			s.Balancers[0].FallbackTunnelID = "new-r"
			s.Tunnels = append(s.Tunnels, Tunnel{ID: "new-r", Name: "new-r", FromNode: "hub", ToNode: "exit", Kind: TunnelVLESS, Security: "none", Enabled: true, ListenPortT: 31000})
		}},
		{"foreign override", func(s *State) { s.BalancerStates[0].Overrides["a"] = "b" }},
		{"foreign override key", func(s *State) { s.BalancerStates[0].Overrides["unknown"] = "r" }},
		{"duplicate runtime", func(s *State) { s.BalancerStates = append(s.BalancerStates, s.BalancerStates[0]) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := activeBalancerState()
			s.Normalize()
			if err := s.SetBalancerTarget("bal-test", "a", "r"); err != nil {
				t.Fatal(err)
			}
			tc.edit(&s)
			s.Normalize()
			if err := s.Validate(); err == nil {
				t.Fatal("edit discarded/invalidated a persistent home or used fallback")
			}
		})
	}
	// A removed pool remains invalid even if its remaining route is disabled.
	s := activeBalancerState()
	s.Normalize()
	s.Balancers = nil
	s.Routes[0].Enabled = false
	s.Normalize()
	if len(s.BalancerStates) != 1 || s.Validate() == nil {
		t.Fatal("referenced pool deletion silently accepted")
	}
}

func TestBalancerProbeURLsValidateHTTPWithoutCredentials(t *testing.T) {
	for _, url := range []string{"ftp://example.com/", "http://user:pass@example.com/", "http:///path", "https://example.com/\nnext"} {
		t.Run(url, func(t *testing.T) {
			s := stateWithBalancer()
			raw, _ := json.Marshal(map[string]any{"id": "bal-test", "name": "Sticky", "node_id": "hub", "primary_tunnel_ids": []string{"a", "b"}, "fallback_tunnel_id": "r", "probe_urls": []string{url}})
			if err := json.Unmarshal(raw, &s.Balancers[0]); err != nil {
				t.Fatal(err)
			}
			if s.Validate() == nil {
				t.Fatal("unsafe probe URL accepted")
			}
		})
	}
	s := stateWithBalancer()
	raw := []byte(`{"probe_urls":["https://example.com/check","http://example.org:8080/a?b=c"]}`)
	if err := json.Unmarshal(raw, &s.Balancers[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s.Balancers[0])
	var fields map[string]any
	_ = json.Unmarshal(b, &fields)
	if fields["probe_urls"] == nil {
		t.Fatal("probe URLs not persisted")
	}
}

func TestBalancerPreviouslyActivatedPoolReconcilesWhileRouteDisabled(t *testing.T) {
	s := activeBalancerState()
	s.Normalize()
	s.Routes[0].Enabled = false
	s.Clients = append(s.Clients, Client{ID: "new-client", Email: "new-client", Inbounds: []string{"in"}})
	s.Normalize()
	if s.BalancerStates[0].Assignments["new-client"] != "b" {
		t.Fatal("saved pool failed to reconcile new accounts while inactive")
	}
	fresh := activeBalancerState()
	fresh.Routes[0].Enabled = false
	fresh.Normalize()
	if len(fresh.BalancerStates) != 0 {
		t.Fatal("unselected new pool acquired runtime")
	}
}

func TestConfigRevisionPersistsWithoutNormalizeIncrement(t *testing.T) {
	st := stateWithBalancer()
	if err := json.Unmarshal([]byte(`{"config_revision":17}`), &st); err != nil {
		t.Fatal(err)
	}
	st.Normalize()
	raw, _ := json.Marshal(st)
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	if got["config_revision"] != float64(17) {
		t.Fatal("configuration CAS revision not preserved")
	}
	legacy := stateWithBalancer()
	raw, _ = json.Marshal(legacy)
	var old map[string]any
	_ = json.Unmarshal(raw, &old)
	if old["config_revision"] != nil {
		t.Fatal("zero revision must remain absent")
	}
}

func TestBalancerNormalizeInitialEqualCount(t *testing.T) {
	st := activeBalancerState()
	st.Normalize()
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		States []struct {
			ID          string            `json:"balancer_id"`
			Assignments map[string]string `json:"assignments"`
		} `json:"balancer_states"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.States) != 1 || got.States[0].ID != "bal-test" || !reflect.DeepEqual(got.States[0].Assignments, map[string]string{"cl-a": "a", "cl-b": "b", "cl-c": "a"}) {
		t.Fatalf("persistent sorted assignments missing: %+v", got.States)
	}
}
