package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func stateWithBalancer() State {
	st := State{Nodes: []Node{{ID: "hub"}, {ID: "exit"}, {ID: "other"}}}
	for i, id := range []string{"a", "b", "r"} {
		st.Tunnels = append(st.Tunnels, Tunnel{ID: id, Name: id, FromNode: "hub", ToNode: "exit",
			Kind: TunnelVLESS, Security: "none", Enabled: true, ListenPortT: 32001 + i})
	}
	st.Balancers = []Balancer{{ID: "bal-test", Name: "Sticky", NodeID: "hub",
		PrimaryTunnelIDs: []string{"a", "b"}, FallbackTunnelID: "r"}}
	st.Normalize()
	return st
}

func TestBalancerValidation(t *testing.T) {
	valid := stateWithBalancer()
	if err := valid.Validate(); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	cases := []struct {
		name string
		edit func(*State)
	}{
		{"missing id", func(s *State) { s.Balancers[0].ID = "" }},
		{"unsafe id", func(s *State) { s.Balancers[0].ID = "bal/a?b" }},
		{"id collision", func(s *State) { s.Balancers[0].ID = "hub" }},
		{"duplicate id", func(s *State) { s.Balancers = append(s.Balancers, s.Balancers[0]) }},
		{"empty name", func(s *State) { s.Balancers[0].Name = "  " }},
		{"unknown node", func(s *State) { s.Balancers[0].NodeID = "missing" }},
		{"no primaries", func(s *State) { s.Balancers[0].PrimaryTunnelIDs = nil }},
		{"duplicate primary", func(s *State) { s.Balancers[0].PrimaryTunnelIDs = []string{"a", "a"} }},
		{"missing primary", func(s *State) { s.Balancers[0].PrimaryTunnelIDs[0] = "missing" }},
		{"disabled primary", func(s *State) { s.Tunnels[0].Enabled = false }},
		{"foreign primary", func(s *State) { s.Tunnels[0].FromNode = "other" }},
		{"missing fallback", func(s *State) { s.Balancers[0].FallbackTunnelID = "" }},
		{"unknown fallback", func(s *State) { s.Balancers[0].FallbackTunnelID = "missing" }},
		{"fallback is primary", func(s *State) { s.Balancers[0].FallbackTunnelID = "a" }},
		{"disabled fallback", func(s *State) { s.Tunnels[2].Enabled = false }},
		{"foreign fallback", func(s *State) { s.Tunnels[2].FromNode = "other" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := stateWithBalancer()
			tc.edit(&st)
			if err := st.Validate(); err == nil {
				t.Fatal("invalid balancer accepted")
			} else if !strings.Contains(err.Error(), "балансировщик") {
				t.Fatalf("failed for an unrelated reason: %v", err)
			}
		})
	}
}

func TestLegacyStateOmitsBalancerConfiguration(t *testing.T) {
	st := Demo()
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"balancers"`) {
		t.Fatal("legacy state must not acquire a new nonempty feature by default")
	}
}
