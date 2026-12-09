package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"revhub/internal/balancing"
	"revhub/internal/model"
)

type apiHealthBackend struct {
	pool    balancing.Pool
	applies int
}

func (b *apiHealthBackend) Pools() []balancing.Pool { return []balancing.Pool{b.pool} }
func (b *apiHealthBackend) Switch(balancing.Pool, string, string, string) (bool, error) {
	return false, nil
}
func (b *apiHealthBackend) Apply(string) error { b.applies++; return nil }

func TestBalancerHealthWithoutControllerIsExplicitlyDisabled(t *testing.T) {
	_, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	w := balancerRequest(h, http.MethodGet, "/api/balancers/"+id+"/health", "")
	var status struct {
		Enabled bool   `json:"enabled"`
		Reason  string `json:"reason"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &status) != nil || status.Enabled || status.Reason == "" {
		t.Fatal("missing honest disabled health status")
	}
	w = balancerRequest(h, http.MethodPost, "/api/balancers/"+id+"/check", "")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled check: %d", w.Code)
	}
}
func TestManualBalancerReturnRequiresHealthyHomeAndPreservesAssignments(t *testing.T) {
	s, _ := balancerTestServer(t)
	s.Apply = nil
	h := s.Handler()
	id := createTestBalancer(t, h)
	if err := s.Store.Patch(func(st *model.State) error { st.Routes[0].Outbound = "bal:" + id; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.Patch(func(st *model.State) error { return st.SetBalancerTarget(id, "tun-a", "tun-r") }); err != nil {
		t.Fatal(err)
	}
	backend := &apiHealthBackend{pool: balancing.Pool{Generation: s.Store.Snapshot().BalancerGeneration, ID: id, NodeID: "hub", Primaries: []string{"tun-a", "tun-b"}, Fallback: "tun-r", Ports: map[string]int{"tun-a": 1, "tun-b": 2, "tun-r": 3}, Targets: map[string]string{"tun-a": "tun-r"}, URLs: []string{"http://local.test/"}}}
	down := true
	s.BalancerHealth = balancing.New(backend, func(_ context.Context, _ string, port int, _ string) error {
		if down && port == 1 {
			return errors.New("home is still down")
		}
		return nil
	})
	if err := s.BalancerHealth.CheckPool(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	before := s.Store.Snapshot()
	body, _ := json.Marshal(before.Clients)
	w := balancerRequest(h, http.MethodPost, "/api/balancers/"+id+"/return", `{"primary_tunnel_ids":["tun-a"]}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("returned to unverified home: %d", w.Code)
	}
	if s.Store.Snapshot().BalancerStates[0].Overrides["tun-a"] != "tun-r" {
		t.Fatal("failed return changed targets")
	}
	down = false
	if err := s.BalancerHealth.CheckPool(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	w = balancerRequest(h, http.MethodPost, "/api/balancers/"+id+"/return", `{"primary_tunnel_ids":["tun-a"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("healthy manual return: %d %s", w.Code, w.Body.String())
	}
	after := s.Store.Snapshot()
	if after.BalancerStates[0].Overrides["tun-a"] != "" {
		t.Fatal("home override not cleared")
	}
	next, _ := json.Marshal(after.Clients)
	if string(body) != string(next) {
		t.Fatal("manual return changed client credentials")
	}
	for client, home := range before.BalancerStates[0].Assignments {
		if after.BalancerStates[0].Assignments[client] != home {
			t.Fatal("manual return reassigned homes")
		}
	}
}
