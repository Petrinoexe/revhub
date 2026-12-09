package api

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"revhub/internal/balancing"
	"revhub/internal/model"
)

func TestReviewManualReturnRejectsMostRecentlyFailedHomeProbe(t *testing.T) {
	s, h := balancerTestServer(t)
	s.Apply = nil
	id := createTestBalancer(t, h)
	if err := s.Store.Patch(func(st *model.State) error { st.Routes[0].Outbound = "bal:" + id; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.Patch(func(st *model.State) error { return st.SetBalancerTarget(id, "tun-a", "tun-r") }); err != nil {
		t.Fatal(err)
	}
	backend := &apiHealthBackend{pool: balancing.Pool{Generation: s.Store.Snapshot().BalancerGeneration, ID: id, NodeID: "hub", Primaries: []string{"tun-a", "tun-b"}, Fallback: "tun-r", Ports: map[string]int{"tun-a": 1, "tun-b": 2, "tun-r": 3}, Targets: map[string]string{"tun-a": "tun-r"}, URLs: []string{"http://local.test/"}}}
	down := false
	s.BalancerHealth = balancing.New(backend, func(_ context.Context, _ string, port int, _ string) error {
		if down && port == 1 {
			return errors.New("home probe cannot open destination")
		}
		return nil
	})
	if err := s.BalancerHealth.CheckPool(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	down = true
	if err := s.BalancerHealth.CheckPool(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	status := s.BalancerHealth.Health(id).Checks[0]
	if status.State != "healthy" || !status.Alive || status.Failures != 1 || status.Error == "" {
		t.Fatalf("latest failure or working-client debounce not exercised: %+v", status)
	}
	w := balancerRequest(h, http.MethodPost, "/api/balancers/"+id+"/return", `{"primary_tunnel_ids":["tun-a"]}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("manual return accepted a failed latest home probe: HTTP=%d state=%s alive=%v failures=%d; working fallback override is now %q", w.Code, status.State, status.Alive, status.Failures, s.Store.Snapshot().BalancerStates[0].Overrides["tun-a"])
	}
	if s.Store.Snapshot().BalancerStates[0].Overrides["tun-a"] != "tun-r" {
		t.Fatal("rejected manual return moved clients off working fallback")
	}
	down = false
	if err := s.BalancerHealth.CheckPool(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	w = balancerRequest(h, http.MethodPost, "/api/balancers/"+id+"/return", `{"primary_tunnel_ids":["tun-a"]}`)
	if w.Code != http.StatusOK || s.Store.Snapshot().BalancerStates[0].Overrides["tun-a"] != "" {
		t.Fatalf("fresh successful sample did not allow explicit return: HTTP=%d %s", w.Code, w.Body.String())
	}
}
