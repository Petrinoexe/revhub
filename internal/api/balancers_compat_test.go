package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"revhub/internal/model"
)

func TestLegacyStateSavePreservesServerOwnedBalancers(t *testing.T) {
	s, h := balancerTestServer(t)
	s.Apply = nil
	legacy := s.Store.Snapshot() // A tab opened before this feature/configuration existed.
	id := createTestBalancer(t, h)
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "omitted", true: "stale payload"}[stale], func(t *testing.T) {
			bodyState := legacy
			if stale {
				bodyState.Balancers = []model.Balancer{{ID: id, Name: "outdated form"}}
			}
			body, _ := json.Marshal(bodyState)
			w := balancerRequest(h, http.MethodPut, "/api/state", string(body))
			if w.Code != http.StatusOK {
				t.Fatalf("legacy save: %d %s", w.Code, w.Body.String())
			}
			got := s.Store.Snapshot().Balancers
			if len(got) != 1 || got[0].ID != id || got[0].Name != "EU sticky" {
				t.Fatal("ordinary state save overwrote server-owned balancer configuration")
			}
		})
	}
}

func TestCannotRemoveTunnelReferencedByBalancer(t *testing.T) {
	s, h := balancerTestServer(t)
	createTestBalancer(t, h)
	st := s.Store.Snapshot()
	before, _ := json.Marshal(st)
	st.Tunnels = append(st.Tunnels[:1], st.Tunnels[2:]...) // Existing route still uses a, not the removed b.
	body, _ := json.Marshal(st)
	w := balancerRequest(h, http.MethodPut, "/api/state", string(body))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("referenced tunnel deletion: %d", w.Code)
	}
	after, _ := json.Marshal(s.Store.Snapshot())
	if !bytes.Equal(before, after) || s.Apply.Last().Reason != "" {
		t.Fatal("rejected tunnel deletion changed state or triggered Apply")
	}
}

func TestBalancerCannotBeActivatedAsRouteInStageOne(t *testing.T) {
	s, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	st := s.Store.Snapshot()
	st.Routes[0].Outbound = "bal:" + id
	body, _ := json.Marshal(st)
	w := balancerRequest(h, http.MethodPut, "/api/state", string(body))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("stage 1 accepted unsupported live routing: %d", w.Code)
	}
	if s.Apply.Last().Reason != "" {
		t.Fatal("unsupported balancer routing reached Apply")
	}
}

func TestConcurrentLegacySavesDoNotLoseCreatedBalancers(t *testing.T) {
	s, h := balancerTestServer(t)
	s.Apply = nil
	legacy, _ := json.Marshal(s.Store.Snapshot())
	const requests = 8
	var wg sync.WaitGroup
	codes := make([]int, requests*2)
	for i := 0; i < requests; i++ {
		wg.Add(2)
		go func(index int) {
			defer wg.Done()
			codes[index*2] = balancerRequest(h, http.MethodPost, "/api/balancers", newBalancerJSON).Code
		}(i)
		go func(index int) {
			defer wg.Done()
			codes[index*2+1] = balancerRequest(h, http.MethodPut, "/api/state", string(legacy)).Code
		}(i)
	}
	wg.Wait()
	for i, code := range codes {
		want := http.StatusOK
		if i%2 == 0 {
			want = http.StatusCreated
		}
		if code != want {
			t.Fatalf("request %d failed with %d", i, code)
		}
	}
	if got := len(s.Store.Snapshot().Balancers); got != requests {
		t.Fatalf("concurrent saves lost balance configuration: got %d want %d", got, requests)
	}
}
