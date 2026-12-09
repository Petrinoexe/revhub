package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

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
			// Only balancer metadata is stale here; ordinary core writes use CAS.
			bodyState.ConfigRevision = s.Store.Snapshot().ConfigRevision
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

func TestBalancerRouteActivationPersistsHomesAndSchedulesApply(t *testing.T) {
	s, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	st := s.Store.Snapshot()
	st.Routes[0].Outbound = "bal:" + id
	body, _ := json.Marshal(st)
	w := balancerRequest(h, http.MethodPut, "/api/state", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("balancer route activation: %d %s", w.Code, w.Body.String())
	}
	if s.Apply.Last().Reason != "save" {
		t.Fatal("balancer route did not schedule application")
	}
	for i := 0; i < 200 && s.Apply.Last().Running; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if s.Apply.Last().Running {
		t.Fatal("test application did not finish")
	}
	if got := s.Store.Snapshot().BalancerStates; len(got) != 1 || len(got[0].Assignments) != 7 {
		t.Fatal("activation did not persist sticky homes")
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
		if i%2 == 0 {
			if code != http.StatusCreated {
				t.Fatalf("create %d failed with %d", i, code)
			}
		} else if code != http.StatusOK && code != http.StatusConflict {
			t.Fatalf("ordinary save %d failed with %d", i, code)
		}
	}
	if got := len(s.Store.Snapshot().Balancers); got != requests {
		t.Fatalf("concurrent saves lost balance configuration: got %d want %d", got, requests)
	}
}
