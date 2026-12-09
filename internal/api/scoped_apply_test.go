package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"revhub/internal/apply"
)

// Records transport entry, not a successful Xray deployment. An unchanged node
// must never get as far as this boundary (and therefore never open SSH).
type scopedSaveRemote struct {
	mu    sync.Mutex
	calls []string
}

func (r *scopedSaveRemote) Deploy(id string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, id)
	return "transport test double", nil
}

func (r *scopedSaveRemote) nodes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.calls...)
}

func waitScopedSave(t *testing.T, s *Server) apply.Report {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		report := s.Apply.Last()
		if !report.Running {
			return report
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("apply did not finish")
	return apply.Report{}
}

func TestHubRouteSaveDoesNotContactUnchangedExits(t *testing.T) {
	s, h := balancerTestServer(t)
	s.Apply.LocalNode = "hub"
	remote := &scopedSaveRemote{}
	s.Apply.Remote = remote
	st := s.Store.Snapshot()
	st.Routes[0].Outbound = "tun:b"
	body, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	w := balancerRequest(h, http.MethodPut, "/api/state", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("save: HTTP %d: %s", w.Code, w.Body.String())
	}
	report := waitScopedSave(t, s)
	if got := remote.nodes(); len(got) != 0 {
		t.Fatalf("hub route save contacted unchanged exits: %v", got)
	}
	if len(report.Nodes) != 1 || report.Nodes[0].NodeID != "hub" || !report.Nodes[0].OK {
		t.Fatalf("expected only hub in apply report: %+v", report)
	}
	if got := s.Store.Snapshot().Clients; !reflect.DeepEqual(got, st.Clients) {
		t.Fatal("route save changed client identities")
	}
}
