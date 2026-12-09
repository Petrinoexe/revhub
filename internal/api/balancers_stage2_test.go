package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"revhub/internal/model"
)

func TestRouteCheckAcceptsWireGuardSourceIdentity(t *testing.T) {
	s, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	if err := s.Store.Patch(func(st *model.State) error {
		st.Routes[0].Outbound = "bal:" + id
		st.Routes[0].Inbound = []string{"users-wg"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st := s.Store.Snapshot()
	c := st.Clients[0]
	source := strings.TrimSuffix(c.WireGuard["in-wg"].Address, "/32")
	w := balancerRequest(h, http.MethodGet, "/api/route-check?node=hub&inbound=users-wg&source="+source+"&ip=8.8.8.8&port=443&network=tcp", "")
	var got struct {
		Outbound string `json:"outbound"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Outbound != st.BalancerTarget(id, c.ID) {
		t.Fatalf("WG source identity was lost in API: %s", w.Body.String())
	}
}

func TestActiveBalancerMetadataRenameDoesNotApplyButProbeSetChangeDoes(t *testing.T) {
	s, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	if err := s.Store.Patch(func(st *model.State) error {
		st.Tunnels = append(st.Tunnels, model.Tunnel{ID: "tun-c", Name: "c", FromNode: "hub", ToNode: "exit-b", Kind: model.TunnelVLESS, Security: "none", ListenPortT: 32010, Enabled: true})
		st.Routes[0].Outbound = "bal:" + id
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rename := `{"name":"Renamed active","node_id":"hub","primary_tunnel_ids":["tun-a","tun-b"],"fallback_tunnel_id":"tun-r"}`
	w := balancerRequest(h, http.MethodPut, "/api/balancers/"+id, rename)
	if w.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", w.Code, w.Body.String())
	}
	if s.Apply.Last().Reason != "" {
		t.Fatal("name-only metadata edit applied the data plane")
	}
	add := `{"name":"Renamed active","node_id":"hub","primary_tunnel_ids":["tun-a","tun-b","tun-c"],"fallback_tunnel_id":"tun-r"}`
	w = balancerRequest(h, http.MethodPut, "/api/balancers/"+id, add)
	if w.Code != http.StatusOK {
		t.Fatalf("add primary: %d %s", w.Code, w.Body.String())
	}
	if s.Apply.Last().Reason != "balancer-config" {
		t.Fatal("changed active probe set did not schedule apply")
	}
	for i := 0; i < 200 && s.Apply.Last().Running; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if s.Apply.Last().Running {
		t.Fatal("test apply did not finish")
	}
}

func TestCoreStateRevisionRejectsStaleBrowserSave(t *testing.T) {
	s, h := balancerTestServer(t)
	s.Apply = nil
	stale := s.Store.Snapshot()
	first := stale
	first.Routes[0].Name = "first accepted edit"
	body, _ := json.Marshal(first)
	w := balancerRequest(h, http.MethodPut, "/api/state", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("first save: %d %s", w.Code, w.Body.String())
	}
	stale.Routes[0].Name = "stale edit must not overwrite"
	body, _ = json.Marshal(stale)
	w = balancerRequest(h, http.MethodPut, "/api/state", string(body))
	if w.Code != http.StatusConflict {
		t.Fatalf("stale save: got %d want409", w.Code)
	}
	if s.Store.Snapshot().Routes[0].Name != "first accepted edit" {
		t.Fatal("stale form overwrote accepted configuration")
	}
}
func TestStateSaveCannotReplaceServerOwnedStickyAssignments(t *testing.T) {
	s, h := balancerTestServer(t)
	s.Apply = nil
	id := createTestBalancer(t, h)
	draft := s.Store.Snapshot()
	draft.Routes[0].Outbound = "bal:" + id
	body, _ := json.Marshal(draft)
	w := balancerRequest(h, http.MethodPut, "/api/state", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", w.Code, w.Body.String())
	}
	saved := s.Store.Snapshot()
	if len(saved.BalancerStates) != 1 || len(saved.BalancerStates[0].Assignments) != 7 {
		t.Fatal("activation did not create persistent homes")
	}
	original := map[string]string{}
	for k, v := range saved.BalancerStates[0].Assignments {
		original[k] = v
	}
	// A stale/hostile form is not allowed to control runtime-owned assignments.
	for client := range saved.BalancerStates[0].Assignments {
		saved.BalancerStates[0].Assignments[client] = "tun-b"
	}
	body, _ = json.Marshal(saved)
	w = balancerRequest(h, http.MethodPut, "/api/state", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("state save: %d %s", w.Code, w.Body.String())
	}
	if !reflect.DeepEqual(original, s.Store.Snapshot().BalancerStates[0].Assignments) {
		t.Fatal("browser replaced server-owned sticky assignments")
	}
}
func TestSavedStickyPreviewReportsFallbackWithoutChangingClientKeys(t *testing.T) {
	s, h := balancerTestServer(t)
	s.Apply = nil
	id := createTestBalancer(t, h)
	before := s.Store.Snapshot().Clients
	if err := s.Store.Patch(func(st *model.State) error { st.Routes[0].Outbound = "bal:" + id; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.Patch(func(st *model.State) error { return st.SetBalancerTarget(id, "tun-a", "tun-r") }); err != nil {
		t.Fatal(err)
	}
	w := balancerRequest(h, http.MethodGet, "/api/balancers/"+id+"/preview", "")
	var p struct {
		Mode           string `json:"mode"`
		RoutingEnabled bool   `json:"routing_enabled"`
		Total          int    `json:"total_clients"`
		Groups         []struct {
			Count    int `json:"count"`
			Assigned int `json:"assigned_count"`
		} `json:"groups"`
		Fallback struct {
			Count int `json:"count"`
		} `json:"fallback"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Mode != "sticky" || !p.RoutingEnabled || p.Total != 7 || len(p.Groups) != 2 || p.Groups[0].Count != 0 || p.Groups[0].Assigned != 4 || p.Groups[1].Count != 3 || p.Fallback.Count != 4 {
		t.Fatalf("incorrect saved sticky/fallback view: %s", w.Body.String())
	}
	if !reflect.DeepEqual(before, s.Store.Snapshot().Clients) {
		t.Fatal("routing-only assignment changed client identities")
	}
}
