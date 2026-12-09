package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"

	"revhub/internal/apply"
	"revhub/internal/gen"
	"revhub/internal/model"
	"revhub/internal/store"
)

func balancerTestState() model.State {
	st := model.State{
		Nodes: []model.Node{
			{ID: "hub", Role: "entry", PublicAddr: "hub.example.test"},
			{ID: "exit-a", Role: "exit", PublicAddr: "a.example.test"},
			{ID: "exit-b", Role: "exit", PublicAddr: "b.example.test"},
			{ID: "exit-r", Role: "exit", PublicAddr: "r.example.test"},
		},
		Inbounds: []model.Inbound{
			{ID: "in-vless", NodeID: "hub", Tag: "users", Kind: "vless", Security: "none", Port: 19001, Enabled: true},
			{ID: "in-wg", NodeID: "hub", Tag: "users-wg", Kind: "wireguard", Port: 19002, Enabled: true},
		},
		Routes: []model.Rule{{ID: "existing-route", NodeID: "hub", Outbound: "tun:a", Enabled: true}},
	}
	for i, suffix := range []string{"a", "b", "r"} {
		st.Tunnels = append(st.Tunnels, model.Tunnel{ID: "tun-" + suffix, Name: suffix,
			FromNode: "hub", ToNode: "exit-" + suffix, Kind: model.TunnelVLESS,
			Security: "none", ListenPortT: 32001 + i, Enabled: true})
	}
	for i := 1; i <= 7; i++ {
		st.Clients = append(st.Clients, model.Client{ID: fmt.Sprintf("client-%d", i),
			Email: fmt.Sprintf("client-%d@example.test", i), Enabled: true,
			Inbounds: []string{"in-vless", "in-wg"}})
	}
	st.Normalize()
	return st
}

func balancerTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Replace(balancerTestState()); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: db, NoAuth: true, OutDir: t.TempDir(),
		Apply: &apply.Service{Store: db, Method: "off", OutDir: t.TempDir()}}
	return s, s.Handler()
}

func balancerRequest(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewBufferString(body)))
	return w
}

const newBalancerJSON = `{"name":"EU sticky","node_id":"hub","primary_tunnel_ids":["tun-a","tun-b"],"fallback_tunnel_id":"tun-r"}`

func TestCreateBalancerDoesNotApplyOrChangeExistingConfigs(t *testing.T) {
	s, h := balancerTestServer(t)
	before := s.Store.Snapshot()
	original, _ := json.Marshal(before)
	configs := map[string][]byte{}
	for _, n := range before.Nodes {
		var err error
		configs[n.ID], err = gen.XrayJSON(before, n.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	subscription := balancerRequest(h, http.MethodGet, "/sub/"+before.Clients[0].SubToken, "")
	wg := balancerRequest(h, http.MethodGet, "/api/clients/client-1/wg-conf/in-wg", "")
	w := balancerRequest(h, http.MethodPost, "/api/balancers", newBalancerJSON)
	if w.Code != http.StatusCreated {
		t.Fatalf("create balancer: got %d, want 201: %s", w.Code, w.Body.String())
	}
	var response struct {
		Balancers      []struct{ ID string } `json:"balancers"`
		RoutingEnabled bool                  `json:"routing_enabled"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Balancers) != 1 || response.Balancers[0].ID == "" || response.RoutingEnabled {
		t.Fatal("expected one persisted configuration, not active routing")
	}
	after := s.Store.Snapshot()
	var raw map[string]json.RawMessage
	data, _ := json.Marshal(after)
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	delete(raw, "balancers")
	var oldRaw map[string]json.RawMessage
	_ = json.Unmarshal(original, &oldRaw)
	cleanBefore, _ := json.Marshal(oldRaw)
	cleanAfter, _ := json.Marshal(raw)
	if !bytes.Equal(cleanBefore, cleanAfter) {
		t.Fatal("balancer creation changed unrelated state or client credentials")
	}
	for _, n := range after.Nodes {
		got, err := gen.XrayJSON(after, n.ID)
		if err != nil || !bytes.Equal(got, configs[n.ID]) {
			t.Fatalf("Xray config changed on node %s", n.ID)
		}
	}
	if got := balancerRequest(h, http.MethodGet, "/sub/"+before.Clients[0].SubToken, ""); got.Code != subscription.Code || !bytes.Equal(got.Body.Bytes(), subscription.Body.Bytes()) {
		t.Fatal("client subscription changed")
	}
	if got := balancerRequest(h, http.MethodGet, "/api/clients/client-1/wg-conf/in-wg", ""); got.Code != wg.Code || !bytes.Equal(got.Body.Bytes(), wg.Body.Bytes()) {
		t.Fatal("WireGuard client configuration changed")
	}
	if s.Apply.Last().Reason != "" {
		t.Fatal("configuration-only operation triggered Apply")
	}
}

func TestCreateBalancerReturnsExactCreatedIDWithIdenticalConfigurations(t *testing.T) {
	s, h := balancerTestServer(t)
	var existing model.Balancer
	if err := json.Unmarshal([]byte(newBalancerJSON), &existing); err != nil {
		t.Fatal(err)
	}
	existing.ID = "bal-existing"
	if err := s.Store.Patch(func(st *model.State) error {
		st.Balancers = append(st.Balancers, existing)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	w := balancerRequest(h, http.MethodPost, "/api/balancers", newBalancerJSON)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var response struct {
		Balancers      []model.Balancer `json:"balancers"`
		CreatedID      string           `json:"created_id"`
		RoutingEnabled *bool            `json:"routing_enabled"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	persisted := s.Store.Snapshot().Balancers
	if len(persisted) != 2 || !reflect.DeepEqual(response.Balancers, persisted) {
		t.Fatal("create must preserve the list envelope with both identical configurations")
	}
	var created model.Balancer
	for _, b := range persisted {
		if b.ID != existing.ID {
			created = b
		}
	}
	if created.ID == "" || response.CreatedID != created.ID {
		t.Fatalf("created_id = %q, want exact newly persisted row %q (not existing %q)", response.CreatedID, created.ID, existing.ID)
	}
	want := existing
	want.ID = created.ID
	if !reflect.DeepEqual(created, want) {
		t.Fatal("test requires identical configurations with distinct identities")
	}
	if response.RoutingEnabled == nil || *response.RoutingEnabled {
		t.Fatal("create must explicitly retain routing_enabled:false")
	}
}

func createTestBalancer(t *testing.T, h http.Handler) string {
	t.Helper()
	w := balancerRequest(h, http.MethodPost, "/api/balancers", newBalancerJSON)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var response struct {
		Balancers []model.Balancer `json:"balancers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	return response.Balancers[len(response.Balancers)-1].ID
}

func TestBalancerUpdateDeletePersistWithoutApply(t *testing.T) {
	s, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	body := `{"name":"Renamed","node_id":"hub","primary_tunnel_ids":["tun-b"],"fallback_tunnel_id":"tun-r"}`
	w := balancerRequest(h, http.MethodPut, "/api/balancers/"+id, body)
	if w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	got := s.Store.Snapshot().Balancers
	if len(got) != 1 || got[0].ID != id || got[0].Name != "Renamed" || !reflect.DeepEqual(got[0].PrimaryTunnelIDs, []string{"tun-b"}) {
		t.Fatal("edit did not preserve the ID and persist new settings")
	}
	path := filepath.Join(t.TempDir(), "state.json")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Replace(s.Store.Snapshot()); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(path)
	if err != nil || !reflect.DeepEqual(reopened.Snapshot().Balancers, got) {
		t.Fatal("balancer settings did not survive reopen")
	}
	w = balancerRequest(h, http.MethodDelete, "/api/balancers/"+id, "")
	if w.Code != http.StatusOK || len(s.Store.Snapshot().Balancers) != 0 {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if s.Apply.Last().Reason != "" {
		t.Fatal("balancer CRUD triggered Apply")
	}
}

func TestBalancerFailedWritesLeaveStateUnchanged(t *testing.T) {
	s, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	before, _ := json.Marshal(s.Store.Snapshot())
	cases := []struct {
		method, path, body string
		code               int
	}{
		{http.MethodPost, "/api/balancers", `{"name":"invalid"}`, http.StatusUnprocessableEntity},
		{http.MethodPost, "/api/balancers", newBalancerJSON + ` {}`, http.StatusBadRequest},
		{http.MethodPost, "/api/balancers", `{"active":true}`, http.StatusBadRequest},
		{http.MethodPut, "/api/balancers/" + id, `{"name":"invalid"}`, http.StatusUnprocessableEntity},
		{http.MethodPut, "/api/balancers/" + id, `{"id":"other","name":"EU sticky","node_id":"hub","primary_tunnel_ids":["tun-a"],"fallback_tunnel_id":"tun-r"}`, http.StatusUnprocessableEntity},
		{http.MethodPut, "/api/balancers/missing", newBalancerJSON, http.StatusNotFound},
		{http.MethodDelete, "/api/balancers/missing", "", http.StatusNotFound},
	}
	for _, tc := range cases {
		w := balancerRequest(h, tc.method, tc.path, tc.body)
		if w.Code != tc.code {
			t.Errorf("%s %s: got %d want %d: %s", tc.method, tc.path, w.Code, tc.code, w.Body.String())
		}
		after, _ := json.Marshal(s.Store.Snapshot())
		if !bytes.Equal(before, after) {
			t.Fatal("failed request mutated stored state")
		}
	}
}

func TestBalancerEndpointsRequirePanelAuthentication(t *testing.T) {
	s, _ := balancerTestServer(t)
	s.NoAuth = false
	h := s.Handler()
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/balancers"}, {http.MethodPost, "/api/balancers"},
		{http.MethodPut, "/api/balancers/test"}, {http.MethodDelete, "/api/balancers/test"},
		{http.MethodGet, "/api/balancers/test/preview"},
	} {
		if w := balancerRequest(h, tc.method, tc.path, newBalancerJSON); w.Code != http.StatusUnauthorized {
			t.Errorf("unprotected endpoint: %s %s", tc.method, tc.path)
		}
	}
}
