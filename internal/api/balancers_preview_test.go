package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"revhub/internal/model"
)

func TestBalancerPreviewIsBalancedReadOnlyAndDoesNotExposeCredentials(t *testing.T) {
	s, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	if err := s.Store.Patch(func(st *model.State) error {
		st.Clients[1].Enabled = false
		st.Clients[2].ExpiresAt = "2000-01-01T00:00:00Z"
		st.Inbounds = append(st.Inbounds,
			model.Inbound{ID: "foreign-in", NodeID: "exit-a", Tag: "foreign", Kind: "vless", Security: "none", Port: 19003, Enabled: true},
			model.Inbound{ID: "disabled-in", NodeID: "hub", Tag: "disabled", Kind: "vless", Security: "none", Port: 19004},
		)
		st.Clients = append(st.Clients,
			model.Client{ID: "foreign-client", Email: "foreign@example.test", Enabled: true, Inbounds: []string{"foreign-in"}},
			model.Client{ID: "disabled-in-client", Email: "disabled-in@example.test", Enabled: true, Inbounds: []string{"disabled-in"}},
		)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(s.Store.Snapshot())
	w := balancerRequest(h, http.MethodGet, "/api/balancers/"+id+"/preview", "")
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected JSON preview, got %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	var response struct {
		Mode           string `json:"mode"`
		RoutingEnabled bool   `json:"routing_enabled"`
		TotalClients   int    `json:"total_clients"`
		Groups         []struct {
			Count   int `json:"count"`
			Clients []struct {
				ID      string `json:"id"`
				Enabled bool   `json:"enabled"`
				Expired bool   `json:"expired"`
			} `json:"clients"`
		} `json:"groups"`
		Fallback struct {
			Count   int   `json:"count"`
			Clients []any `json:"clients"`
		} `json:"fallback"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Mode != "preview" || response.RoutingEnabled || response.TotalClients != 7 || len(response.Groups) != 2 {
		t.Fatal("preview must be explicitly non-active and include one record per entry client")
	}
	if response.Groups[0].Count != 4 || response.Groups[1].Count != 3 || response.Fallback.Count != 0 || len(response.Fallback.Clients) != 0 {
		t.Fatal("initial distribution must be 4/3, without fallback clients")
	}
	seen := map[string]bool{}
	for _, group := range response.Groups {
		if group.Count != len(group.Clients) {
			t.Fatal("incorrect group total")
		}
		for _, c := range group.Clients {
			if seen[c.ID] {
				t.Fatal("a client was counted once per inbound instead of once per ID")
			}
			seen[c.ID] = true
			if c.ID == "client-2" && c.Enabled {
				t.Fatal("disabled flag lost")
			}
			if c.ID == "client-3" && !c.Expired {
				t.Fatal("expired flag lost")
			}
		}
	}
	for _, c := range s.Store.Snapshot().Clients {
		for _, secret := range []string{c.UUID, c.SubToken} {
			if secret != "" && bytes.Contains(w.Body.Bytes(), []byte(secret)) {
				t.Fatal("preview leaked client credentials")
			}
		}
	}
	after, _ := json.Marshal(s.Store.Snapshot())
	if !bytes.Equal(before, after) {
		t.Fatal("read-only preview wrote state")
	}
	again := balancerRequest(h, http.MethodGet, "/api/balancers/"+id+"/preview", "")
	if !bytes.Equal(w.Body.Bytes(), again.Body.Bytes()) {
		t.Fatal("preview must be deterministic")
	}
	if s.Apply.Last().Reason != "" {
		t.Fatal("preview triggered Apply")
	}
}

func TestBalancerPreviewUsesStableClientIDsNotEmailOrInputOrder(t *testing.T) {
	s, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	read := func() map[string]string {
		t.Helper()
		w := balancerRequest(h, http.MethodGet, "/api/balancers/"+id+"/preview", "")
		var p struct {
			Groups []struct {
				Tunnel  string `json:"tunnel_id"`
				Clients []struct {
					ID string `json:"id"`
				} `json:"clients"`
			} `json:"groups"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
			t.Fatal("missing JSON preview")
		}
		out := map[string]string{}
		for _, g := range p.Groups {
			for _, c := range g.Clients {
				out[c.ID] = g.Tunnel
			}
		}
		return out
	}
	before := read()
	if len(before) != 7 {
		t.Fatal("missing clients")
	}
	if err := s.Store.Patch(func(st *model.State) error {
		for i := range st.Clients {
			st.Clients[i].Email = "renamed-" + st.Clients[i].ID
		}
		for i, j := 0, len(st.Clients)-1; i < j; i, j = i+1, j-1 {
			st.Clients[i], st.Clients[j] = st.Clients[j], st.Clients[i]
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, read()) {
		t.Fatal("rename or ordering changed initial assignment")
	}
}

func TestBalancerPreviewEmptyAndMissing(t *testing.T) {
	s, h := balancerTestServer(t)
	id := createTestBalancer(t, h)
	if err := s.Store.Patch(func(st *model.State) error { st.Clients = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	w := balancerRequest(h, http.MethodGet, "/api/balancers/"+id+"/preview", "")
	var empty struct {
		TotalClients int `json:"total_clients"`
		Groups       []struct {
			Clients []any `json:"clients"`
		} `json:"groups"`
		Fallback struct {
			Clients []any `json:"clients"`
		} `json:"fallback"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &empty); err != nil || w.Code != http.StatusOK || empty.TotalClients != 0 || len(empty.Groups) != 2 || empty.Fallback.Clients == nil {
		t.Fatal("invalid empty preview")
	}
	for _, group := range empty.Groups {
		if group.Clients == nil || len(group.Clients) != 0 {
			t.Fatal("expected an empty client array")
		}
	}
	if w := balancerRequest(h, http.MethodGet, "/api/balancers/missing/preview", ""); w.Code != http.StatusNotFound {
		t.Fatalf("missing preview: %d", w.Code)
	}
}
