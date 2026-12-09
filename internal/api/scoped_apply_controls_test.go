package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"revhub/internal/model"
)

func TestStateSaveContactsOnlyNodesWithChangedArtifacts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*model.State)
		want   []string
		remote []string
	}{
		{"unchanged", func(*model.State) {}, []string{}, []string{}},
		{"metadata only", func(st *model.State) {
			st.Nodes[1].Name = "Renamed exit"
			st.Nodes[1].LatencyMS = 123
			st.Routes[0].Name = "Renamed route"
		}, []string{}, []string{}},
		{"tunnel endpoint", func(st *model.State) {
			st.Tunnels[1].ListenPortT++
		}, []string{"hub", "exit-b"}, []string{"exit-b"}},
		{"exit route", func(st *model.State) {
			st.Routes = append(st.Routes, model.Rule{ID: "exit-rule", NodeID: "exit-b", Enabled: true,
				Outbound: "block", IP: []string{"192.0.2.0/24"}})
		}, []string{"exit-b"}, []string{"exit-b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, h := balancerTestServer(t)
			s.Apply.LocalNode = "hub"
			r := &scopedSaveRemote{}
			s.Apply.Remote = r
			st := s.Store.Snapshot()
			tc.edit(&st)
			body, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			w := balancerRequest(h, http.MethodPut, "/api/state", string(body))
			if w.Code != http.StatusOK {
				t.Fatalf("save: %d %s", w.Code, w.Body.String())
			}
			report := waitScopedSave(t, s)
			got := []string{}
			for _, n := range report.Nodes {
				got = append(got, n.NodeID)
			}
			if !reflect.DeepEqual(got, tc.want) || !reflect.DeepEqual(r.nodes(), tc.remote) {
				t.Fatalf("apply=%v SSH-boundary=%v; want apply=%v SSH=%v", got, r.nodes(), tc.want, tc.remote)
			}
		})
	}
}

func TestActiveBalancerUpdateDoesNotContactExitNodes(t *testing.T) {
	s, h := balancerTestServer(t)
	s.Apply.LocalNode = "hub"
	r := &scopedSaveRemote{}
	s.Apply.Remote = r
	id := createTestBalancer(t, h)
	if err := s.Store.Patch(func(st *model.State) error {
		st.Tunnels = append(st.Tunnels, model.Tunnel{ID: "tun-c", Name: "c", FromNode: "hub", ToNode: "exit-b",
			Kind: model.TunnelVLESS, Security: "none", ListenPortT: 32010, Enabled: true})
		st.Routes[0].Outbound = "bal:" + id
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w := balancerRequest(h, http.MethodPut, "/api/balancers/"+id,
		`{"name":"EU sticky","node_id":"hub","primary_tunnel_ids":["tun-a","tun-b","tun-c"],"fallback_tunnel_id":"tun-r"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	report := waitScopedSave(t, s)
	if len(r.nodes()) != 0 || len(report.Nodes) != 1 || report.Nodes[0].NodeID != "hub" {
		t.Fatalf("balancer update reached exits: report=%+v calls=%v", report, r.nodes())
	}
}
