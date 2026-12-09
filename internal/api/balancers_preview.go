package api

import (
	"net/http"
	"sort"

	"revhub/internal/model"
)

type balancerPreviewClient struct {
	ID      string `json:"id"`
	Email   string `json:"email"`
	Enabled bool   `json:"enabled"`
	Expired bool   `json:"expired"`
}

type balancerPreviewGroup struct {
	TunnelID   string                  `json:"tunnel_id"`
	TunnelName string                  `json:"tunnel_name"`
	Count      int                     `json:"count"`
	Clients    []balancerPreviewClient `json:"clients"`
}

// previewBalancer is deliberately read-only. These are initial planning groups,
// not persisted sticky assignments and not the current traffic distribution.
func (s *Server) previewBalancer(w http.ResponseWriter, r *http.Request) {
	st := s.Store.Snapshot()
	var b *model.Balancer
	for i := range st.Balancers {
		if st.Balancers[i].ID == r.PathValue("balancer") {
			b = &st.Balancers[i]
			break
		}
	}
	if b == nil {
		writeBalancerError(w, errBalancerNotFound)
		return
	}
	if err := st.Validate(); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	tunnelNames := make(map[string]string, len(st.Tunnels))
	for _, t := range st.Tunnels {
		tunnelNames[t.ID] = t.Name
	}
	groups := make([]balancerPreviewGroup, len(b.PrimaryTunnelIDs))
	for i, id := range b.PrimaryTunnelIDs {
		groups[i] = balancerPreviewGroup{TunnelID: id, TunnelName: tunnelNames[id], Clients: []balancerPreviewClient{}}
	}
	entryInbounds := map[string]bool{}
	for _, in := range st.Inbounds {
		if in.NodeID == b.NodeID && in.Enabled {
			entryInbounds[in.ID] = true
		}
	}
	clients := []balancerPreviewClient{}
	for _, c := range st.Clients {
		for _, id := range c.Inbounds {
			if entryInbounds[id] {
				clients = append(clients, balancerPreviewClient{ID: c.ID, Email: c.Email, Enabled: c.Enabled, Expired: c.Expired()})
				break // A client attached to several entry inbounds is one assignment.
			}
		}
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].ID < clients[j].ID })
	for i, c := range clients {
		g := &groups[i%len(groups)]
		g.Clients = append(g.Clients, c)
		g.Count++
	}
	fallback := balancerPreviewGroup{TunnelID: b.FallbackTunnelID, TunnelName: tunnelNames[b.FallbackTunnelID], Clients: []balancerPreviewClient{}}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"balancer_id": b.ID, "node_id": b.NodeID,
		"mode": "preview", "routing_enabled": false,
		"total_clients": len(clients), "groups": groups, "fallback": fallback,
	})
}
