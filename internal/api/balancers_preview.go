package api

import (
	"net/http"

	"revhub/internal/model"
)

type balancerPreviewClient struct {
	ID                string `json:"id"`
	Email             string `json:"email"`
	Enabled           bool   `json:"enabled"`
	Expired           bool   `json:"expired"`
	PrimaryTunnelID   string `json:"primary_tunnel_id,omitempty"`
	EffectiveTunnelID string `json:"effective_tunnel_id,omitempty"`
}
type balancerPreviewGroup struct {
	TunnelID      string                  `json:"tunnel_id"`
	TunnelName    string                  `json:"tunnel_name"`
	Count         int                     `json:"count"`
	AssignedCount int                     `json:"assigned_count"`
	Clients       []balancerPreviewClient `json:"clients"`
}

// Read-only desired assignments. Apply status, not this response alone, proves
// that the corresponding routing snapshot has reached the running core.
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
	names := map[string]string{}
	for _, t := range st.Tunnels {
		names[t.ID] = t.Name
	}
	groups := make([]balancerPreviewGroup, len(b.PrimaryTunnelIDs))
	indices := map[string]int{}
	for i, id := range b.PrimaryTunnelIDs {
		groups[i] = balancerPreviewGroup{TunnelID: id, TunnelName: names[id], Clients: []balancerPreviewClient{}}
		indices[id] = i
	}
	fallback := balancerPreviewGroup{TunnelID: b.FallbackTunnelID, TunnelName: names[b.FallbackTunnelID], Clients: []balancerPreviewClient{}}
	blocked := []balancerPreviewClient{}
	var runtime *model.BalancerState
	for i := range st.BalancerStates {
		if st.BalancerStates[i].BalancerID == b.ID {
			runtime = &st.BalancerStates[i]
			break
		}
	}
	clients := st.BalancerClients(*b)
	for i, client := range clients {
		c := balancerPreviewClient{ID: client.ID, Email: client.Email, Enabled: client.Enabled, Expired: client.Expired()}
		home := b.PrimaryTunnelIDs[i%len(groups)]
		target := home
		if runtime != nil {
			home = runtime.Assignments[c.ID]
			target = home
			if override := runtime.Overrides[home]; override != "" {
				target = override
			}
			if home == "" {
				target = "block"
			}
			c.PrimaryTunnelID = home
			c.EffectiveTunnelID = target
		}
		if index, ok := indices[home]; ok {
			groups[index].AssignedCount++
		}
		switch {
		case target == b.FallbackTunnelID:
			fallback.Clients = append(fallback.Clients, c)
			fallback.Count++
		case target == "block" || target == "":
			blocked = append(blocked, c)
		default:
			if index, ok := indices[target]; ok {
				groups[index].Clients = append(groups[index].Clients, c)
				groups[index].Count++
			} else {
				c.EffectiveTunnelID = "block"
				blocked = append(blocked, c)
			}
		}
	}
	mode := "preview"
	if runtime != nil {
		mode = "sticky"
	}
	active := st.ActiveBalancer(b.ID)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"balancer_id": b.ID, "node_id": b.NodeID, "mode": mode, "active": active, "routing_enabled": active, "total_clients": len(clients), "groups": groups, "fallback": fallback, "blocked_clients": blocked})
}
