package model

import "strings"

// Balancer stores tunnel IDs, not mutable names or Xray outbound tags.
// A stored configuration alone does not activate routing.
type Balancer struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	NodeID           string   `json:"node_id"`
	PrimaryTunnelIDs []string `json:"primary_tunnel_ids"`
	FallbackTunnelID string   `json:"fallback_tunnel_id"`
}

func (s State) validateBalancers(add func(string, ...any), claim func(string, string)) {
	nodes := make(map[string]bool, len(s.Nodes))
	for _, n := range s.Nodes {
		nodes[n.ID] = true
	}
	tunnels := make(map[string]Tunnel, len(s.Tunnels))
	for _, t := range s.Tunnels {
		tunnels[t.ID] = t
	}
	for _, b := range s.Balancers {
		claim(b.ID, "балансировщик "+b.Name)
		if len(b.ID) > 128 || strings.IndexFunc(b.ID, func(c rune) bool {
			return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c))
		}) >= 0 {
			add("балансировщик %q: id должен содержать только буквы, цифры, '.', '_' и '-'", b.Name)
		}
		if strings.TrimSpace(b.Name) == "" {
			add("балансировщик %s: нужно имя", b.ID)
		}
		if !nodes[b.NodeID] {
			add("балансировщик %s: входной узел %q не найден", b.Name, b.NodeID)
		}
		if len(b.PrimaryTunnelIDs) == 0 {
			add("балансировщик %s: выберите хотя бы один основной туннель", b.Name)
		}
		seen := make(map[string]bool, len(b.PrimaryTunnelIDs))
		for _, id := range b.PrimaryTunnelIDs {
			if seen[id] {
				add("балансировщик %s: основной туннель %q указан дважды", b.Name, id)
			}
			seen[id] = true
		}
		if seen[b.FallbackTunnelID] {
			add("балансировщик %s: fallback не может быть основным туннелем", b.Name)
		}
		check := func(id, role string) {
			t, ok := tunnels[id]
			if !ok || id == "" {
				add("балансировщик %s: %s туннель %q не найден", b.Name, role, id)
				return
			}
			if !t.Enabled || t.FromNode != b.NodeID {
				add("балансировщик %s: %s туннель %s должен быть включён и начинаться на узле %s", b.Name, role, t.Name, b.NodeID)
			}
		}
		for _, id := range b.PrimaryTunnelIDs {
			check(id, "основной")
		}
		check(b.FallbackTunnelID, "резервный (fallback)")
	}
}
