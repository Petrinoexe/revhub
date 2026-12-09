package model

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Balancer stores tunnel IDs, not mutable names or Xray outbound tags.
// A stored configuration alone does not activate routing.
type Balancer struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	NodeID           string   `json:"node_id"`
	PrimaryTunnelIDs []string `json:"primary_tunnel_ids"`
	FallbackTunnelID string   `json:"fallback_tunnel_id"`
	ProbeURLs        []string `json:"probe_urls,omitempty"`
}

func (b Balancer) Tag() string { return "bal:" + b.ID }

// BalancerState separates permanent homes from explicit failure overrides.
type BalancerState struct {
	BalancerID  string            `json:"balancer_id"`
	Assignments map[string]string `json:"assignments"`
	Overrides   map[string]string `json:"overrides,omitempty"`
}

func (s State) ActiveBalancer(id string) bool {
	for _, b := range s.Balancers {
		if b.ID != id {
			continue
		}
		for _, r := range s.Routes {
			if r.Enabled && r.Outbound == b.Tag() && (r.NodeID == "" || r.NodeID == b.NodeID) {
				return true
			}
		}
	}
	return false
}

// BalancerClients counts accounts, not credentials or live sessions. Disabled
// and expired accounts keep their place; each stable ID occurs once.
func (s State) BalancerClients(b Balancer) []Client {
	ids := map[string]bool{}
	for _, in := range s.Inbounds {
		if in.Enabled && in.NodeID == b.NodeID {
			ids[in.ID] = true
		}
	}
	seen := map[string]bool{}
	var clients []Client
	for _, c := range s.Clients {
		if seen[c.ID] {
			continue
		}
		for _, id := range c.Inbounds {
			if ids[id] {
				clients = append(clients, c)
				seen[c.ID] = true
				break
			}
		}
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].ID < clients[j].ID })
	return clients
}

func (s *State) normalizeBalancers() {
	// Keep runtime while any route (including disabled routes) still references
	// a deleted pool so validation can reject the edit rather than lose homes.
	retained := s.BalancerStates[:0]
	for _, runtime := range s.BalancerStates {
		var pool *Balancer
		for i := range s.Balancers {
			if s.Balancers[i].ID == runtime.BalancerID {
				pool = &s.Balancers[i]
				break
			}
		}
		if pool == nil {
			referenced := false
			for _, r := range s.Routes {
				if r.Outbound == "bal:"+runtime.BalancerID {
					referenced = true
					break
				}
			}
			if referenced {
				retained = append(retained, runtime)
			}
			continue
		}
		local := map[string]bool{}
		for _, in := range s.Inbounds {
			if in.NodeID == pool.NodeID {
				local[in.ID] = true
			}
		}
		keep := map[string]bool{}
		for _, c := range s.Clients {
			for _, id := range c.Inbounds {
				if local[id] {
					keep[c.ID] = true
					break
				}
			}
		}
		for id := range runtime.Assignments {
			if !keep[id] {
				delete(runtime.Assignments, id)
			}
		}
		retained = append(retained, runtime)
	}
	s.BalancerStates = retained
	for _, b := range s.Balancers {
		if len(b.PrimaryTunnelIDs) == 0 {
			continue
		}
		var runtime *BalancerState
		for i := range s.BalancerStates {
			if s.BalancerStates[i].BalancerID == b.ID {
				runtime = &s.BalancerStates[i]
				break
			}
		}
		if runtime == nil {
			if !s.ActiveBalancer(b.ID) {
				continue
			}
			s.BalancerStates = append(s.BalancerStates, BalancerState{BalancerID: b.ID})
			runtime = &s.BalancerStates[len(s.BalancerStates)-1]
		}
		if runtime.Assignments == nil {
			runtime.Assignments = map[string]string{}
		}
		counts := map[string]int{}
		for _, home := range runtime.Assignments {
			counts[home]++
		}
		for _, c := range s.BalancerClients(b) {
			if _, exists := runtime.Assignments[c.ID]; exists {
				continue
			}
			home := b.PrimaryTunnelIDs[0]
			for _, id := range b.PrimaryTunnelIDs[1:] {
				if counts[id] < counts[home] {
					home = id
				}
			}
			runtime.Assignments[c.ID] = home
			counts[home]++
		}
	}
}

func hasTunnelID(ids []string, id string) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

// BalancerTarget always returns a physical outbound or block. Missing/invalid
// persistent identities must never fall back to the default direct outbound.
func (s State) BalancerTarget(balancerID, clientID string) string {
	for _, b := range s.Balancers {
		if b.ID != balancerID {
			continue
		}
		for _, runtime := range s.BalancerStates {
			if runtime.BalancerID != b.ID {
				continue
			}
			home := runtime.Assignments[clientID]
			if !hasTunnelID(b.PrimaryTunnelIDs, home) {
				return TagBlock
			}
			target := home
			if override, exists := runtime.Overrides[home]; exists {
				target = override
			}
			if target == TagBlock {
				return TagBlock
			}
			if target != home && target != b.FallbackTunnelID {
				return TagBlock
			}
			for _, tunnel := range s.Tunnels {
				if tunnel.ID == target && tunnel.Enabled && tunnel.FromNode == b.NodeID {
					return tunnel.Tag()
				}
			}
			return TagBlock
		}
	}
	return TagBlock
}

func (s *State) SetBalancerTarget(balancerID, primaryID, targetID string) error {
	for _, b := range s.Balancers {
		if b.ID != balancerID {
			continue
		}
		if !hasTunnelID(b.PrimaryTunnelIDs, primaryID) || (targetID != primaryID && targetID != b.FallbackTunnelID && targetID != TagBlock) {
			return fmt.Errorf("балансировщик %s: недопустимое переключение %q → %q", b.Name, primaryID, targetID)
		}
		for i := range s.BalancerStates {
			runtime := &s.BalancerStates[i]
			if runtime.BalancerID != b.ID {
				continue
			}
			if targetID == primaryID {
				delete(runtime.Overrides, primaryID)
				return nil
			}
			if runtime.Overrides == nil {
				runtime.Overrides = map[string]string{}
			}
			runtime.Overrides[primaryID] = targetID
			return nil
		}
		return fmt.Errorf("балансировщик %s: постоянные назначения ещё не созданы", b.Name)
	}
	return fmt.Errorf("балансировщик %q не найден", balancerID)
}

// BalancerInbounds resolves the identity boundary of one virtual route. A
// tunnel inbound has no Client.ID identity and cannot enter a sticky pool.
func (s State) BalancerInbounds(b Balancer, r Rule) ([]Inbound, error) {
	fail := func() ([]Inbound, error) {
		return nil, fmt.Errorf("балансировщик %s: маршрут %s должен выбирать поддерживаемые клиентские инбаунды на узле %s", b.Name, r.ID, b.NodeID)
	}
	if r.NodeID != "" && r.NodeID != b.NodeID {
		return fail()
	}
	var ins []Inbound
	for _, in := range s.Inbounds {
		if in.NodeID != b.NodeID || !in.Enabled {
			continue
		}
		selected := len(r.Inbound) == 0
		for _, tag := range r.Inbound {
			if tag == in.Tag {
				selected = true
			}
		}
		if !selected {
			continue
		}
		if in.Kind != "" && in.Kind != InboundVLESS && in.Kind != InboundWireGuard {
			return fail()
		}
		if in.Kind != InboundWireGuard {
			seen := map[string]string{}
			for _, c := range s.Clients {
				for _, id := range c.Inbounds {
					if id != in.ID {
						continue
					}
					email := strings.ToLower(c.Email)
					if previous, ok := seen[email]; ok && previous != c.ID {
						return nil, fmt.Errorf("балансировщик %s: неоднозначный email %q на инбаунде %s", b.Name, c.Email, in.Tag)
					}
					seen[email] = c.ID
				}
			}
		}
		ins = append(ins, in)
	}
	if len(ins) == 0 {
		return fail()
	}
	for _, tag := range r.Inbound {
		found := false
		for _, in := range ins {
			if in.Tag == tag {
				found = true
			}
		}
		if !found {
			return fail()
		}
	}
	if len(r.Inbound) == 0 {
		for _, tunnel := range s.Tunnels {
			if tunnel.Enabled && tunnel.Kind == TunnelVLESS && tunnel.ToNode == b.NodeID {
				return fail()
			}
		}
	}
	return ins, nil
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
	seenStates := map[string]bool{}
	for _, runtime := range s.BalancerStates {
		if seenStates[runtime.BalancerID] {
			add("балансировщик %s: постоянное состояние дублируется", runtime.BalancerID)
		}
		seenStates[runtime.BalancerID] = true
		var pool *Balancer
		for i := range s.Balancers {
			if s.Balancers[i].ID == runtime.BalancerID {
				pool = &s.Balancers[i]
				break
			}
		}
		if pool == nil {
			add("балансировщик %s: состояние ссылается на удалённый пул", runtime.BalancerID)
			continue
		}
		for clientID, home := range runtime.Assignments {
			if !hasTunnelID(pool.PrimaryTunnelIDs, home) {
				add("балансировщик %s: основной туннель %q всё ещё назначен клиенту %s", pool.Name, home, clientID)
			}
		}
		for home, target := range runtime.Overrides {
			if !hasTunnelID(pool.PrimaryTunnelIDs, home) || (target != home && target != pool.FallbackTunnelID && target != TagBlock) {
				add("балансировщик %s: используемый fallback/основной туннель нельзя изменить (%s → %s)", pool.Name, home, target)
			}
		}
	}
	for _, b := range s.Balancers {
		claim(b.ID, "балансировщик "+b.Name)
		for _, raw := range b.ProbeURLs {
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
				add("балансировщик %s: probe_urls требуют HTTP/HTTPS URL без учётных данных", b.Name)
			}
		}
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
		for _, r := range s.Routes {
			if r.Enabled && r.Outbound == b.Tag() {
				if _, err := s.BalancerInbounds(b, r); err != nil {
					add("%v", err)
				}
			}
		}
	}
}
