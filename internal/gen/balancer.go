package gen

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"revhub/internal/model"
)

func activeBalancerOnNode(st model.State, nodeID string) bool {
	for _, b := range st.Balancers {
		if b.NodeID == nodeID && st.ActiveBalancer(b.ID) {
			return true
		}
	}
	return false
}

func compileBalancerRule(st model.State, r model.Rule, base map[string]any) ([]any, error) {
	var b model.Balancer
	for _, candidate := range st.Balancers {
		if candidate.Tag() == r.Outbound {
			b = candidate
			break
		}
	}
	ins, err := st.BalancerInbounds(b, r)
	if err != nil {
		return nil, err
	}
	var rules []any
	for _, in := range ins {
		groups := map[string][]string{}
		var targets []string
		var identities []string
		identityField := "user"
		if in.Kind == model.InboundWireGuard {
			identityField = "source"
		}
		for _, c := range st.BalancerClients(b) {
			if !c.Enabled || c.Expired() || !contains(c.Inbounds, in.ID) || (len(r.User) > 0 && !contains(r.User, c.Email)) {
				continue
			}
			target := st.BalancerTarget(b.ID, c.ID)
			identity := c.Email
			if in.Kind == model.InboundWireGuard {
				identity = c.WireGuard[in.ID].Address
				if prefix, ok := modelPeerPrefix(identity); !ok || prefix.Bits() != 32 {
					return nil, fmt.Errorf("балансировщик %s: у клиента %s нет IPv4 /32 на инбаунде %s", b.Name, c.ID, in.Tag)
				}
			} else if identity == "" {
				return nil, fmt.Errorf("балансировщик %s: пустой email клиента %s", b.Name, c.ID)
			}
			if _, exists := groups[target]; !exists {
				targets = append(targets, target)
			}
			groups[target] = append(groups[target], identity)
			identities = append(identities, identity)
		}
		for _, target := range targets {
			rule := copyRoutingRule(base)
			rule["inboundTag"] = []string{in.Tag}
			rule["outboundTag"] = target
			delete(rule, "user")
			rule[identityField] = groups[target]
			rule["ruleTag"] = balancerRuleTag(r.ID, in.ID, target)
			rules = append(rules, rule)
		}
		guard := copyRoutingRule(base)
		guard["inboundTag"] = []string{in.Tag}
		guard["outboundTag"] = model.TagBlock
		guard["ruleTag"] = balancerRuleTag(r.ID, in.ID, "guard")
		if in.Kind == model.InboundWireGuard {
			delete(guard, "user")
			// With a User filter only those known peer sources match the original
			// rule. A blanket guard would incorrectly block unrelated WG accounts.
			if len(r.User) > 0 {
				if len(identities) == 0 {
					continue
				}
				guard["source"] = identities
			}
		}
		rules = append(rules, guard)
	}
	return rules, nil
}

func copyRoutingRule(rule map[string]any) map[string]any {
	copy := make(map[string]any, len(rule))
	for key, value := range rule {
		copy[key] = value
	}
	return copy
}

func balancerRuleTag(ruleID, inboundID, target string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + inboundID + "\x00" + target))
	return fmt.Sprintf("revhub:bal:%x", sum[:12])
}

// Content-address non-expanded rules independently of their position. This
// preserves service rule identities as pools/assignments change around them.
func tagRoutingRules(rules []any) {
	seen := map[string]int{}
	for _, raw := range rules {
		rule := raw.(map[string]any)
		if _, ok := rule["ruleTag"]; ok {
			continue
		}
		data, _ := json.Marshal(rule)
		sum := sha256.Sum256(data)
		base := fmt.Sprintf("revhub:rule:%x", sum[:12])
		seen[base]++
		rule["ruleTag"] = fmt.Sprintf("%s:%d", base, seen[base])
	}
}
