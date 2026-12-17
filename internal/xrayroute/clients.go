package xrayroute

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
)

// Only additions to existing, otherwise identical listeners are eligible.
// Compare the same account representation that HandlerService returns.
type account struct {
	Type                                         string `json:"_TypedMessage_"`
	ID, Flow, PublicKey, PreSharedKey, KeepAlive string
	AllowedIPs                                   []string
}
type accounts map[string]account
type clientDelta struct {
	tag           string
	before, after accounts
}

const vlessType = "xray.proxy.vless.Account"
const wgType = "xray.proxy.wireguard.PeerConfig"

func hexKey(k string) string {
	b, err := base64.StdEncoding.DecodeString(k)
	if err != nil || len(b) != 32 {
		return ""
	}
	return hex.EncodeToString(b)
}
func stringAt(m map[string]any, k string) string { s, _ := m[k].(string); return s }
func parseUsers(users []any, field string) (accounts, bool) {
	out := accounts{}
	seen := map[string]bool{}
	for _, u := range users {
		m, _ := u.(map[string]any)
		email := stringAt(m, "email")
		key := strings.ToLower(email)
		if email == "" || seen[key] || strings.HasPrefix(email, "tunnel:") {
			return nil, false
		}
		seen[key] = true
		a := account{}
		if field == "clients" {
			a.Type = vlessType
			a.ID = stringAt(m, "id")
			a.Flow = stringAt(m, "flow")
			key = "id:" + strings.ToLower(a.ID)
			if len(a.ID) != 36 || seen[key] || len(m) != 2+optional(a.Flow) {
				return nil, false
			}
		} else {
			a.Type = wgType
			a.PublicKey = hexKey(stringAt(m, "publicKey"))
			a.PreSharedKey = hexKey(stringAt(m, "preSharedKey"))
			key = "pub:" + a.PublicKey
			ips, _ := m["allowedIPs"].([]any)
			ka, ok := m["keepAlive"].(float64)
			if len(ips) != 1 || a.PublicKey == "" || seen[key] || !ok || ka < 1 || ka > 65535 || ka != float64(int(ka)) || m["level"] != float64(0) || len(m) != 5+optional(a.PreSharedKey) {
				return nil, false
			}
			ip, ok := ips[0].(string)
			p, err := netip.ParsePrefix(ip)
			if !ok || err != nil || !p.IsSingleIP() || seen["ip:"+p.String()] {
				return nil, false
			}
			seen["ip:"+p.String()] = true
			a.AllowedIPs = []string{p.String()}
			a.KeepAlive = strconv.Itoa(int(ka))
		}
		seen[key] = true
		out[email] = a
	}
	return out, true
}
func optional(s string) int {
	if s != "" {
		return 1
	}
	return 0
}
func subset(a, b accounts) bool {
	for k, v := range a {
		if w, ok := b[k]; !ok || !reflect.DeepEqual(v, w) {
			return false
		}
	}
	return true
}
func additions(old, next map[string]any) ([]clientDelta, bool) {
	a, _, err := splitProbes(old)
	if err != nil {
		return nil, false
	}
	b, _, err := splitProbes(next)
	if err != nil || len(a) != len(b) {
		return nil, false
	}
	var changes []clientDelta
	seen := map[string]bool{}
	for i, v := range a {
		left := v.(map[string]any)
		right := b[i].(map[string]any)
		tag := stringAt(left, "tag")
		if tag == "" || seen[tag] {
			return nil, false
		}
		seen[tag] = true
		if reflect.DeepEqual(left, right) {
			continue
		}
		field := "clients"
		switch left["protocol"] {
		case "wireguard":
			field = "peers"
		case "vless":
		default:
			return nil, false
		}
		l, _ := left["settings"].(map[string]any)
		r, _ := right["settings"].(map[string]any)
		lu, ok := l[field].([]any)
		if !ok {
			return nil, false
		}
		ru, ok := r[field].([]any)
		if !ok || len(ru) <= len(lu) {
			return nil, false
		}
		settings := maps.Clone(r)
		settings[field] = lu
		copyIn := maps.Clone(right)
		copyIn["settings"] = settings
		if !reflect.DeepEqual(left, copyIn) {
			return nil, false
		}
		before, ok := parseUsers(lu, field)
		if !ok {
			return nil, false
		}
		after, ok := parseUsers(ru, field)
		if !ok || !subset(before, after) {
			return nil, false
		}
		// Even a field not exposed by the API must not change on an existing user.
		previous := map[string]any{}
		for _, u := range lu {
			previous[u.(map[string]any)["email"].(string)] = u
		}
		for _, u := range ru {
			if o, exists := previous[u.(map[string]any)["email"].(string)]; exists && !reflect.DeepEqual(o, u) {
				return nil, false
			}
		}
		changes = append(changes, clientDelta{tag, before, after})
	}
	return changes, true
}
func (x XrayCLI) liveAccounts(server, tag string) (accounts, error) {
	data, err := x.run("api", "inbounduser", "--server="+server, "-tag="+tag)
	var resp struct {
		Users []struct {
			Email   string
			Account account
		}
	}
	if err != nil || json.Unmarshal(data, &resp) != nil {
		return nil, fmt.Errorf("не удалось проверить клиентов %s", tag)
	}
	out := accounts{}
	for _, u := range resp.Users {
		if _, ok := out[u.Email]; ok || u.Email == "" {
			return nil, errors.New("повторяющийся или пустой email в Xray")
		}
		out[u.Email] = u.Account
	}
	return out, nil
}

// Check the entire affected listener. A foreign account or changed key must
// never be overwritten, including during crash recovery.
func (x XrayCLI) clientState(server string, ds []clientDelta) (before, after bool, err error) {
	before, after = true, true
	for _, d := range ds {
		live, e := x.liveAccounts(server, d.tag)
		if e != nil {
			return false, false, e
		}
		if !subset(d.before, live) || !subset(live, d.after) {
			return false, false, fmt.Errorf("состав клиентов %s отличается от ожидаемого", d.tag)
		}
		before = before && len(live) == len(d.before)
		after = after && len(live) == len(d.after)
	}
	return
}
func (x XrayCLI) syncClients(server string, ds []clientDelta, rollback bool) error {
	for _, d := range ds {
		live, err := x.liveAccounts(server, d.tag)
		if err != nil {
			return err
		}
		if !subset(d.before, live) || !subset(live, d.after) {
			return errors.New("неожиданное изменение клиентов Xray")
		}
		for email, a := range d.after {
			if _, old := d.before[email]; old {
				continue
			}
			_, exists := live[email]
			if exists != rollback {
				continue
			}
			if err := x.alterUser(server, d.tag, email, a, rollback); err != nil {
				return fmt.Errorf("изменение клиентов %s: %w", d.tag, err)
			}
		}
	}
	before, after, err := x.clientState(server, ds)
	if err != nil {
		return err
	}
	if (rollback && !before) || (!rollback && !after) {
		return errors.New("Xray не подтвердил изменение клиентов")
	}
	return nil
}