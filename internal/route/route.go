// Package route — dry-run маршрутизации: какой исходящий получит конкретный
// запрос, и какое правило сработало. Повторяет семантику xray «первый матч»,
// не запуская ядро (см. docs/DECISIONS.md, ADR-5).
//
// Правила с непроверяемыми локально условиями (geoip:/geosite:) не
// останавливают проверку: ответ сообщает и точный матч, и список правил выше,
// которые могут его перехватить. Иначе одна geosite-строка в начале списка
// делала бы dry-run бесполезным.
package route

import (
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"revhub/internal/model"
)

type Query struct {
	Node    string `json:"node"`
	User    string `json:"user"`
	Inbound string `json:"inbound"`
	Domain  string `json:"domain"`
	IP      string `json:"ip"`
	Source  string `json:"source,omitempty"` // WireGuard peer source IP; wins over synthetic User.
	Port    string `json:"port"`
	Network string `json:"network"`
}

type Uncertain struct {
	RuleNum  int    `json:"rule_num"`
	RuleName string `json:"rule_name"`
	Why      string `json:"why"`
}

type Decision struct {
	Matched   bool        `json:"matched"`
	RuleNum   int         `json:"rule_num"` // 1-based, как в UI; 0 = ни одно правило
	RuleName  string      `json:"rule_name"`
	Outbound  string      `json:"outbound"`
	Reason    string      `json:"reason"`
	Uncertain []Uncertain `json:"uncertain,omitempty"`
}

// Check возвращает точный матч и правила-претенденты с непроверяемыми
// условиями, стоящие выше него.
func Check(st model.State, q Query) Decision {
	if addr, port := st.InfraDNSAddress(q.Node); addr != "" {
		if q.IP == addr && q.Port == strconv.Itoa(port) && (q.Network == "tcp" || q.Network == "udp") {
			return Decision{Matched: true, RuleName: "DNS инфраструктуры", Outbound: model.TagInfra,
				Reason: "запрос к адресу и порту dnsmasq идёт через Freedom infra"}
		}
		if q.Port == "53" && (q.Network == "tcp" || q.Network == "udp") {
			for _, in := range st.Inbounds {
				if in.Enabled && in.NodeID == q.Node && in.Tag == q.Inbound {
					return Decision{Matched: true, RuleName: "DNS инфраструктуры", Outbound: model.TagInfraDNS,
						Reason: "клиентский DNS на порту 53 перенаправляется в dnsmasq"}
				}
			}
		}
		if matched, _ := matchDomain([]string{"domain:" + st.DNS.Root}, q.Domain); matched {
			return Decision{Matched: true, RuleName: "зона инфраструктуры", Outbound: model.TagInfra,
				Reason: "имя в зоне " + st.DNS.Root + " разрешается через dnsmasq"}
		}
	}
	// Системное правило xray: инфра-подсеть → freedom infra — стоит в конфиге
	// выше всех пользовательских правил (§5 ТЗ). Проверяем его до их цикла,
	// иначе dry-run врал бы против реального поведения ядра.
	if subnet := st.InfraSubnet(q.Node); subnet != "" && q.IP != "" {
		if _, ipnet, err := net.ParseCIDR(subnet); err == nil && ipnet.Contains(net.ParseIP(q.IP)) {
			return Decision{Matched: true, RuleNum: 0, RuleName: "инфраструктура",
				Outbound: model.TagInfra,
				Reason:   "адрес в инфра-подсети " + subnet + " → freedom infra (приоритет над правилами и блокировкой приватных)"}
		}
	}
	var unc []Uncertain
	num := 0
	for _, r := range st.Routes {
		if !r.Enabled || (r.NodeID != "" && q.Node != "" && r.NodeID != q.Node) {
			continue
		}
		// Правило, чей исходящий на этом узле не существует (например, туннель
		// начинается в другом месте), не рендерится — значит и не матчится.
		if q.Node != "" && !st.ValidTags(q.Node)[r.Outbound] {
			continue
		}
		num++
		outbound := r.Outbound
		query := q
		if strings.HasPrefix(r.Outbound, "bal:") {
			var applicable bool
			outbound, applicable = balancerQueryTarget(st, r, &query)
			if !applicable {
				continue
			}
		}
		ok, unknown, why := match(r, query)
		if !ok {
			continue
		}
		if unknown {
			unc = append(unc, Uncertain{RuleNum: num, RuleName: r.Name, Why: why})
			continue
		}
		return Decision{Matched: true, RuleNum: num, RuleName: r.Name,
			Outbound: outbound, Reason: why, Uncertain: unc}
	}
	// Как и в Xray, сохранённые выходы действуют после явных правил.
	if q.Inbound != "" && q.Node != "" {
		tags := st.ValidTags(q.Node)
		for _, in := range st.Inbounds {
			if !in.Enabled || in.NodeID != q.Node || in.Tag != q.Inbound {
				continue
			}
			if in.Kind == model.InboundWireGuard && q.User != "" {
				for _, c := range st.Clients {
					if _, ok := c.WireGuard[in.ID]; ok && c.Email == q.User &&
						c.Enabled && !c.Expired() && !strings.HasPrefix(c.Egress, "bal:") && tags[c.Egress] {
						return Decision{Matched: true, RuleName: "личный выход " + q.User,
							Outbound: c.Egress, Reason: "нет совпадения в списке маршрутов", Uncertain: unc}
					}
				}
			}
			if !strings.HasPrefix(in.Egress, "bal:") && tags[in.Egress] {
				return Decision{Matched: true, RuleName: "выход сети " + in.Tag,
					Outbound: in.Egress, Reason: "нет совпадения в списке маршрутов", Uncertain: unc}
			}
		}
	}
	return Decision{Matched: false, Outbound: model.TagDirect,
		Reason: "ни одно правило не совпало → сработает заглушка direct", Uncertain: unc}
}

func balancerQueryTarget(st model.State, r model.Rule, q *Query) (string, bool) {
	for _, b := range st.Balancers {
		if b.Tag() != r.Outbound || b.NodeID != q.Node {
			continue
		}
		ins, err := st.BalancerInbounds(b, r)
		if err != nil {
			return model.TagBlock, true
		}
		for _, in := range ins {
			if in.Tag != q.Inbound {
				continue
			}
			requestedUser := q.User
			if in.Kind == model.InboundWireGuard && q.Source != "" {
				q.User = ""
			}
			for _, c := range st.BalancerClients(b) {
				identityMatches := c.Email == requestedUser
				if in.Kind == model.InboundWireGuard && q.Source != "" {
					peer := c.WireGuard[in.ID]
					_, subnet, err := net.ParseCIDR(peer.Address)
					identityMatches = err == nil && subnet.Contains(net.ParseIP(q.Source))
				}
				if c.Enabled && !c.Expired() && contains(c.Inbounds, in.ID) && identityMatches {
					q.User = c.Email
					return st.BalancerTarget(b.ID, c.ID), true
				}
			}
			return model.TagBlock, true
		}
		return model.TagBlock, false
	}
	return model.TagBlock, false
}

func match(r model.Rule, q Query) (ok, unknown bool, why string) {
	var parts []string
	unknownWhy := ""

	if len(r.User) > 0 {
		if q.User == "" || !contains(r.User, q.User) {
			return false, false, ""
		}
		parts = append(parts, "user="+q.User)
	}
	if len(r.Inbound) > 0 {
		if q.Inbound == "" || !contains(r.Inbound, q.Inbound) {
			return false, false, ""
		}
		parts = append(parts, "inbound="+q.Inbound)
	}
	if len(r.Domain) > 0 {
		if q.Domain == "" {
			return false, false, ""
		}
		m, unk := matchDomain(r.Domain, q.Domain)
		if !m && !unk {
			return false, false, ""
		}
		if !m && unk {
			unknownWhy = "domain:geosite"
		}
		parts = append(parts, "domain="+q.Domain)
	}
	if len(r.IP) > 0 {
		switch {
		case q.IP != "":
			m, unk := matchIP(r.IP, q.IP)
			if !m && !unk {
				return false, false, ""
			}
			if !m && unk {
				unknownWhy = "ip:geoip"
			}
			parts = append(parts, "ip="+q.IP)
		case q.Domain != "":
			unknownWhy = "ip:резолвинг Xray"
		default:
			return false, false, ""
		}
	}
	if r.Port != "" {
		if q.Port == "" || !matchPort(r.Port, q.Port) {
			return false, false, ""
		}
		parts = append(parts, "port="+q.Port)
	}
	if r.Network != "" {
		if q.Network == "" || !contains(strings.Split(r.Network, ","), q.Network) {
			return false, false, ""
		}
		parts = append(parts, "network="+q.Network)
	}
	if len(parts) == 0 {
		return true, false, "правило без условий (ловит всё)"
	}
	if unknownWhy != "" {
		return true, true, unknownWhy
	}
	return true, false, strings.Join(parts, ", ")
}

func matchDomain(patterns []string, domain string) (matched, unknown bool) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		switch {
		case strings.HasPrefix(p, "geosite:"):
			unknown = true
		case strings.HasPrefix(p, "full:"):
			if domain == strings.TrimPrefix(p, "full:") {
				matched = true
			}
		case strings.HasPrefix(p, "domain:"):
			d := strings.TrimPrefix(p, "domain:")
			if domain == d || strings.HasSuffix(domain, "."+d) {
				matched = true
			}
		case strings.HasPrefix(p, "regexp:"):
			if re, err := regexp.Compile(strings.TrimPrefix(p, "regexp:")); err == nil && re.MatchString(domain) {
				matched = true
			}
		default:
			if strings.Contains(domain, p) {
				matched = true
			}
		}
		if matched {
			return true, false
		}
	}
	return false, unknown
}

func matchIP(patterns []string, ip string) (matched, unknown bool) {
	addr := net.ParseIP(ip)
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		switch {
		case strings.HasPrefix(strings.TrimPrefix(p, "!"), "geoip:"), strings.HasPrefix(strings.TrimPrefix(p, "!"), "ext:"):
			unknown = true
		case strings.Contains(p, "/"):
			if _, ipnet, err := net.ParseCIDR(p); err == nil && addr != nil && ipnet.Contains(addr) {
				matched = true
			}
		default:
			if addr != nil && net.ParseIP(p) != nil && addr.Equal(net.ParseIP(p)) {
				matched = true
			}
		}
		if matched {
			return true, false
		}
	}
	return false, unknown
}

func matchPort(spec, port string) bool {
	p, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			ab := strings.SplitN(part, "-", 2)
			lo, e1 := strconv.Atoi(strings.TrimSpace(ab[0]))
			hi, e2 := strconv.Atoi(strings.TrimSpace(ab[1]))
			if e1 == nil && e2 == nil && p >= lo && p <= hi {
				return true
			}
			continue
		}
		if v, err := strconv.Atoi(part); err == nil && v == p {
			return true
		}
	}
	return false
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// SortedUncertain — для стабильного вывода в API/UI.
func (d Decision) SortedUncertain() []Uncertain {
	out := append([]Uncertain(nil), d.Uncertain...)
	sort.Slice(out, func(i, j int) bool { return out[i].RuleNum < out[j].RuleNum })
	return out
}
