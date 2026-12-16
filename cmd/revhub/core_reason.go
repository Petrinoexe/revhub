package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"revhub/internal/xrayroute"
	"strings"
)

// Diagnostics only: classification and the explicit restart gate stay separate.
// Never put arbitrary config values, tags, addresses or credentials in the report.
func coreReason(previous, candidate []byte) error {
	type inbound struct {
		Tag, Protocol string
		Settings      struct{ Peers, Clients []json.RawMessage }
	}
	var old, next struct{ Inbounds []inbound }
	_ = json.Unmarshal(previous, &old)
	_ = json.Unmarshal(candidate, &next)
	var parts []string
	for _, a := range old.Inbounds {
		for _, b := range next.Inbounds {
			if a.Tag != b.Tag || a.Protocol != b.Protocol {
				continue
			}
			var left, right []json.RawMessage
			var label string
			switch a.Protocol {
			case "wireguard":
				left, right, label = a.Settings.Peers, b.Settings.Peers, "пиры WireGuard"
			case "vless":
				left, right, label = a.Settings.Clients, b.Settings.Clients, "клиенты VLESS"
			default:
				continue
			}
			if len(left) != len(right) {
				parts = append(parts, fmt.Sprintf("%s: %d → %d", label, len(left), len(right)))
			}
		}
	}
	var a, b map[string]any
	_ = json.Unmarshal(previous, &a)
	_ = json.Unmarshal(candidate, &b)
	for _, k := range []string{"inbounds", "outbounds", "routing", "dns", "policy", "api", "log", "env", "stats"} {
		if k == "routing" {
			for _, m := range []map[string]any{a, b} {
				if r, ok := m[k].(map[string]any); ok {
					delete(r, "rules")
				}
			}
		}
		if !reflect.DeepEqual(a[k], b[k]) {
			parts = append(parts, k)
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "базовые настройки")
	}
	return fmt.Errorf("%w. Отличия от установленного конфига: %s. Одними маршрутами это не применить. Нужен отдельный полный apply с перезапуском Xray; автоматического рестарта не было", xrayroute.ErrCoreChanged, strings.Join(parts, ", "))
}
