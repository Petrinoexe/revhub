package gen

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"revhub/internal/model"
)

func TestWireGuardSniffingRoutesDomainsWithoutReplacingDestination(t *testing.T) {
	for _, ipRules := range []bool{false, true} {
		t.Run(map[bool]string{false: "domains-only", true: "with-ip-rules"}[ipRules], func(t *testing.T) {
			st := wireguardUserState()
			st.Infra = &model.InfraConfig{Enabled: true, NodeID: "hub", Subnet: "10.89.0.0/24"}
			st.Normalize()
			st.Routes = []model.Rule{{ID: "domain", Enabled: true, Domain: []string{"domain:ru.example"}, Outbound: model.TagDirect}}
			if ipRules {
				st.Routes = append(st.Routes, model.Rule{ID: "ip", Enabled: true, IP: []string{"198.51.100.20/32"}, Outbound: model.TagDirect})
			}
			cfg, err := XrayConfig(st, "hub")
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range cfg["inbounds"].([]any) {
				in := item.(map[string]any)
				if in["protocol"] != "wireguard" {
					continue
				}
				sniff, ok := in["sniffing"].(map[string]any)
				if !ok {
					t.Fatal("WG-инбаунд не извлекает домен для правил маршрутизации")
				}
				if sniff["enabled"] != true || sniff["routeOnly"] != true {
					t.Fatalf("нужно определять домен только для маршрута: %v", sniff)
				}
				if !reflect.DeepEqual(sniff["destOverride"], []string{"http", "tls", "quic"}) {
					t.Fatalf("неполный список протоколов: %v", sniff)
				}
				if !reflect.DeepEqual(sniff["ipsExcluded"], []string{"10.89.0.0/24"}) {
					t.Fatalf("инфра должна быть исключена из sniffing: %v", sniff)
				}
				// Необязательный экспорт для живого loopback-прогона настоящим Xray.
				if path := os.Getenv("REVHUB_WG_AUDIT_INBOUND"); path != "" {
					b, err := json.Marshal(in)
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(path, b, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			t.Fatal("нет WG-инбаунда")
		})
	}
}
