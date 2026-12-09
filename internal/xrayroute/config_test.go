package xrayroute

import (
	"encoding/json"
	"testing"
)

func config(target string) []byte {
	return []byte(`{"api":{"tag":"api","services":["HandlerService","RoutingService"]},"inbounds":[{"tag":"api","protocol":"dokodemo-door","listen":"127.0.0.1","port":62789,"settings":{"address":"127.0.0.1"}}],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ruleTag":"api","inboundTag":["api"],"outboundTag":"api"},{"type":"field","ruleTag":"default","network":"tcp,udp","outboundTag":"` + target + `"}]}}`)
}
func mutate(b []byte, fn func(map[string]any)) []byte {
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	fn(c)
	out, _ := json.Marshal(c)
	return out
}
func probeConfig(listen string) map[string]any {
	return map[string]any{"tag": "revhub-probe:t1", "protocol": "socks", "listen": listen, "port": 42001, "settings": map[string]any{"auth": "noauth", "udp": false}}
}
func TestClassifyStrictServiceProbeDelta(t *testing.T) {
	for _, tt := range []struct {
		name string
		fn   func(map[string]any)
		want Change
	}{
		{"service add", func(c map[string]any) { c["inbounds"] = append(c["inbounds"].([]any), probeConfig("127.0.0.1")) }, RoutingOnly},
		{"public probe forbidden", func(c map[string]any) { c["inbounds"] = append(c["inbounds"].([]any), probeConfig("0.0.0.0")) }, CoreChanged},
		{"extra settings forbidden", func(c map[string]any) {
			p := probeConfig("127.0.0.1")
			p["sniffing"] = map[string]any{"enabled": true}
			c["inbounds"] = append(c["inbounds"].([]any), p)
		}, CoreChanged},
		{"public client forbidden", func(c map[string]any) {
			p := probeConfig("127.0.0.1")
			p["tag"] = "client"
			c["inbounds"] = append(c["inbounds"].([]any), p)
		}, CoreChanged},
	} {
		t.Run(tt.name, func(t *testing.T) {
			next := mutate(config("direct"), tt.fn)
			got, err := Classify(config("direct"), next)
			if err != nil || got != tt.want {
				t.Fatalf("Classify=%v,%v want %v", got, err, tt.want)
			}
			back, err := Classify(next, config("direct"))
			if err != nil || back != tt.want {
				t.Fatalf("reverse=%v,%v", back, err)
			}
		})
	}
}
func TestClassifyOnlyRulesOrIdentical(t *testing.T) {
	for _, tt := range []struct {
		name string
		next []byte
		want Change
	}{
		{"same JSON", mutate(config("direct"), func(map[string]any) {}), Unchanged},
		{"rules", config("block"), RoutingOnly},
		{"domain strategy", mutate(config("direct"), func(c map[string]any) { c["routing"].(map[string]any)["domainStrategy"] = "IPOnDemand" }), CoreChanged},
		{"core", mutate(config("direct"), func(c map[string]any) { c["dns"] = map[string]any{"servers": []string{"1.1.1.1"}} }), CoreChanged},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Classify(config("direct"), tt.next)
			if err != nil || got != tt.want {
				t.Fatalf("Classify=%v,%v want %v", got, err, tt.want)
			}
		})
	}
}
