package firewall

import (
	"strings"
	"testing"

	"revhub/internal/model"
)

func TestPortsIncludeSSHDNSPanelAndInbounds(t *testing.T) {
	st := model.Demo()
	st.Panel = &model.PanelConfig{Listen: "0.0.0.0:2096", NodeID: "hub", Expose: true}
	ports := Ports(st, "hub")
	joined := strings.Join(ports, ",")
	for _, want := range []string{
		"22/tcp", "53/udp", "53/tcp", "2096/tcp", "443/tcp",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("в списке портов нет %s: %v", want, ports)
		}
	}
}

func TestSSHPortHasSaneFallback(t *testing.T) {
	if p := SSHPort(); p <= 0 || p > 65535 {
		t.Fatalf("SSHPort() = %d", p)
	}
}
