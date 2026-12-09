package gen

import (
	"reflect"
	"testing"

	"revhub/internal/model"
)

// Cover transport WireGuard, userspace client WG, infrastructure peers and DNS,
// not only the VLESS-only tunnel fixture used by the HTTP endpoint tests.
func TestConfigurationOnlyBalancerPreservesWireGuardInfraAndDNSArtifacts(t *testing.T) {
	st := model.Demo()
	st.Inbounds = append(st.Inbounds, model.Inbound{ID: "users-wg", NodeID: "hub", Tag: "users-wg",
		Kind: model.InboundWireGuard, Port: 19002, Enabled: true})
	st.Clients[0].Inbounds = append(st.Clients[0].Inbounds, "users-wg")
	st.Tunnels = append(st.Tunnels, model.Tunnel{ID: "fallback", Name: "fallback", FromNode: "hub", ToNode: "exit-eu",
		Kind: model.TunnelVLESS, Security: "none", ListenPortT: 32001, Enabled: true})
	st.Infra = &model.InfraConfig{NodeID: "hub", Enabled: true}
	st.InfraPeers = []model.InfraPeer{{Name: "storage", Enabled: true}}
	st.DNS = &model.DNSConfig{Root: "infra.test", Port: 5353}
	st.Normalize()
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	before := map[string][]File{}
	for _, n := range st.Nodes {
		files, err := Artifacts(st, n.ID)
		if err != nil {
			t.Fatal(err)
		}
		before[n.ID] = files
	}
	st.Balancers = []model.Balancer{{ID: "bal-example", Name: "Unconnected pool", NodeID: "hub",
		PrimaryTunnelIDs: []string{"tun-eu"}, FallbackTunnelID: "fallback"}}
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, n := range st.Nodes {
		files, err := Artifacts(st, n.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before[n.ID], files) {
			t.Fatalf("configuration-only pool changed generated artifacts on %s", n.ID)
		}
	}
}
