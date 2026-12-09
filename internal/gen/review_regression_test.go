package gen

import (
	"reflect"
	"testing"

	"revhub/internal/model"
)

func TestReviewProbeAvoidsPanelPort(t *testing.T) {
	for _, tc := range []struct {
		name  string
		panel *model.PanelConfig
		first int
	}{
		{"local IPv4 loopback", &model.PanelConfig{NodeID: "hub", Listen: "127.0.0.1:62790"}, 62791},
		{"local IPv4 wildcard", &model.PanelConfig{NodeID: "hub", Listen: "0.0.0.0:62790", Expose: true}, 62791},
		{"local IPv6 loopback", &model.PanelConfig{NodeID: "hub", Listen: "[::1]:62790"}, 62791},
		{"local IPv6 wildcard", &model.PanelConfig{NodeID: "hub", Listen: "[::]:62790", Expose: true}, 62791},
		{"local hostname", &model.PanelConfig{NodeID: "hub", Listen: "localhost:62790"}, 62791},
		{"legacy implicit first node", &model.PanelConfig{Listen: "127.0.0.1:62790"}, 62791},
		{"other node loopback", &model.PanelConfig{NodeID: "exit", Listen: "127.0.0.1:62790"}, 62790},
		{"other node wildcard", &model.PanelConfig{NodeID: "exit", Listen: "[::]:62790", Expose: true}, 62790},
		{"legacy absent panel", nil, 62790},
		{"legacy default listen", &model.PanelConfig{NodeID: "hub"}, 62790},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := stickyState()
			st.Panel = tc.panel
			if tc.panel != nil {
				st.Normalize()
			}
			if err := st.Validate(); err != nil {
				t.Fatal(err)
			}
			if _, err := XrayConfig(st, "hub"); err != nil {
				t.Fatal(err)
			}
			probes := BalancerProbes(st, "hub")
			if len(probes) != 3 {
				t.Fatalf("expected all physical probes: %+v", probes)
			}
			for i, p := range probes {
				if p.Port != tc.first+i {
					t.Fatalf("probe %q port=%d, want %d (panel=%+v)", p.TunnelID, p.Port, tc.first+i, st.Panel)
				}
			}
		})
	}
}

func TestReviewPanelProbeReservationDoesNotAlterUnselectedLegacyConfig(t *testing.T) {
	st := stickyState()
	st.Routes[1].Outbound = "tun:a"
	st.Panel = nil
	before, err := XrayJSON(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	st.Panel = &model.PanelConfig{NodeID: "hub", Listen: "127.0.0.1:62790"}
	after, err := XrayJSON(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || len(BalancerProbes(st, "hub")) != 0 {
		t.Fatal("panel reservation changed a legacy config without a selected pool")
	}
}

func TestReviewProbeCannotBeInterceptedByInfraRoute(t *testing.T) {
	st := stickyState()
	st.Infra = &model.InfraConfig{Enabled: true, NodeID: "hub", Subnet: "10.89.0.0/24"}
	st.Balancers[0].ProbeURLs = []string{"http://10.89.0.2/health"}
	st.Normalize()
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	rules, err := buildRules(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	infraIndex, probeIndex := -1, -1
	for i, raw := range rules {
		r := raw.(map[string]any)
		if r["outboundTag"] == model.TagInfra {
			ips, _ := r["ip"].([]string)
			if len(ips) == 1 && ips[0] == "10.89.0.0/24" {
				infraIndex = i
			}
		}
		tags, _ := r["inboundTag"].([]string)
		if len(tags) == 1 && tags[0] == BalancerProbePrefix+"a" {
			probeIndex = i
		}
	}
	if infraIndex >= 0 && infraIndex < probeIndex {
		t.Fatalf("probe a to configured health URL matches infra rule %d before physical tunnel rule %d, so a failed tunnel is never exercised", infraIndex, probeIndex)
	}
	if infraIndex < 0 || probeIndex < 0 {
		t.Fatal("fixture did not generate both infra and probe routes")
	}
}

func TestReviewProbesFollowAPIBeforeEveryInfraDNSException(t *testing.T) {
	st := stickyState()
	st.Infra = &model.InfraConfig{Enabled: true, NodeID: "hub", Subnet: "10.89.0.0/24"}
	st.DNS = &model.DNSConfig{NodeID: "hub", Root: "infra.test"}
	st.Balancers[0].ProbeURLs = []string{"http://10.89.0.1:53/health", "http://service.infra.test/health"}
	st.Normalize()
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	rules, err := buildRules(st, "hub")
	if err != nil {
		t.Fatal(err)
	}
	api := rules[0].(map[string]any)
	if api["outboundTag"] != apiTag || !reflect.DeepEqual(api["inboundTag"], []string{apiTag}) {
		t.Fatalf("API rule must remain first: %+v", api)
	}
	probes := BalancerProbes(st, "hub")
	for i, probe := range probes {
		r := rules[1+i].(map[string]any)
		if !reflect.DeepEqual(r["inboundTag"], []string{probe.Tag}) || r["outboundTag"] != "tun:"+probe.TunnelID {
			t.Fatalf("probe %s must precede all destination exceptions immediately after API: %+v", probe.Tag, r)
		}
		for _, field := range []string{"domain", "ip", "port", "user", "source", "network"} {
			if r[field] != nil {
				t.Fatalf("physical probe rule was destination-filtered: %+v", r)
			}
		}
	}
	start := 1 + len(probes)
	for i, want := range []string{model.TagInfra, model.TagInfraDNS, model.TagInfra, model.TagInfra} {
		if r := rules[start+i].(map[string]any); r["outboundTag"] != want {
			t.Fatalf("ordinary clients lost infra/DNS priority at %d: %+v", i, r)
		}
	}
	if r := rules[start+4].(map[string]any); !reflect.DeepEqual(r["domain"], st.Routes[0].Domain) {
		t.Fatalf("user rules no longer follow infra exceptions: %+v", r)
	}
}
