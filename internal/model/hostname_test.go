package model

import "testing"

func TestLegacyInfraHostnames(t *testing.T) {
	for _, root := range []string{"", "lab.test"} {
		t.Run("zone="+root, func(t *testing.T) {
			st := State{
				Nodes: []Node{{ID: "hub"}},
				Infra: &InfraConfig{Enabled: true, NodeID: "hub"},
				DNS:   &DNSConfig{Root: root},
				InfraPeers: []InfraPeer{
					{Name: "DB Server", Hostname: "db server", Enabled: true},
					{Name: "Сервер", Hostname: "сервер", ID: "infra_2", Enabled: true},
					{Name: "DB--03", Hostname: "db--03", Enabled: true},
					{Name: "Backup Server", Hostname: "custom", Enabled: true},
				},
			}
			st.Normalize()
			if err := st.Validate(); err != nil {
				t.Fatal(err)
			}
			for i, want := range []string{"db-server", "infra-2", "db--03", "custom"} {
				if got := st.InfraPeers[i].Hostname; got != want {
					t.Errorf("peer %d: got %q, want %q", i, got, want)
				}
			}
			st.InfraPeers[0].Hostname = "other name"
			st.Normalize()
			if st.Validate() == nil {
				t.Fatal("accepted unrelated invalid hostname")
			}
		})
	}
}

func TestInfraHostnameForZone(t *testing.T) {
	st := State{Nodes: []Node{{ID: "hub"}}, Infra: &InfraConfig{Enabled: true, NodeID: "hub"}, DNS: &DNSConfig{Root: "lab.test"}, InfraPeers: []InfraPeer{{Name: "DB server", Enabled: true, Hostname: "DB-01"}, {Name: "Backup", Enabled: true, Hostname: "backup", DNS: "9.9.9.9"}}}
	st.Normalize()
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	if st.InfraPeers[0].Hostname != "db-01" || DNSRecords(st, "hub")[1].Name != "db-01.lab.test" {
		t.Fatal("wrong host label")
	}
	for _, invalid := range []string{"DB-01", "panel", "host.local", "bad name", "-host", "10.0.0.1", "host\nother"} {
		st.InfraPeers[1].Hostname = invalid
		st.Normalize()
		if st.Validate() == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
	st.InfraPeers[1].Hostname = ""
	st.Normalize()
	if st.InfraPeers[1].Hostname != "backup" || st.InfraPeers[1].DNS != "9.9.9.9" {
		t.Fatal("fallback or resolver lost")
	}
}
