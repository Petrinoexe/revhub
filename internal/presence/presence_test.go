package presence

import (
	"encoding/json"
	"revhub/internal/model"
	"strings"
	"testing"
	"time"
)

const installed = `{"inbounds":[{"protocol":"wireguard","tag":"wg","settings":{"peers":[{"publicKey":"pub1","allowedIPs":["10.88.0.2/32"]},{"publicKey":"pub2","allowedIPs":["10.88.0.3/32"]}]}},{"protocol":"vless","tag":"vless-main","settings":{"clients":[{"id":"uuid-marker","email":"user@example.test"}]}}]}`

func TestInboundTagWithSpaces(t *testing.T) {
	const config = `{"inbounds":[
		{"protocol":"wireguard","tag":"office","settings":{"peers":[{"publicKey":"a","allowedIPs":["10.88.0.2/32"]}]}},
		{"protocol":"wireguard","tag":"office wg","settings":{"peers":[{"publicKey":"b","allowedIPs":["10.88.0.2/32"]}]}}
	]}`
	for _, sep := range []string{" -> ", " >> ", " ==> "} {
		log := "990.123456 host xray[1]: from tcp:10.88.0.2:4001 accepted tcp:example.test:443 [office wg" + sep + "direct]"
		d := observe(time.Unix(1000, 0), []byte(config), []byte(log), nil)
		if got := d.Installed[fingerprint("office wg", "10.88.0.2/32", "b")]; got != 990 {
			t.Errorf("%q: office wg last seen = %d, want 990", sep, got)
		}
		if got := d.Installed[fingerprint("office", "10.88.0.2/32", "a")]; got != 0 {
			t.Errorf("%q: activity misattributed to office at %d", sep, got)
		}
	}
}

func TestLocalActivity(t *testing.T) {
	now := time.Unix(1000, 0)
	st := model.State{Nodes: []model.Node{{ID: "hub"}, {ID: "remote"}}, Inbounds: []model.Inbound{{NodeID: "hub", ID: "iw", Kind: "wireguard", Tag: "wg", Enabled: true}, {NodeID: "hub", ID: "iv", Kind: "vless", Tag: "vless-main", Enabled: true}, {NodeID: "remote", ID: "remote", Kind: "vless", Tag: "other", Enabled: true}}, Infra: &model.InfraConfig{NodeID: "hub", Enabled: true}, InfraPeers: []model.InfraPeer{{ID: "srv", PublicKey: "key1", Enabled: true}, {ID: "idle", PublicKey: "key2", Enabled: true}, {ID: "never", PublicKey: "key3", Enabled: true}, {ID: "missing", PublicKey: "key4", Enabled: true}}, Clients: []model.Client{{ID: "v", Email: "user@example.test", UUID: "uuid-marker", Enabled: true, Inbounds: []string{"iv"}}, {ID: "off", Enabled: false}, {ID: "elsewhere", Enabled: true, Inbounds: []string{"remote"}}}}
	for i, k := range []string{"pub1", "pub2", "changed-key"} {
		var c model.Client
		raw := `{"id":"wg` + k + `","enabled":true,"inbounds":["iw"],"wireguard":{"iw":{"address":"10.88.0.` + string(rune('2'+i%2)) + `/32","public_key":"` + k + `"}}}`
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			t.Fatal(err)
		}
		st.Clients = append(st.Clients, c)
	}
	logs := `990.123456 host xray[1]: 2026/12/16 21:00:00 from tcp:10.88.0.2:4001 accepted tcp:example.test:443 [wg >> exit]
994.100000 host xray[1]: from 203.0.113.42:211 accepted udp:example.test:443 [vless-main -> direct] email: user@example.test
999.100000 host xray[1]: from udp:10.88.0.3:431 rejected udp:example.test:443 [wg -> direct]
999.100000 host xray[1]: from udp:10.88.0.3:432 accepted udp:example.test:443 [other -> direct]
700.000000 host xray[1]: from udp:10.88.0.3:432 accepted udp:example.test:443 [wg -> direct]`
	data := observe(now, []byte(installed), []byte(logs), []byte("key1\t990\nkey2\t700\nkey3\t0\n"))
	report := Summarize(st, "hub", data, now)
	for id, want := range map[string]string{"wgpub1": "online", "wgpub2": "offline", "wgchanged-key": "pending", "v": "online", "off": "disabled", "elsewhere": "unknown"} {
		if got := report.Clients[id].Status; got != want {
			t.Errorf("client %s got %s want %s", id, got, want)
		}
	}
	for id, want := range map[string]string{"srv": "online", "idle": "offline", "never": "offline", "missing": "unknown"} {
		if got := report.Infra[id].Status; got != want {
			t.Errorf("infra %s got %s want %s", id, got, want)
		}
	}
	raw, _ := json.Marshal(data)
	for _, secret := range []string{"example.test", "10.88.", "uuid-marker", "pub1", "key1", "203.0."} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("leak %s", secret)
		}
	}
	unknown := Summarize(st, "hub", observe(now, []byte(installed), nil, nil), now)
	if unknown.Clients["v"].Status != "unknown" || unknown.Infra["srv"].Status != "unknown" {
		t.Fatal("unavailable collectors must not mean offline")
	}
}
