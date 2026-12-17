package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPresenceCacheAfterApply(t *testing.T) {
	t0 := time.Now()
	c := presenceCache{started: t0}
	if !c.fresh(t0.Add(time.Second), t0.Add(-time.Second)) || c.fresh(t0.Add(time.Second), t0.Add(time.Millisecond)) || c.fresh(t0.Add(10*time.Second), time.Time{}) {
		t.Fatal("wrong sample lifetime across apply")
	}
}

func TestPresenceIsPrivateAndReadOnly(t *testing.T) {
	s, _ := balancerTestServer(t)
	s.LocalNode = "hub"
	s.NoAuth = false
	w := balancerRequest(s.Handler(), http.MethodGet, "/api/presence", "")
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	s.NoAuth = true
	before, _ := json.Marshal(s.Store.Snapshot())
	w = balancerRequest(s.Handler(), http.MethodGet, "/api/presence", "")
	var r struct {
		Clients map[string]struct {
			Status string `json:"status"`
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Clients["client-1"].Status != "unknown" || strings.Contains(w.Body.String(), "@") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("need private presence JSON, not %s", w.Header().Get("Content-Type"))
	}
	after, _ := json.Marshal(s.Store.Snapshot())
	if string(before) != string(after) || s.Apply.Last().Reason != "" {
		t.Fatal("presence modified node state")
	}
}
func TestPresenceAndHostUI(t *testing.T) {
	runBalancersUIJS(t, `
ST={nodes:[{id:'hub'}],infra:{enabled:true,node_id:'hub'},dns:{root:'lab.test'},infra_peers:[{id:'p',name:'Display',hostname:'db',dns:'9.9.9.9',enabled:true}],clients:[{id:'c',email:'c@test',enabled:true}]};
TAB='infra';renderInfra(element('view'));const html=element('view').innerHTML;
assert.ok(html.includes('Имя хоста') && html.includes('db.lab.test') && !html.includes('DNS пира') && !html.includes('9.9.9.9'));
assert.ok(html.includes('data-presence') && html.includes('hostname'));
setInfraPeer(0,'hostname','store');assert.equal(ST.infra_peers[0].dns,'9.9.9.9');
TAB='clients';renderList(element('view'));assert.ok(element('view').innerHTML.includes('data-presence'));
assert.equal(presenceLabel({status:'pending'}), 'Нет данных');
assert.equal(presenceLabel({status:'online'}), 'В сети');
assert.equal(presenceLabel({status:'offline'}), 'Не в сети');
assert.equal(presenceLabel({status:'disabled'}), 'Выключен');
assert.equal(presenceLabel(null),'Нет данных');
let refreshes=0; schedulePresence=()=>{refreshes++};
responses.push({running:false,nodes:[{ok:true,local:true}]}, ST);
await pollApply();assert.equal(refreshes,1);
`)
}
