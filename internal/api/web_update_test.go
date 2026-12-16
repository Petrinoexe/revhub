package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"revhub/internal/auth"
	"revhub/internal/webupdate"
	"strings"
	"testing"
	"time"
)

func TestWebUpdateGate(t *testing.T) {
	s, _ := balancerTestServer(t)
	s.NoAuth = false
	cred, err := auth.Create(t.TempDir()+"/state.json", "operator", t.Name())
	if err != nil {
		t.Fatal(err)
	}
	s.Auth = cred
	calls := 0
	var status webupdate.Status
	s.Update = &webupdate.Service{Read: func() (webupdate.Status, error) { return status, nil }, Launch: func(context.Context) error {
		calls++
		status = webupdate.Status{ID: "job", Phase: "running", Updated: time.Now()}
		return nil
	}}
	h := s.Handler()
	post := func(login bool, origin, confirm, body string) int {
		req := httptest.NewRequest("POST", "https://hub.test/api/panel/update", strings.NewReader(body))
		req.Header.Set("Origin", origin)
		req.Header.Set("X-Revhub-Confirm", confirm)
		if login {
			req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: cred.NewSession(time.Now())})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	const ok = "https://hub.test"
	const confirm = "update-repair-restart"
	if post(false, ok, confirm, "") != 401 || post(true, "https://other.test", confirm, "") != 403 || post(true, ok, "", "") != 403 || post(true, ok, confirm, "unexpected") != 400 || calls != 0 {
		t.Fatal("missing request checks")
	}
	s.NoAuth = true
	if post(false, ok, confirm, "") != 403 || calls != 0 {
		t.Fatal("debug allowed")
	}
	s.NoAuth = false
	if post(true, ok, confirm, "") != 202 || post(true, ok, confirm, "") != 409 || calls != 1 {
		t.Fatal("launch/duplicate", calls)
	}
	status = webupdate.Status{}
	s.Update.Launch = func(context.Context) error { return errors.New("private details") }
	if post(true, ok, confirm, "") != 503 {
		t.Fatal("failed launch accepted")
	}
}
func TestWebUpdateLostReply(t *testing.T) {
	runBalancersUIJS(t, `
TAB='panel';const previous={available:true,version:'old',phase:'success',id:'previous'};
responses.push(previous);await pollPanelUpdate();
const get=fetch;let attempts=0;
globalThis.fetch=async(path,opts)=>{if(opts.method==='POST'){attempts++;throw new TypeError('offline')}return get(path,opts)};
await startPanelUpdate();assert.equal(attempts,1);assert.ok(element('update-start').disabled);
responses.push(previous);await pollPanelUpdate();assert.doesNotMatch(element('update-status').textContent,/завершено/);
assert.equal(attempts,1);
`)
}
func TestWebUpdateUI(t *testing.T) {
	runBalancersUIJS(t, `
TAB='panel';allowConfirm=false;await startPanelUpdate();assert.equal(calls.length,0);assert.match(confirmations[0],/repair/);assert.match(confirmations[0],/Xray/);
allowConfirm=true;responses.push({available:true,version:'old',phase:'running',id:'run1'});await startPanelUpdate();assert.equal(calls.length,1);assert.equal(calls[0].method,'POST');assert.equal(calls[0].headers['X-Revhub-Confirm'],'update-repair-restart');assert.ok(element('update-start').disabled);
responses.push({available:true,version:'new',phase:'success',id:'run1'});await pollPanelUpdate();assert.equal(element('update-version').textContent,'new');assert.ok(!element('update-start').disabled);assert.match(element('update-status').textContent,/завершено/);
`)
}
