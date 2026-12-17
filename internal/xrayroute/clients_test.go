package xrayroute

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMixedMembershipRecovery(t *testing.T) {
	common := account{ID: "keep"}
	d := clientDelta{tag: "test", before: accounts{"old": {ID: "old"}, "keep": common}, after: accounts{"new": {ID: "new"}, "keep": common}}
	if d.accepts(accounts{}) || d.accepts(accounts{"keep": common, "extra": {ID: "foreign"}}) || d.accepts(accounts{"keep": {ID: "changed"}}) {
		t.Fatal("unsafe recovery state accepted")
	}
	if !d.accepts(accounts{"keep": common}) {
		t.Fatal("partial removal rejected")
	}
	for i, users := range []accounts{d.before, d.after, {"keep": common}} {
		var records []map[string]any
		for email, user := range users {
			records = append(records, map[string]any{"email": email, "account": user})
		}
		x := XrayCLI{Run: func(...string) ([]byte, error) { return json.Marshal(map[string]any{"users": records}) }}
		before, after, err := x.clientState("", []clientDelta{d})
		if err != nil || before != (i == 0) || after != (i == 1) {
			t.Fatalf("state %d: %v %v %v", i, before, after, err)
		}
	}
}

func TestMembershipBoundary(t *testing.T) {
	const first = `{"email":"one","id":"00000000-0000-4000-8000-000000000001"}`
	const second = `{"email":"two","id":"00000000-0000-4000-8000-000000000002","flow":"xtls-rprx-vision"}`
	cfg := func(users string) string {
		return `{"inbounds":[{"tag":"in","port":1111,"protocol":"vless","settings":{"clients":[` + users + `]}}],"routing":{"rules":[]}}`
	}
	a, b := cfg(first), cfg(first+","+second)
	for _, c := range []struct {
		a, b string
		want Change
	}{
		{cfg(""), a, ClientsChanged}, {a, b, ClientsChanged}, {a, cfg(second + "," + first), ClientsChanged}, {b, a, ClientsChanged}, {a, cfg(first + "," + first), CoreChanged},
		{a, cfg(""), ClientsChanged}, {a, cfg(second), ClientsChanged}, {b, strings.Replace(a, "1111", "1234", 1), CoreChanged},
		{a, strings.Replace(b, "1111", "1234", 1), CoreChanged}, {a, strings.Replace(b, "one", "other", 1), CoreChanged}, {a, strings.Replace(b, "000002", "000001", 1), CoreChanged},
		{a, strings.Replace(b, `"rules":[]`, `"rules":[],"domainStrategy":"AsIs"`, 1), CoreChanged},
	} {
		if got, err := Classify([]byte(c.a), []byte(c.b)); err != nil || got != c.want {
			t.Errorf("got %v %v, want %v: %s", got, err, c.want, c.b)
		}
	}
}
