package xrayroute

import (
	"strings"
	"testing"
)

func TestAddOnlyBoundary(t *testing.T) {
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
		{cfg(""), a, ClientsAdded}, {a, b, ClientsAdded}, {a, cfg(second + "," + first), ClientsAdded}, {b, a, CoreChanged}, {a, cfg(first + "," + first), CoreChanged},
		{a, strings.Replace(b, "1111", "1234", 1), CoreChanged}, {a, strings.Replace(b, "one", "other", 1), CoreChanged}, {a, strings.Replace(b, "000002", "000001", 1), CoreChanged},
		{a, strings.Replace(b, `"rules":[]`, `"rules":[],"domainStrategy":"AsIs"`, 1), CoreChanged},
	} {
		if got, err := Classify([]byte(c.a), []byte(c.b)); err != nil || got != c.want {
			t.Errorf("got %v %v, want %v: %s", got, err, c.want, c.b)
		}
	}
}
