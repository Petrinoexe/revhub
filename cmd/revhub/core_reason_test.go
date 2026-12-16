package main

import (
	"errors"
	"os"
	"path/filepath"
	"revhub/internal/xrayroute"
	"strings"
	"testing"
)

func TestPeerMismatchExplainsHotRejection(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	old := `{"inbounds":[{"protocol":"wireguard","tag":"wg","settings":{"peers":[{"publicKey":"private-marker"}]}}],"routing":{"rules":[]}}`
	next := strings.Replace(old, `"private-marker"}`, `"private-marker"},{"publicKey":"other-marker"}`, 1)
	if err := os.WriteFile(cfg, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	for _, strict := range []bool{true, false} {
		_, _, _, err := inspectRoutingLocked(xrayroute.Engine{}, []byte(next), cfg, strict, localRoutingPolicy{ProtectCore: true})
		if !errors.Is(err, xrayroute.ErrCoreChanged) || !strings.Contains(err.Error(), "WireGuard") || !strings.Contains(err.Error(), "1 → 2") || strings.Contains(err.Error(), "marker") {
			t.Fatalf("missing safe cause: %v", err)
		}
	}
	data, _ := os.ReadFile(cfg)
	if string(data) != old {
		t.Fatal("unexpected write")
	}
}
