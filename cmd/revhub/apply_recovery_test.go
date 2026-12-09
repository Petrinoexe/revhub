package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This is an explicit CLI unit mock. Real crash/CLI recovery is exercised in
// internal/xrayroute; here the assertion is that local mode selection cannot
// bypass an already durable transaction before rejecting a new core change.
func TestLocalModeSelectionRecoversPendingJournalFirst(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	candidate := filepath.Join(dir, "incoming.json")
	previous := `{"api":{"tag":"api"},"inbounds":[{"tag":"api","protocol":"dokodemo-door","listen":"127.0.0.1","port":62789}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["api"],"outboundTag":"api"},{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}}`
	committed := strings.Replace(previous, `"outboundTag":"direct"`, `"outboundTag":"block"`, 1)
	incoming := strings.Replace(committed, "AsIs", "IPOnDemand", 1)
	write := func(p string, data []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(cfg, []byte(previous), 0640)
	write(candidate, []byte(incoming), 0600)
	journal, _ := json.Marshal(map[string]any{"version": 1, "config": cfg, "phase": "probes", "previous": []byte(previous), "candidate": []byte(committed), "uid": os.Geteuid(), "gid": os.Getegid(), "mode": 0640})
	write(cfg+".revhub-routing.txn", journal, 0600)
	bin := filepath.Join(dir, "xray-unit-mock")
	write(bin, []byte("#!/bin/sh\n[ \"$1\" = run ] && exit 0\ncase \"$2\" in\nlsrules) printf '%s\\n' '{\"rules\":[{\"tag\":\"api\"},{\"tag\":\"block\"}]}';;\nlsi) printf '%s\\n' '{\"inbounds\":[]}' ;;\n*) exit 1 ;;\nesac\n"), 0700)
	if _, err := applyLocalRouting(candidate, cfg, bin, dir, false, localRoutingPolicy{ProtectCore: true}); err == nil || !strings.Contains(err.Error(), "нужен явный полный apply") {
		t.Fatalf("new unsupported core delta did not remain protected: %v", err)
	}
	disk, _ := os.ReadFile(cfg)
	if string(disk) != committed {
		t.Fatal("local mode selection bypassed durable recovery")
	}
	if _, err := os.Lstat(cfg + ".revhub-routing.txn"); !os.IsNotExist(err) {
		t.Fatalf("local mode selection left pending journal: %v", err)
	}
}
