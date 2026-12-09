package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalRoutingRejectsCoreChangesAndNeverFallsBackOnAPIFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "running.json")
	candidate := filepath.Join(dir, "xray.json")
	old := `{"api":{"tag":"api"},"inbounds":[{"tag":"api","protocol":"dokodemo-door","listen":"127.0.0.1","port":62789}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["api"],"outboundTag":"api"},{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}}`
	write := func(p, s string, m os.FileMode) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), m); err != nil {
			t.Fatal(err)
		}
	}
	write(cfg, old, 0640)
	bin := filepath.Join(dir, "xray-unit-mock")
	write(bin, "#!/bin/sh\n[ \"$1\" = run ] && exit 0\necho 'unit mock API unavailable' >&2\nexit 1\n", 0700)
	write(candidate, strings.Replace(old, "AsIs", "IPOnDemand", 1), 0600)
	if _, err := applyLocalRouting(candidate, cfg, bin, dir, true); err == nil {
		t.Fatal("routes-only accepted domainStrategy change")
	}
	if _, err := applyLocalRouting(candidate, cfg, bin, dir, false); err != nil {
		t.Fatal("ordinary core apply should remain available", err)
	}
	write(candidate, strings.Replace(old, `"direct"`, `"block"`, 1), 0600)
	if _, err := applyLocalRouting(candidate, cfg, bin, dir, false); err == nil || !strings.Contains(err.Error(), "preflight") {
		t.Fatalf("API error not surfaced: %v", err)
	}
	got, _ := os.ReadFile(cfg)
	if string(got) != old {
		t.Fatal("failed hot apply replaced config")
	}
}
func TestLocalProtectedActivationCannotSilentlyRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "running.json")
	candidate := filepath.Join(dir, "xray.json")
	old := `{"inbounds":[],"routing":{"domainStrategy":"AsIs","rules":[]}}`
	next := strings.Replace(old, "AsIs", "IPOnDemand", 1)
	if err := os.WriteFile(cfg, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidate, []byte(next), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyLocalRouting(candidate, cfg, "true", dir, false, localRoutingPolicy{ProtectCore: true}); err == nil || !strings.Contains(err.Error(), "нужен явный полный apply") {
		t.Fatalf("active balancer allowed hidden restart: %v", err)
	}
	old = `{"inbounds":[{"tag":"revhub-probe:legacy"}],"routing":{"domainStrategy":"AsIs","rules":[]}}`
	if err := os.WriteFile(cfg, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyLocalRouting(candidate, cfg, "true", dir, false); err == nil || !strings.Contains(err.Error(), "нужен явный полный apply") {
		t.Fatalf("old probes allowed hidden restart: %v", err)
	}
}

func TestLocalIdenticalJSONNormalizesRenderedFileForNoRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "running.json")
	candidate := filepath.Join(dir, "xray.json")
	old := `{"inbounds":[],"routing":{"rules":[]}}`
	if err := os.WriteFile(cfg, []byte(old), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidate, []byte(" \n"+old), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyLocalRouting(candidate, cfg, "true", dir, false); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(candidate)
	if string(got) != old {
		t.Fatal("JSON-identical candidate would cause cmp/restart")
	}
}
