package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"revhub/internal/gen"
)

func TestOrdinaryFullStageCannotClaimMissingNetworkArtifacts(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only helper: unshare -Ur")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	installed := filepath.Join(dir, "installed")
	bundle := filepath.Join(dir, "artifacts.json")
	old := `{"inbounds":[{"tag":"api","port":62789}],"routing":{"rules":[]}}`
	next := strings.Replace(old, "62789", "62788", 1)
	nodeTestWrite(t, cfg, old)
	// Explicit faulty stage stand-in returns zero without installing requested WG.
	script := "#!/bin/sh\ncp xray.json \"$XRAY_CONFIG\"\n"
	raw, _ := json.Marshal([]gen.File{{Name: "xray.json", Content: next}, {Name: "apply.sh", Content: script}, {Name: "wg-revhub-scope-test.conf", Content: "# revhub: fixture\n"}})
	nodeTestWrite(t, bundle, string(raw))
	_, err := applyNodeArtifacts(bundle, cfg, "/missing-xray", installed, dir, localRoutingPolicy{})
	if err == nil || !strings.Contains(err.Error(), "network artifacts") {
		t.Fatalf("full stage claimed missing network applied: %v", err)
	}
}

func TestOrdinaryFullStageRemovesOnlyStaleManagedArtifactCache(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only helper: unshare -Ur")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	installed := filepath.Join(dir, "installed")
	bundle := filepath.Join(dir, "artifacts.json")
	old := `{"inbounds":[{"tag":"api","port":62789}],"routing":{"rules":[]}}`
	next := strings.Replace(old, "62789", "62788", 1)
	nodeTestWrite(t, cfg, old)
	nodeTestWrite(t, filepath.Join(installed, "wg-removed.conf"), "# revhub: old cache\n")
	nodeTestWrite(t, filepath.Join(installed, "operator-notes.txt"), "keep this unrelated file")
	files := []gen.File{{Name: "xray.json", Content: next}, {Name: "apply.sh", Content: "#!/bin/sh\ncp xray.json \"$XRAY_CONFIG\"\n"}}
	raw, _ := json.Marshal(files)
	nodeTestWrite(t, bundle, string(raw))
	if out, err := applyNodeArtifacts(bundle, cfg, "/missing-xray", installed, dir, localRoutingPolicy{}); err != nil {
		t.Fatalf("fixture stage: %s %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(installed, "wg-removed.conf")); !os.IsNotExist(err) {
		t.Fatal("stale managed cache still makes every later save require full maintenance")
	}
	if _, err := os.Stat(filepath.Join(installed, "operator-notes.txt")); err != nil {
		t.Fatal("removed unrelated file", err)
	}
	if changed, err := nodeNetworkArtifactsChanged(files, installed, ""); err != nil || changed {
		t.Fatalf("successful full stage left false network delta: %v %v", changed, err)
	}
}
