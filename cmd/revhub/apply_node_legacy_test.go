package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"revhub/internal/gen"
	"revhub/internal/model"
)

func TestOrdinaryLegacyUnprotectedCoreChangeUsesGeneratedStage(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only helper: unshare -Ur")
	}
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray unavailable")
	}
	files, err := gen.Artifacts(model.Demo(), "hub")
	if err != nil {
		t.Fatal(err)
	}
	var generated string
	for _, f := range files {
		if f.Name == "apply.sh" {
			generated = f.Content
		}
	}
	start := strings.Index(generated, `timeout --kill-after=2s 15s "$XRAY_BIN" -test -c xray.json`)
	end := strings.Index(generated, "fi # changed Xray config or inactive service") + len("fi # changed Xray config or inactive service")
	if start < 0 || end <= start {
		t.Fatal("actual generated Xray stage not found")
	}
	for _, allow := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy-unprotected", true: "explicit-protected-maintenance"}[allow], func(t *testing.T) {
			dir := t.TempDir()
			cfg := filepath.Join(dir, "config.json")
			installed := filepath.Join(dir, "installed")
			bundle := filepath.Join(dir, "artifacts.json")
			calls := filepath.Join(dir, "calls")
			old := `{"inbounds":[{"tag":"api","listen":"127.0.0.1","port":62789,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}}`
			next := strings.Replace(old, "62789", "62788", 1)
			// Only service control is a labelled unit stand-in. The production-generated
			// core stage, real Xray validator, persistence and backup all execute.
			control := filepath.Join(dir, "systemctl")
			nodeTestWrite(t, control, "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$STAGE_CALLS\"\nexit 0\n")
			if err := os.Chmod(control, 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("STAGE_CALLS", calls)
			script := "#!/bin/bash\nset -euo pipefail\n" + generated[start:end] + "\n"
			nodeTestWrite(t, cfg, old)
			raw, _ := json.Marshal([]gen.File{{Name: "xray.json", Content: next}, {Name: "apply.sh", Content: script}})
			nodeTestWrite(t, bundle, string(raw))
			out, err := applyNodeArtifacts(bundle, cfg, bin, installed, dir, localRoutingPolicy{ProtectCore: allow, AllowRestart: allow})
			if err != nil {
				t.Fatalf("legacy/full explicit stage failed: %v: %s", err, out)
			}
			got, _ := os.ReadFile(cfg)
			if string(got) != next {
				t.Fatal("legacy core update was not applied")
			}
			log, _ := os.ReadFile(calls)
			if strings.Count(string(log), "restart xray") != 1 {
				t.Fatalf("full maintenance restart calls: %s", log)
			}
			previous, _ := os.ReadFile(filepath.Join(dir, "last-good/xray.json"))
			if string(previous) != old {
				t.Fatal("full stage lost backup")
			}
		})
	}
}
