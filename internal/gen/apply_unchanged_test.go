package gen

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyScriptUnchangedActiveXrayNeverRestarts(t *testing.T) {
	dir := t.TempDir()
	write := func(n, s string, m os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), m); err != nil {
			t.Fatal(err)
		}
	}
	// The script's external services are explicit unit mocks; no host services run.
	script := strings.ReplaceAll(applyScript(nil, true, nil, false, nil, false), "/etc/dnsmasq.d/revhub.conf", filepath.Join(dir, "absent-dns.conf"))
	write("apply.sh", script, 0700)
	write("xray.json", "same", 0600)
	write("running.json", "same", 0640)
	write("systemctl", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$CALLS\"\n[ \"$*\" = 'is-active --quiet xray' ]\n", 0700)
	cmd := exec.Command("bash", filepath.Join(dir, "apply.sh"))
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "XRAY_BIN=true", "XRAY_CONFIG="+filepath.Join(dir, "running.json"), "STATE_DIR="+dir, "CALLS="+filepath.Join(dir, "calls"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("unchanged apply=%v: %s", err, out)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if strings.Contains(string(calls), "restart xray") {
		t.Fatalf("unnecessary restart: %s", calls)
	}
	if !strings.Contains(string(out), "unchanged") {
		t.Fatalf("no explicit no-restart output: %s", out)
	}
}
