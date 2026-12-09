package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRoutingFileRealXrayBackupCandidate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("run isolated as unshare -Ur to exercise root-only helper")
	}
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray unavailable")
	}
	t.Setenv("XRAY_BIN", bin)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	old := fmt.Sprintf(`{"api":{"tag":"api","services":["HandlerService","RoutingService"]},"inbounds":[{"tag":"api","listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[{"type":"field","ruleTag":"api","inboundTag":["api"],"outboundTag":"api"},{"type":"field","ruleTag":"default","network":"tcp,udp","outboundTag":"direct"}]}}`, port)
	next := strings.Replace(old, `"outboundTag":"direct"`, `"outboundTag":"block"`, 1)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	candidate := filepath.Join(dir, "backup.json")
	for p, s := range map[string]string{cfg: old, candidate: next} {
		if err := os.WriteFile(p, []byte(s), 0640); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(bin, "run", "-c", cfg)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	time.Sleep(100 * time.Millisecond)
	if _, err := routingFileApply([]string{"--candidate", candidate, "--config", cfg}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(cfg)
	if string(got) != next {
		t.Fatal("root helper did not persist rules")
	}
	// The helper's own mode-preserving backup is a valid rollback candidate.
	if _, err := routingFileApply([]string{"--candidate", cfg + ".revhub-last-good", "--config", cfg}); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(cfg)
	if string(got) != old {
		t.Fatal("root helper failed to restore previous config")
	}
	if err := os.Remove(cfg + ".revhub-last-good"); err != nil {
		t.Fatal(err)
	}
	if _, err := applyLocalRouting(candidate, cfg, bin, dir, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg + ".revhub-last-good"); err != nil {
		t.Fatal("local hot apply backup must live beside root-owned core config", err)
	}
}

func TestRoutingFileHelperAcceptsExplicitConfigContract(t *testing.T) {
	// Parsing is allowed even without root; validation/OS permission comes later.
	_, err := routingFileApply([]string{"--candidate", "/missing/candidate.json", "--config", "/missing/live.json"})
	if err == nil || strings.Contains(err.Error(), "flag provided but not defined") {
		t.Fatalf("config override unsupported: %v", err)
	}
}

func TestRoutingFileHelperProtocolIsExplicitAndRejectsPositionalArgs(t *testing.T) {
	out, err := routingFileApply([]string{"--protocol-version"})
	if err != nil || out != "revhub-routing-v1" {
		t.Fatalf("version=%q %v", out, err)
	}
	out, err = routingFileApply([]string{"--ordinary", "--protocol-version"})
	if err != nil || out != "revhub-node-apply-v1" {
		t.Fatalf("ordinary version=%q %v", out, err)
	}
	for _, args := range [][]string{{"--allow-restart", "--candidate", "/missing"}, {"--ordinary", "--candidate", "/missing"}, {"--ordinary", "--protocol-version", "--artifacts", "/missing"}} {
		if _, err := routingFileApply(args); err == nil {
			t.Fatalf("invalid ordinary/strict mode flags accepted: %v", args)
		}
	}
	if _, err := routingFileApply([]string{"--protocol-version", "ignored"}); err == nil {
		t.Fatal("unexpected argument accepted")
	}
	if _, err := routingFileApply([]string{}); err == nil || !strings.Contains(err.Error(), "candidate") {
		t.Fatalf("missing candidate=%v", err)
	}
}
