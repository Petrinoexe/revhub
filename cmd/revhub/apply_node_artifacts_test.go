package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"revhub/internal/gen"
)

func TestOrdinaryArtifactsProtectedCoreChangeNeverRunsScript(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only helper: run test binary with unshare -Ur")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	previous := `{"inbounds":[{"tag":"api","port":62789}],"routing":{"rules":[]}}`
	next := strings.Replace(previous, "62789", "62790", 1)
	if err := os.WriteFile(cfg, []byte(previous), 0600); err != nil {
		t.Fatal(err)
	}
	bundle, _ := json.Marshal([]gen.File{{Name: "xray.json", Content: next}, {Name: "apply.sh", Content: "#!/bin/sh\ntouch " + filepath.Join(dir, "forbidden") + "\n"}})
	path := filepath.Join(dir, "artifacts.json")
	if err := os.WriteFile(path, bundle, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := routingFileApply([]string{"--ordinary", "--artifacts", path, "--config", cfg, "--protect-core"})
	if err == nil || !strings.Contains(err.Error(), "--allow-restart") {
		t.Fatalf("protected ordinary core change needs explicit maintenance: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "forbidden")); !os.IsNotExist(err) {
		t.Fatal("full apply script ran")
	}
	got, _ := os.ReadFile(cfg)
	if string(got) != previous {
		t.Fatal("protected config replaced")
	}
}

func nodeTestWrite(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestOrdinaryArtifactsRoutingAndLastProbeRemovalSkipStage(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only helper: unshare -Ur")
	}
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray unavailable")
	}
	t.Setenv("XRAY_BIN", bin)
	freePort := func() int {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		p := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		return p
	}
	api, probe := freePort(), freePort()
	previous := fmt.Sprintf(`{"api":{"tag":"api","services":["HandlerService","RoutingService"]},"inbounds":[{"tag":"api","listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}},{"tag":"revhub-probe:test","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[{"type":"field","ruleTag":"api","inboundTag":["api"],"outboundTag":"api"},{"type":"field","ruleTag":"probe","inboundTag":["revhub-probe:test"],"outboundTag":"direct"},{"type":"field","ruleTag":"default","network":"tcp,udp","outboundTag":"direct"}]}}`, api, probe)
	// Use the generator's exact reserved prefix rather than assuming it.
	previous = strings.ReplaceAll(previous, "revhub-probe:test", gen.BalancerProbePrefix+"test")
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	installed := filepath.Join(dir, "installed")
	bundle := filepath.Join(dir, "artifacts.json")
	nodeTestWrite(t, cfg, previous)
	script := "#!/bin/sh\necho full-stage-must-not-run >&2\nexit 31\n"
	nodeTestWrite(t, filepath.Join(installed, "apply.sh"), script)
	cmd := exec.Command(bin, "run", "-c", cfg)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", api), 50*time.Millisecond)
		if e == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("real Xray API did not listen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	next := strings.Replace(previous, `"ruleTag":"default","network":"tcp,udp","outboundTag":"direct"`, `"ruleTag":"default","network":"tcp,udp","outboundTag":"block"`, 1)
	for _, remove := range []bool{false, true} {
		if remove {
			var config map[string]any
			if err := json.Unmarshal([]byte(next), &config); err != nil {
				t.Fatal(err)
			}
			config["inbounds"] = config["inbounds"].([]any)[:1]
			routing := config["routing"].(map[string]any)
			rules := routing["rules"].([]any)
			routing["rules"] = []any{rules[0], rules[2]}
			raw, _ := json.Marshal(config)
			next = string(raw)
		}
		raw, _ := json.Marshal([]gen.File{{Name: "xray.json", Content: next}, {Name: "apply.sh", Content: script}})
		nodeTestWrite(t, bundle, string(raw))
		args := []string{"--ordinary", "--artifacts", bundle, "--config", cfg, "--installed-artifacts", installed}
		if !remove {
			args = append(args, "--protect-core")
		}
		out, err := routingFileApply(args)
		if err != nil || !strings.Contains(out, "no restart") {
			t.Fatalf("ordinary remove-last=%v: %q %v", remove, out, err)
		}
		got, _ := os.ReadFile(cfg)
		if string(got) != next {
			t.Fatal("hot candidate was not persisted")
		}
		if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
			t.Fatal("real core exited", err)
		}
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", probe), 100*time.Millisecond)
	if err == nil {
		_ = c.Close()
		t.Fatal("last service probe is still listening")
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	// Even explicit restart permission is not an API-error fallback switch.
	out, err := routingFileApply([]string{"--ordinary", "--artifacts", bundle, "--config", cfg, "--installed-artifacts", installed, "--allow-restart"})
	if err == nil || !strings.Contains(err.Error(), "preflight live routing") || strings.Contains(out, "full-stage-must-not-run") {
		t.Fatalf("API failure selected full stage: %q %v", out, err)
	}
}
