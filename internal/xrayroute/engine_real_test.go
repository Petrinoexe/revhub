package xrayroute

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return p
}
func TestRealXrayRoutingReplacementKeepsPIDAndConfigPermissions(t *testing.T) {
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real xray is not installed")
	}
	port := freePort(t)
	old := mutate(config("direct"), func(c map[string]any) { c["inbounds"].([]any)[0].(map[string]any)["port"] = port })
	candidate := mutate(config("block"), func(c map[string]any) { c["inbounds"].([]any)[0].(map[string]any)["port"] = port })
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, old, 0640); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, e := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 100*time.Millisecond)
		if e == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("real Xray API failed to listen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	engine := Engine{CLI: XrayCLI{Binary: bin}, BackupPath: filepath.Join(dir, "last-good", "xray.json")}
	change, err := engine.Apply(path, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if change != RoutingOnly {
		t.Fatalf("change=%v", change)
	}
	if cmd.ProcessState != nil {
		t.Fatal("Xray exited")
	}
	got, _ := os.ReadFile(path)
	if string(got) != string(candidate) {
		t.Fatal("candidate not persisted")
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0640 {
		t.Fatalf("mode=%v", st.Mode())
	}
	backup, _ := os.ReadFile(engine.BackupPath)
	if string(backup) != string(old) {
		t.Fatal("last working file not backed up")
	}
	if _, err := engine.Apply(path, candidate); err != nil {
		t.Fatal(err)
	}
	probePort := freePort(t)
	withProbe := mutate(candidate, func(c map[string]any) {
		p := probeConfig("127.0.0.1")
		p["port"] = probePort
		c["inbounds"] = append(c["inbounds"].([]any), p)
	})
	if _, err := engine.Apply(path, withProbe); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(probePort)), time.Second)
	if err != nil {
		t.Fatalf("service probe not live: %v", err)
	}
	_ = c.Close()
	newPort := freePort(t)
	changedProbe := mutate(withProbe, func(c map[string]any) { c["inbounds"].([]any)[1].(map[string]any)["port"] = newPort })
	if _, err := engine.Apply(path, changedProbe); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Apply(path, candidate); err != nil {
		t.Fatal(err)
	}
	c, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(newPort)), time.Second)
	if err == nil {
		_ = c.Close()
		t.Fatal("removed probe still listening")
	}
	// Fault injection around the REAL CLI, not a fabricated API reply. After a
	// verified mutation, fail one read-back and require live probes/rules rollback.
	realCLI := engine.CLI
	replaced := false
	injected := false
	engine.CLI.Run = func(args ...string) ([]byte, error) {
		if len(args) > 1 && args[1] == "adrules" {
			replaced = true
		}
		if len(args) > 1 && args[1] == "lsrules" && replaced && !injected {
			injected = true
			return nil, errors.New("injected read-back transport failure")
		}
		return realCLI.run(args...)
	}
	rollbackCandidate := mutate(old, func(c map[string]any) {
		p := probeConfig("127.0.0.1")
		p["port"] = probePort
		c["inbounds"] = append(c["inbounds"].([]any), p)
	})
	if _, err := engine.Apply(path, rollbackCandidate); err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatalf("read-back failure rollback=%v", err)
	}
	cfg, _ := decode(candidate)
	server, _ := apiAddress(cfg)
	if err := realCLI.verifyRules(server, cfg); err != nil {
		t.Fatal("real rules not restored", err)
	}
	if err := realCLI.verifyProbes(server, map[string]map[string]any{}); err != nil {
		t.Fatal("real probes not restored", err)
	}
	got, _ = os.ReadFile(path)
	if string(got) != string(candidate) {
		t.Fatal("real rollback did not preserve file")
	}
	// Invalid candidate must fail real xray run -test before any API mutation.
	engine.CLI = realCLI
	invalid := mutate(candidate, func(c map[string]any) {
		c["routing"].(map[string]any)["rules"].([]any)[1].(map[string]any)["domain"] = []any{"regexp:("}
	})
	if _, err := engine.Apply(path, invalid); err == nil || !strings.Contains(err.Error(), "candidate validation") {
		t.Fatalf("real validator accepted invalid rule: %v", err)
	}
}
