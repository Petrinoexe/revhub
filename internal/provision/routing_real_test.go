package provision

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"revhub/internal/bootstrap"
	"revhub/internal/sshx"
)

// Only the SSH transport is a unit stand-in. Xray, curl, the SOCKS handshake,
// and HTTP responses in this test are real local processes/network traffic.
type localShellTransport struct{}

func (localShellTransport) HostKey() string { return "unit local shell transport" }
func (localShellTransport) Upload(string, []byte, os.FileMode) error {
	return fmt.Errorf("unexpected upload")
}
func (localShellTransport) Run(command string) (string, error) {
	out, err := exec.Command("sh", "-c", "printf 'unit mock SSH banner\\n'; "+command).CombinedOutput()
	return string(out), err
}
func TestProbeRoutingRealXrayWithLocalShellTransport(t *testing.T) {
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray unavailable")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("real curl unavailable")
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	defer origin.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	// The loopback allow rule exists only inside this disposable test core.
	cfg := fmt.Sprintf(`{"log":{"loglevel":"error"},"inbounds":[{"tag":"probe","protocol":"socks","listen":"127.0.0.1","port":%d,"settings":{"auth":"noauth","udp":false}}],"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.0/8"]}]}}]}`, port)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("real Xray SOCKS failed to listen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	svc, _, _ := newService(t)
	svc.Open = func(sshx.Target) (bootstrap.Runner, error) { return localShellTransport{}, nil }
	if err := svc.ProbeRouting("exit-eu", port, origin.URL+"/ok", 2*time.Second); err != nil {
		t.Fatal("real HTTP probe", err)
	}
	err = svc.ProbeRouting("exit-eu", port, origin.URL+"/fail", 2*time.Second)
	if err == nil || IsControlUnavailable(err) {
		t.Fatalf("real HTTP 503 should be outbound failure, got %v", err)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	err = svc.ProbeRouting("exit-eu", port, origin.URL+"/ok", 2*time.Second)
	if !IsControlUnavailable(err) {
		t.Fatalf("missing real SOCKS listener should be control unavailable: %v", err)
	}
}
