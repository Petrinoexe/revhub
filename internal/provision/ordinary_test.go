package provision

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"revhub/internal/bootstrap"
	"revhub/internal/sshx"
)

func TestDeployOrdinaryUsesRootHelperNotReinstall(t *testing.T) {
	svc, _, dir := newService(t)
	// The SSH transport/protocol are explicit unit stand-ins in this test.
	r := &routingRunnerMock{uid: "0"}
	svc.Open = func(sshx.Target) (bootstrap.Runner, error) { return r, nil }
	svc.RoutingBinary = filepath.Join(dir, "helper")
	if err := os.WriteFile(svc.RoutingBinary, []byte("unit helper"), 0700); err != nil {
		t.Fatal(err)
	}
	out, err := svc.Deploy("hub")
	if err != nil {
		t.Fatal(err)
	}
	if out != "hot applied" {
		t.Fatalf("ordinary save bypassed root helper: %q", out)
	}
	commands := strings.Join(r.commands, "\n")
	if !strings.Contains(commands, "apply-routes-file --ordinary --artifacts ") {
		t.Fatalf("ordinary helper not called: %s", commands)
	}
	for _, bad := range []string{"apt-get", "bash apply.sh", "systemctl restart", "wg-quick", "state.json", "secrets.json"} {
		if strings.Contains(commands, bad) {
			t.Fatalf("ordinary transport ran %q", bad)
		}
	}
	if len(r.uploads) != 1 {
		t.Fatalf("cached helper: uploads=%d", len(r.uploads))
	}
	for p, b := range r.uploads {
		if !strings.HasSuffix(p, "/artifacts.json") || !strings.Contains(string(b), "xray.json") {
			t.Fatalf("not node artifact bundle: %s", p)
		}
		if strings.Contains(string(b), "sub_token") || strings.Contains(string(b), "ssh_password") {
			t.Fatal("uploaded panel state/secrets")
		}
	}
}
