package provision

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"revhub/internal/bootstrap"
	"revhub/internal/sshx"
)

// Routing SSH unit mock: protocol markers are deliberately synthetic.
type routingRunnerMock struct {
	commands  []string
	uploads   map[string][]byte
	result    string
	uid       string
	failRun   bool
	unsafeDir bool
}

func (r *routingRunnerMock) HostKey() string { return "unit mock key" }
func (r *routingRunnerMock) Upload(p string, b []byte, m os.FileMode) error {
	if r.uploads == nil {
		r.uploads = map[string][]byte{}
	}
	r.uploads[p] = b
	return nil
}
func (r *routingRunnerMock) Run(cmd string) (string, error) {
	r.commands = append(r.commands, cmd)
	if r.failRun {
		return "", errors.New("unit mocked SSH failure")
	}
	switch {
	case strings.HasPrefix(cmd, "uid=$(id -u)"):
		return "banner\n__REVHUB_UID__=" + r.uid + "\n", nil
	case strings.Contains(cmd, "__REVHUB_TMP__="):
		return "banner\n__REVHUB_TMP__=/root/.revhub-routing.ABCDef12\n", nil
	case strings.Contains(cmd, "__REVHUB_DIR__="):
		if r.unsafeDir {
			return "", errors.New("unit mocked unsafe libexec directory")
		}
		return "__REVHUB_DIR__=ready\n", nil
	case strings.Contains(cmd, "__REVHUB_CACHE__="):
		return "__REVHUB_CACHE__=ready\n", nil
	case strings.Contains(cmd, "--protocol-version"):
		if strings.Contains(cmd, "--ordinary") {
			return "revhub-node-apply-v1\n", nil
		}
		return "revhub-routing-v1\n", nil
	case strings.Contains(cmd, "apply-routes-file"):
		return "hot applied", nil
	case strings.Contains(cmd, "__REVHUB_PROBE__="):
		return r.result, nil
	}
	return "", nil
}
func TestDeployRoutingUploadsOnlyNodeCandidateNeverBootstrap(t *testing.T) {
	svc, _, dir := newService(t)
	r := &routingRunnerMock{uid: "0"}
	svc.Open = func(sshx.Target) (bootstrap.Runner, error) { return r, nil }
	svc.RoutingBinary = filepath.Join(dir, "helper")
	if err := os.WriteFile(svc.RoutingBinary, []byte("unit test helper"), 0700); err != nil {
		t.Fatal(err)
	}
	out, err := svc.DeployRouting("exit-eu")
	if err != nil {
		t.Fatal(err)
	}
	if out != "hot applied" {
		t.Fatal(out)
	}
	if len(r.uploads) != 1 {
		t.Fatalf("cached helper: uploads=%v", r.uploads)
	}
	for p, b := range r.uploads {
		if !strings.HasPrefix(p, "/root/.revhub-routing.") || !strings.HasSuffix(p, "/candidate.json") || !strings.Contains(string(b), `"routing"`) {
			t.Fatalf("unexpected upload %s", p)
		}
	}
	cmds := strings.Join(r.commands, "\n")
	// Exercise the generated marker shell syntax, not just the SSH unit mock.
	uidOut, runErr := exec.Command("sh", "-c", r.commands[0]).CombinedOutput()
	if runErr != nil {
		t.Fatal(runErr)
	}
	uid, markerErr := marker(string(uidOut), "__REVHUB_UID__=")
	if markerErr != nil || uid != strconv.Itoa(os.Geteuid()) {
		t.Fatalf("real shell UID marker=%q %v; output=%q", uid, markerErr, uidOut)
	}
	for _, bad := range []string{"apt-get", "bash apply.sh", "systemctl restart", "wg-quick", "state.json", "secrets.json"} {
		if strings.Contains(cmds, bad) {
			t.Fatalf("routing-only ran %q", bad)
		}
	}
}
func TestDeployRoutingRefusesUnsafeHelperParentBeforeUploads(t *testing.T) {
	svc, _, dir := newService(t)
	r := &routingRunnerMock{uid: "0", unsafeDir: true}
	svc.Open = func(sshx.Target) (bootstrap.Runner, error) { return r, nil }
	svc.RoutingBinary = filepath.Join(dir, "helper")
	if err := os.WriteFile(svc.RoutingBinary, []byte("unit helper"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeployRouting("exit-eu"); err == nil {
		t.Fatal("unsafe helper directory accepted")
	}
	if len(r.uploads) != 0 {
		t.Fatal("uploaded before safe helper parent was confirmed")
	}
}

func TestProbeRoutingRequiresHTTPResultNotSSHBanner(t *testing.T) {
	for _, tt := range []struct {
		name, result     string
		control, wantErr bool
	}{
		{"success", "banner\n__REVHUB_PROBE__=0:200\n", false, false},
		{"banner only", "Welcome online", true, true},
		{"HTTP failure", "__REVHUB_PROBE__=22:503\n", false, true},
		{"curl missing", "__REVHUB_PROBE__=127:000\n", true, true},
		{"local SOCKS unavailable", "__REVHUB_PROBE__=7:000\n", true, true},
		{"SOCKS outbound failed", "__REVHUB_PROBE__=97:000\n", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc, _, _ := newService(t)
			r := &routingRunnerMock{result: tt.result}
			svc.Open = func(sshx.Target) (bootstrap.Runner, error) { return r, nil }
			err := svc.ProbeRouting("exit-eu", 42001, "https://example.com/check?a=';touch /NOPE", time.Second)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error=%v", err)
			}
			if IsControlUnavailable(err) != tt.control {
				t.Fatalf("control unavailable=%v err=%v", IsControlUnavailable(err), err)
			}
			var marker interface{ ControlUnavailable() bool }
			marked := errors.As(err, &marker) && marker.ControlUnavailable()
			if marked != tt.control {
				t.Fatalf("structural control marker=%v, error=%v", marked, err)
			}
			cmd := strings.Join(r.commands, "\n")
			if !strings.Contains(cmd, "socks5h://127.0.0.1:42001") || !strings.Contains(cmd, `'\''`) {
				t.Fatalf("unsafe or wrong proxy command: %s", cmd)
			}
		})
	}
}
func TestProbeRoutingDialFailureIsControlUnavailable(t *testing.T) {
	svc, _, _ := newService(t)
	svc.Open = func(sshx.Target) (bootstrap.Runner, error) { return nil, errors.New("unit mock dial failure") }
	err := svc.ProbeRouting("exit-eu", 42001, "https://example.com/", time.Second)
	if !IsControlUnavailable(err) {
		t.Fatal(err)
	}
}
