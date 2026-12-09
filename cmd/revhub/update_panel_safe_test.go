package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type panelUpdateFixture struct {
	root, script, bin, newBin, state, core, log string
	env                                         []string
}

func safePanelFixture(t *testing.T) *panelUpdateFixture {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	f := &panelUpdateFixture{root: t.TempDir(), script: filepath.Clean(filepath.Join(filepath.Dir(file), "../../scripts/update-panel-safe.sh"))}
	f.bin = filepath.Join(f.root, "usr/local/bin/revhub")
	f.newBin = filepath.Join(f.root, "new-revhub")
	f.state = filepath.Join(f.root, "etc/revhub/state.json")
	f.core = filepath.Join(f.root, "usr/local/etc/xray/config.json")
	f.log = filepath.Join(f.root, "calls.log")
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	fakeBinary := func(marker string) string {
		return "#!/bin/sh\n# " + marker + "\ncase \"$1\" in\nversion) echo 'revhub " + marker + "';;\nvalidate) exit 0;;\napply-routes-file) shift; while [ $# -gt 0 ]; do case \"$1\" in --candidate) from=$2; shift 2;; --config) to=$2; shift 2;; *) shift;; esac; done; cp \"$from\" \"$to\";;\n*) exit 1;;\nesac\n"
	}
	write(f.bin, fakeBinary("old"), 0755)
	write(f.newBin, fakeBinary("new"), 0755)
	write(f.state, `{"clients":[{"id":"existing","uuid":"unchanged-test-identity","sub_token":"unchanged-test-token"}]}`, 0600)
	write(f.core, `{"routing":{"rules":[{"network":"tcp,udp","outboundTag":"direct"}]}}`, 0640)
	mock := filepath.Join(f.root, "mockbin")
	write(filepath.Join(mock, "systemctl"), `#!/bin/bash
printf '%s\n' "$*" >> "$SYSLOG"
case "$1" in
 is-active) [ ! -f "$MOCK_STOPPED" ];;
 show) case "$*" in *NoNewPrivileges*) echo "${MOCK_NNP:-no}";; *MainPID*xray.service) echo 4242;; *MainPID*) echo 99;; esac;;
 stop) touch "$MOCK_STOPPED"; if [ -n "${MOCK_STOP_HOOK:-}" ]; then bash "$MOCK_STOP_HOOK"; fi;;
 start) rm -f "$MOCK_STOPPED";;
 *) exit 1;;
esac
`, 0755)
	write(filepath.Join(mock, "curl"), `#!/bin/bash
if [ "${FAIL_NEW_HEALTH:-0}" = 1 ] && grep -q '^# new$' "$MOCK_BIN"; then exit 7; fi
printf 'ok\n'
`, 0755)
	f.env = append(os.Environ(), "REVHUB_TEST_ROOT="+f.root, "PATH="+mock+":"+os.Getenv("PATH"), "TMPDIR="+f.root, "SYSLOG="+f.log, "MOCK_BIN="+f.bin, "MOCK_STOPPED="+filepath.Join(f.root, "stopped"), "REVHUB_HEALTH_ATTEMPTS=2", "REVHUB_HEALTH_DELAY=0")
	return f
}
func (f *panelUpdateFixture) run(extra ...string) ([]byte, error) {
	cmd := exec.Command("bash", append([]string{f.script, "--binary", f.newBin, "--health-url", "http://127.0.0.1:2096/healthz"}, extra...)...)
	cmd.Env = f.env
	return cmd.CombinedOutput()
}
func TestSafePanelUpdatePreservesCoreAndCanRollback(t *testing.T) {
	f := safePanelFixture(t)
	oldBinary, _ := os.ReadFile(f.bin)
	oldState, _ := os.ReadFile(f.state)
	oldCore, _ := os.ReadFile(f.core)
	out, err := f.run()
	if err != nil {
		t.Fatalf("safe panel update: %v\n%s", err, out)
	}
	installed, _ := os.ReadFile(f.bin)
	want, _ := os.ReadFile(f.newBin)
	if !bytes.Equal(installed, want) {
		t.Fatal("new binary not installed")
	}
	for path, want := range map[string][]byte{f.state: oldState, f.core: oldCore} {
		got, _ := os.ReadFile(path)
		if !bytes.Equal(got, want) {
			t.Fatalf("panel-only update changed %s", path)
		}
	}
	calls, _ := os.ReadFile(f.log)
	if strings.Contains(string(calls), "restart xray") || strings.Contains(string(calls), "stop xray") || strings.Contains(string(calls), "start xray") {
		t.Fatal("panel update touched Xray lifecycle")
	}
	paths, _ := filepath.Glob(filepath.Join(f.root, "var/backups/revhub/panel-*/rollback.sh"))
	if len(paths) != 1 {
		t.Fatalf("expected a one-command rollback, got %v", paths)
	}
	cmd := exec.Command("bash", paths[0])
	cmd.Env = f.env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rollback: %v\n%s", err, out)
	}
	restored, _ := os.ReadFile(f.bin)
	state, _ := os.ReadFile(f.state)
	if !bytes.Equal(restored, oldBinary) || !bytes.Equal(state, oldState) {
		t.Fatal("rollback did not restore old binary/state")
	}
}
func TestSafePanelUpdateRollsBackOnFailedHealthCheck(t *testing.T) {
	f := safePanelFixture(t)
	f.env = append(f.env, "FAIL_NEW_HEALTH=1")
	oldBinary, _ := os.ReadFile(f.bin)
	oldState, _ := os.ReadFile(f.state)
	out, err := f.run()
	if err == nil {
		t.Fatal("failed health check was reported as success")
	}
	restored, _ := os.ReadFile(f.bin)
	state, _ := os.ReadFile(f.state)
	if !bytes.Equal(restored, oldBinary) || !bytes.Equal(state, oldState) {
		t.Fatalf("failed update was not rolled back:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(f.root, "stopped")); !os.IsNotExist(err) {
		t.Fatal("old panel was left stopped after failure")
	}
}
func TestSafePanelUpdateDoesNotStopServiceWhenBackupCannotBeCreated(t *testing.T) {
	f := safePanelFixture(t)
	bad := filepath.Join(f.root, "not-a-directory")
	if err := os.WriteFile(bad, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := f.run("--backup-dir", bad)
	if err == nil {
		t.Fatal("accepted failed backup")
	}
	log, _ := os.ReadFile(f.log)
	if strings.Contains(string(log), "stop revhub") {
		t.Fatalf("service stopped before successful backup: %s\n%s", log, out)
	}
}
func TestSafePanelUpdateCapturesFinalStateAndCoreAfterPanelStops(t *testing.T) {
	f := safePanelFixture(t)
	hook := filepath.Join(f.root, "stop-hook.sh")
	finalState := `{"clients":[{"id":"existing","uuid":"unchanged-test-identity","sub_token":"unchanged-test-token"}],"marker":"last old-panel save"}`
	finalCore := `{"routing":{"rules":[{"network":"tcp,udp","outboundTag":"block"}]}}`
	body := fmt.Sprintf("#!/bin/bash\nprintf '%%s' %q > %q\nprintf '%%s' %q > %q\n", finalState, f.state, finalCore, f.core)
	if err := os.WriteFile(hook, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	f.env = append(f.env, "MOCK_STOP_HOOK="+hook)
	out, err := f.run()
	if err != nil {
		t.Fatalf("final coherent snapshot was missed: %v\n%s", err, out)
	}
	backups, _ := filepath.Glob(filepath.Join(f.root, "var/backups/revhub/panel-*"))
	if len(backups) != 1 {
		t.Fatal("missing backup")
	}
	gotState, _ := os.ReadFile(filepath.Join(backups[0], "state.json"))
	gotCore, _ := os.ReadFile(filepath.Join(backups[0], "xray.json"))
	if string(gotState) != finalState || string(gotCore) != finalCore {
		t.Fatal("state and core were not captured after writers stopped")
	}
}
func TestSafePanelUpdateInstallsTheValidatedPrivateSnapshot(t *testing.T) {
	f := safePanelFixture(t)
	expected, _ := os.ReadFile(f.newBin)
	hook := filepath.Join(f.root, "stop-hook.sh")
	body := fmt.Sprintf("#!/bin/bash\nprintf '%%s' '# changed after validation' > %q\n", f.newBin)
	if err := os.WriteFile(hook, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	f.env = append(f.env, "MOCK_STOP_HOOK="+hook)
	out, err := f.run()
	if err != nil {
		t.Fatalf("snapshot update: %v\n%s", err, out)
	}
	got, _ := os.ReadFile(f.bin)
	if !bytes.Equal(got, expected) {
		t.Fatal("installed a mutable source instead of its validated private snapshot")
	}
}

func TestSafePanelRollbackReconcilesPendingJournalEvenWhenDiskMatches(t *testing.T) {
	f := safePanelFixture(t)
	mock, err := os.ReadFile(f.newBin)
	if err != nil {
		t.Fatal(err)
	}
	mock = bytes.Replace(mock, []byte("apply-routes-file) shift;"), []byte("apply-routes-file) printf '%s\\n' route-helper >> \"$SYSLOG\"; shift;"), 1)
	mock = bytes.Replace(mock, []byte("cp \"$from\" \"$to\";;"), []byte("cp \"$from\" \"$to\" && rm -f \"$to.revhub-routing.txn\";;"), 1)
	if err := os.WriteFile(f.newBin, mock, 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := f.run(); err != nil {
		t.Fatalf("update: %v\n%s", err, out)
	}
	// Model a helper crash after the real API mutation but before disk commit.
	// The fake helper above is explicitly only a script integration double.
	journal := f.core + ".revhub-routing.txn"
	if err := os.WriteFile(journal, []byte("pending transaction"), 0600); err != nil {
		t.Fatal(err)
	}
	paths, _ := filepath.Glob(filepath.Join(f.root, "var/backups/revhub/panel-*/rollback.sh"))
	if len(paths) != 1 {
		t.Fatal("rollback missing")
	}
	cmd := exec.Command("bash", paths[0])
	cmd.Env = f.env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rollback: %v\n%s", err, out)
	}
	calls, _ := os.ReadFile(f.log)
	if !strings.Contains(string(calls), "route-helper") {
		t.Fatal("disk equality bypassed recovery of a possibly mutated live routing table")
	}
	if _, err := os.Lstat(journal); !os.IsNotExist(err) {
		t.Fatal("pending journal survived supposedly successful rollback")
	}
}

func TestSafePanelRollbackKeepsCurrentPanelAndStateWhenHotRestoreFails(t *testing.T) {
	f := safePanelFixture(t)
	mock, err := os.ReadFile(f.newBin)
	if err != nil {
		t.Fatal(err)
	}
	mock = bytes.Replace(mock, []byte("apply-routes-file) shift;"), []byte("apply-routes-file) exit 9; shift;"), 1)
	if err := os.WriteFile(f.newBin, mock, 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := f.run(); err != nil {
		t.Fatalf("update: %v\n%s", err, out)
	}
	currentBinary, _ := os.ReadFile(f.bin)
	currentState := []byte(`{"clients":[{"id":"existing","uuid":"unchanged-test-identity","sub_token":"unchanged-test-token"}],"marker":"after activation"}`)
	if err := os.WriteFile(f.state, currentState, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.core, []byte(`{"routing":{"rules":[{"outboundTag":"block","network":"tcp,udp"}]}}`), 0640); err != nil {
		t.Fatal(err)
	}
	paths, _ := filepath.Glob(filepath.Join(f.root, "var/backups/revhub/panel-*/rollback.sh"))
	if len(paths) != 1 {
		t.Fatal("rollback missing")
	}
	cmd := exec.Command("bash", paths[0])
	cmd.Env = f.env
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("failed hot restore reported as success: %s", out)
	}
	binary, _ := os.ReadFile(f.bin)
	state, _ := os.ReadFile(f.state)
	if !bytes.Equal(binary, currentBinary) || !bytes.Equal(state, currentState) {
		t.Fatalf("old panel/state restored despite unconfirmed live routing rollback:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(f.root, "stopped")); !os.IsNotExist(err) {
		t.Fatal("current panel left stopped after refused rollback")
	}
}

func TestSafePanelRollbackDoesNotRestoreWhilePanelCannotStop(t *testing.T) {
	f := safePanelFixture(t)
	if out, err := f.run(); err != nil {
		t.Fatalf("update: %v\n%s", err, out)
	}
	currentBinary, _ := os.ReadFile(f.bin)
	currentState := []byte(`{"clients":[{"id":"existing","uuid":"unchanged-test-identity","sub_token":"unchanged-test-token"}],"marker":"last running save"}`)
	currentCore := []byte(`{"routing":{"rules":[{"outboundTag":"block","network":"tcp,udp"}]}}`)
	if err := os.WriteFile(f.state, currentState, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.core, currentCore, 0640); err != nil {
		t.Fatal(err)
	}
	mockPath := filepath.Join(f.root, "mockbin/systemctl")
	mock, err := os.ReadFile(mockPath)
	if err != nil {
		t.Fatal(err)
	}
	mock = bytes.Replace(mock, []byte(" stop) touch"), []byte(" stop) exit 8; touch"), 1)
	if err := os.WriteFile(mockPath, mock, 0755); err != nil {
		t.Fatal(err)
	}
	paths, _ := filepath.Glob(filepath.Join(f.root, "var/backups/revhub/panel-*/rollback.sh"))
	if len(paths) != 1 {
		t.Fatal("rollback missing")
	}
	cmd := exec.Command("bash", paths[0])
	cmd.Env = f.env
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("failed service stop reported as success: %s", out)
	}
	for path, want := range map[string][]byte{f.bin: currentBinary, f.state: currentState, f.core: currentCore} {
		got, _ := os.ReadFile(path)
		if !bytes.Equal(got, want) {
			t.Fatalf("rollback overwrote %s while panel writers may still run:\n%s", path, out)
		}
	}
}

func TestSafePanelUpdateRejectsPrivilegeBlockingUnit(t *testing.T) {
	f := safePanelFixture(t)
	f.env = append(f.env, "MOCK_NNP=yes")
	out, err := f.run()
	if err == nil {
		t.Fatal("accepted NoNewPrivileges unit that prevents hot apply")
	}
	log, _ := os.ReadFile(f.log)
	if strings.Contains(string(log), "stop revhub") {
		t.Fatal(fmt.Sprintf("stopped panel before failed prerequisite: %s", out))
	}
}
