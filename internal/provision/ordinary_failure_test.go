package provision

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"revhub/internal/bootstrap"
	"revhub/internal/sshx"
)

type ordinaryFailedHelper struct {
	routingRunnerMock
	match string
}

func (r *ordinaryFailedHelper) Run(command string) (string, error) {
	if strings.Contains(command, r.match) {
		r.commands = append(r.commands, command)
		return "no trustworthy apply result", errors.New("explicit unit SSH/helper failure")
	}
	return r.routingRunnerMock.Run(command)
}
func TestOrdinaryRemoteFailuresNeverReinstall(t *testing.T) {
	for _, match := range []string{"uid=$(id -u)", "__REVHUB_CACHE__=", "--protocol-version", "apply-routes-file --ordinary --artifacts"} {
		t.Run(match, func(t *testing.T) {
			svc, _, dir := newService(t)
			r := &ordinaryFailedHelper{routingRunnerMock: routingRunnerMock{uid: "0"}, match: match}
			svc.Open = func(sshx.Target) (bootstrap.Runner, error) { return r, nil }
			svc.RoutingBinary = filepath.Join(dir, "helper")
			if err := os.WriteFile(svc.RoutingBinary, []byte("unit helper"), 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.Deploy("hub"); err == nil {
				t.Fatal("ordinary failure silently accepted")
			}
			for _, command := range r.commands {
				for _, bad := range []string{"apt-get", "bash apply.sh", "systemctl restart", "command -v xray"} {
					if strings.Contains(command, bad) {
						t.Fatalf("failure fell back to bootstrap: %s", bad)
					}
				}
			}
		})
	}
}
