package provision

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"revhub/internal/bootstrap"
	"revhub/internal/gen"
	"revhub/internal/mgmt"
	"revhub/internal/model"
	"revhub/internal/sshx"
)

// ControlUnavailableError means no trustworthy HTTP-probe result was obtained.
// A controller must not count this as an unhealthy egress tunnel.
type ControlUnavailableError struct{ Err error }

func (e *ControlUnavailableError) Error() string {
	return "probe control plane unavailable: " + e.Err.Error()
}
func (e *ControlUnavailableError) Unwrap() error            { return e.Err }
func (e *ControlUnavailableError) ControlUnavailable() bool { return true }
func IsControlUnavailable(err error) bool                   { var e *ControlUnavailableError; return errors.As(err, &e) }

func marker(out, prefix string) (string, error) {
	value := ""
	found := false
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			if found {
				return "", fmt.Errorf("duplicate response marker %s", prefix)
			}
			value = strings.TrimPrefix(line, prefix)
			found = true
		}
	}
	if !found || value == "" {
		return "", fmt.Errorf("missing response marker %s", prefix)
	}
	return value, nil
}
func (s *Service) routingConnection(nodeID string, timeout time.Duration, connected ...func(string)) (bootstrap.Runner, error) {
	st := s.Store.Snapshot()
	n := findNode(&st, nodeID)
	if n == nil {
		return nil, &ControlUnavailableError{fmt.Errorf("node %q not found", nodeID)}
	}
	if s.Secrets == nil {
		return nil, &ControlUnavailableError{fmt.Errorf("SSH secrets unavailable")}
	}
	sec, _ := s.Secrets.Get(nodeID)
	deadline := time.Now().Add(timeout)
	var failures []error
	for _, addr := range mgmt.Addrs(st, *n) {
		if !time.Now().Before(deadline) {
			break
		}
		cli, err := s.opener()(sshx.Target{Addr: addr, User: n.SSHUser, Password: sec.Password, KeyPEM: []byte(sec.PrivateKey), HostKey: n.HostKey, Timeout: 3 * time.Second, Deadline: deadline})
		if err == nil {
			if len(connected) > 0 {
				connected[0](addr)
			}
			return cli, nil
		}
		failures = append(failures, err)
		var mismatch *sshx.HostKeyMismatch
		if errors.As(err, &mismatch) {
			break
		}
	}
	if len(failures) == 0 {
		failures = append(failures, fmt.Errorf("no SSH address or deadline exceeded"))
	}
	return nil, &ControlUnavailableError{errors.Join(failures...)}
}
func closeRunner(r bootstrap.Runner) {
	if c, ok := r.(interface{ Close() error }); ok {
		_ = c.Close()
	}
}

const routingHelper = "/usr/local/libexec/revhub-routing"

var privateRoutingDir = regexp.MustCompile(`^/root/\.revhub-routing\.[A-Za-z0-9]{8,}$`)

// DeployRouting uploads just this node's candidate to a root-private directory.
// The cached, hash-verified Go helper talks to the existing Xray API; this path
// never bootstraps packages, touches WireGuard, or falls back to a restart.
func (s *Service) DeployRouting(nodeID string) (output string, err error) {
	return s.deployNode(nodeID, false)
}

// deployNode shares the verified transport/cache with strict hot apply. Ordinary
// mode uploads only this node's artifacts; root selects hot/full under one lock.
// Transport, helper, API and verification errors are terminal, never reinstall.
func (s *Service) deployNode(nodeID string, ordinary bool) (output string, err error) {
	st := s.Store.Snapshot()
	if err := st.Validate(); err != nil {
		return "", err
	}
	candidate, err := gen.XrayJSON(st, nodeID)
	if err != nil {
		return "", err
	}
	bin := s.RoutingBinary
	if bin == "" {
		bin, err = os.Executable()
		if err != nil {
			return "", err
		}
	}
	helper, err := os.ReadFile(bin)
	if err != nil {
		return "", fmt.Errorf("routing helper binary: %w", err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(helper))
	connectedAddr := ""
	cli, err := s.routingConnection(nodeID, 2*time.Minute, func(addr string) { connectedAddr = addr })
	if err != nil {
		return "", err
	}
	defer closeRunner(cli)
	out, err := cli.Run("uid=$(id -u) || exit 1; printf '\\n__REVHUB_UID__=%s\\n' \"$uid\"")
	if err != nil {
		return out, fmt.Errorf("routing-only root check: %w", err)
	}
	uid, err := marker(out, "__REVHUB_UID__=")
	if err != nil || uid != "0" {
		return "", fmt.Errorf("routing-only requires verified remote uid=0 (uid=%q, %v)", uid, err)
	}
	out, err = cli.Run("umask 077; d=$(mktemp -d /root/.revhub-routing.XXXXXXXX) || exit 1; printf '\\n__REVHUB_TMP__=%s\\n' \"$d\"")
	if err != nil {
		return out, err
	}
	dir, err := marker(out, "__REVHUB_TMP__=")
	if err != nil || !privateRoutingDir.MatchString(dir) {
		return "", fmt.Errorf("invalid root-private routing directory: %v", err)
	}
	defer func() {
		cleanupOut, cleanupErr := cli.Run("rm -rf -- " + sshx.ShellQuote(dir))
		if cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("routing upload cleanup: %w: %s", cleanupErr, cleanupOut))
		}
	}()
	// Verify the entire helper parent chain even when the binary is cached:
	// a correct file hash is insufficient in an attacker-writable directory.
	out, err = cli.Run(`set -eu
safe_dir() { [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u "$1")" = 0 ] && [ "$((0$(stat -c %a "$1") & 022))" -eq 0 ]; }
safe_dir /usr; safe_dir /usr/local
if [ ! -e /usr/local/libexec ]; then install -d -o root -g root -m 755 /usr/local/libexec; fi
safe_dir /usr/local/libexec
printf '__REVHUB_DIR__=ready\n'`)
	if err != nil {
		return out, fmt.Errorf("unsafe routing helper directory: %w", err)
	}
	if status, markerErr := marker(out, "__REVHUB_DIR__="); markerErr != nil || status != "ready" {
		return "", fmt.Errorf("routing helper directory verification failed: %v", markerErr)
	}
	checkCache := func() (bool, error) {
		cmd := "if [ -f " + routingHelper + " ] && [ ! -L " + routingHelper + " ] && [ \"$(stat -c %u:%a " + routingHelper + ")\" = 0:700 ] && [ \"$(sha256sum " + routingHelper + " | cut -d ' ' -f1)\" = " + sshx.ShellQuote(sum) + " ]; then printf '__REVHUB_CACHE__=ready\\n'; else printf '__REVHUB_CACHE__=missing\\n'; fi"
		out, err := cli.Run(cmd)
		if err != nil {
			return false, err
		}
		status, err := marker(out, "__REVHUB_CACHE__=")
		return status == "ready", err
	}
	ready, err := checkCache()
	if err != nil {
		return "", err
	}
	if !ready {
		upload := dir + "/helper"
		if err := cli.Upload(upload, helper, 0700); err != nil {
			return "", err
		}
		// Refuse a writable/symlinked libexec. install into a fresh inode before
		// rename so concurrent readers never execute a partially written binary.
		cmd := "set -eu; test ! -L /usr/local/libexec; install -d -o root -g root -m 755 /usr/local/libexec; test \"$(stat -c %u:%a /usr/local/libexec)\" = 0:755; printf '%s  %s\\n' " + sshx.ShellQuote(sum) + " " + sshx.ShellQuote(upload) + " | sha256sum -c -; tmp=$(mktemp /usr/local/libexec/.revhub-routing.XXXXXXXX); trap 'rm -f -- \"$tmp\"' EXIT; install -o root -g root -m 700 " + sshx.ShellQuote(upload) + " \"$tmp\"; mv -fT -- \"$tmp\" " + routingHelper
		out, err := cli.Run(cmd)
		if err != nil {
			return out, fmt.Errorf("install routing helper: %w", err)
		}
		ready, err = checkCache()
		if err != nil || !ready {
			return "", fmt.Errorf("routing helper hash/ownership read-back failed: %v", err)
		}
	}
	versionArgs, protocol := "", "revhub-routing-v1"
	name, applyArgs := "candidate.json", " --candidate "
	if ordinary {
		files, err := gen.Artifacts(st, nodeID)
		if err != nil {
			return "", err
		}
		candidate, err = json.Marshal(files)
		if err != nil {
			return "", err
		}
		versionArgs, protocol = " --ordinary", "revhub-node-apply-v1"
		name, applyArgs = "artifacts.json", " --ordinary --artifacts "
	}
	out, err = cli.Run(routingHelper + " apply-routes-file --protocol-version" + versionArgs)
	if err != nil || strings.TrimSpace(out) != protocol {
		return out, fmt.Errorf("incompatible routing helper (no core restart attempted): %v", err)
	}
	path := dir + "/" + name
	if err := cli.Upload(path, candidate, 0600); err != nil {
		return "", err
	}
	command := routingHelper + " apply-routes-file" + applyArgs + sshx.ShellQuote(path)
	if ordinary {
		for _, b := range st.Balancers {
			if st.ActiveBalancer(b.ID) {
				command += " --protect-core"
				break
			}
		}
	}
	out, err = cli.Run(command)
	if err != nil {
		return out, fmt.Errorf("remote node apply (no restart fallback): %w", err)
	}
	if ordinary {
		via := "direct"
		host, _, _ := net.SplitHostPort(connectedAddr)
		for _, t := range st.Tunnels {
			_, to, addrErr := t.Addrs()
			if t.Enabled && t.ToNode == nodeID && t.Kind != model.TunnelVLESS && addrErr == nil && host == to {
				via = "tunnel:" + t.Name
			}
		}
		if err := s.Store.Patch(func(st *model.State) error {
			if n := findNode(st, nodeID); n != nil {
				n.MgmtVia = via
				n.HostKey = cli.HostKey()
			}
			return nil
		}); err != nil {
			return out, fmt.Errorf("node applied; save management metadata: %w", err)
		}
	}
	return strings.TrimSpace(out), nil
}

// ProbeRouting performs real HTTP through the entry's own loopback SOCKS port.
// SSH banners and missing/ambiguous command results are control-plane unknown,
// never evidence that a tunnel or its outbound is alive/dead.
func (s *Service) ProbeRouting(nodeID string, port int, targetURL string, timeout time.Duration) error {
	if port < 1 || port > 65535 || timeout <= 0 {
		return &ControlUnavailableError{fmt.Errorf("invalid probe port/timeout")}
	}
	u, err := url.Parse(targetURL)
	if err != nil || u == nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.ContainsAny(targetURL, "\r\n\x00") {
		return &ControlUnavailableError{fmt.Errorf("probe URL must be credential-free HTTP(S)")}
	}
	cli, err := s.routingConnection(nodeID, timeout)
	if err != nil {
		return err
	}
	defer closeRunner(cli)
	seconds := strconv.FormatFloat(timeout.Seconds(), 'f', 3, 64)
	command := "code=$(curl -q --silent --show-error --fail --location --max-redirs 3 --proto '=http,https' --proto-redir '=http,https' --noproxy '' --proxy " + sshx.ShellQuote(fmt.Sprintf("socks5h://127.0.0.1:%d", port)) + " --connect-timeout " + seconds + " --max-time " + seconds + " --output /dev/null --write-out '%{http_code}' --url " + sshx.ShellQuote(targetURL) + "); rc=$?; printf '\\n__REVHUB_PROBE__=%s:%s\\n' \"$rc\" \"$code\""
	out, err := cli.Run(command)
	if err != nil {
		return &ControlUnavailableError{err}
	}
	result, err := marker(out, "__REVHUB_PROBE__=")
	if err != nil {
		return &ControlUnavailableError{err}
	}
	parts := strings.Split(result, ":")
	if len(parts) != 2 {
		return &ControlUnavailableError{fmt.Errorf("invalid probe result")}
	}
	rc, e1 := strconv.Atoi(parts[0])
	status, e2 := strconv.Atoi(parts[1])
	if e1 != nil || e2 != nil || rc < 0 || rc > 255 || status < 0 || status > 599 {
		return &ControlUnavailableError{fmt.Errorf("invalid probe status")}
	}
	if rc == 7 {
		return &ControlUnavailableError{fmt.Errorf("entry loopback SOCKS listener unavailable (curl exit 7)")}
	}
	if rc == 126 || rc == 127 {
		return &ControlUnavailableError{fmt.Errorf("remote curl unavailable (exit %d)", rc)}
	}
	if rc != 0 || status < 200 || status >= 400 {
		return fmt.Errorf("HTTP through service probe failed (curl exit %d, HTTP %03d)", rc, status)
	}
	return nil
}
