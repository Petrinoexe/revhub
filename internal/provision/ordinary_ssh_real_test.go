package provision

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"revhub/internal/apply"
	"revhub/internal/gen"
	"revhub/internal/model"
	"revhub/internal/secrets"
	"revhub/internal/store"
)

// Real loopback SSH transport, real uploaded helper and real Xray. The SSH
// server's exec adapter maps privileged absolute paths into a disposable node
// fixture; it is NOT sshd/systemd or a real WG deployment. No canned command
// success, UID, hash, API, validation or probe responses are manufactured.
type ordinarySSHNode struct {
	root, config, installed string
	mu                      sync.Mutex
	commands                []string
	block, entered, release chan struct{}
}

func (n *ordinarySSHNode) serveCommand(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	for req := range requests {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			_ = req.Reply(false, nil)
			return
		}
		command := payload.Command
		n.mu.Lock()
		n.commands = append(n.commands, command)
		block := n.block != nil && strings.Contains(command, "apply-routes-file --ordinary --artifacts")
		if block {
			n.block = nil
			close(n.entered)
		}
		n.mu.Unlock()
		if block {
			<-n.release
		}
		command = strings.NewReplacer("/usr", n.root+"/usr", "/root", n.root+"/root").Replace(command)
		if strings.Contains(command, "apply-routes-file --ordinary --artifacts") {
			command += " --config " + fmt.Sprintf("%q", n.config) + " --installed-artifacts " + fmt.Sprintf("%q", n.installed)
		}
		_ = req.Reply(true, nil)
		cmd := exec.Command("sh", "-c", command)
		cmd.Stdin = ch
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = ch.Stderr()
		status := uint32(0)
		if err := cmd.Run(); err != nil {
			status = 1
			if exit, ok := err.(*exec.ExitError); ok {
				status = uint32(exit.ExitCode())
			}
		}
		_, _ = ch.Write([]byte(strings.ReplaceAll(stdout.String(), n.root+"/root", "/root")))
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
		return
	}
}
func (n *ordinarySSHNode) start(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, channels, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					_ = c.Close()
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				for channel := range channels {
					if channel.ChannelType() != "session" {
						_ = channel.Reject(ssh.UnknownChannelType, "session required")
						continue
					}
					ch, reqs, err := channel.Accept()
					if err == nil {
						go n.serveCommand(ch, reqs)
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestOrdinaryAndQueuedRemoteSavesRealSSHRealXray(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("run isolated test binary with unshare -Urn, loopback up")
	}
	bin, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("real Xray unavailable")
	}
	t.Setenv("XRAY_BIN", bin)
	dir := t.TempDir()
	helper := filepath.Join(dir, "helper")
	build := exec.Command("go", "build", "-o", helper, "../../cmd/revhub")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build real helper: %v: %s", err, out)
	}
	node := &ordinarySSHNode{root: filepath.Join(dir, "node"), config: filepath.Join(dir, "live.json"), installed: filepath.Join(dir, "installed")}
	for _, path := range []string{"root", "usr/local/libexec"} {
		if err := os.MkdirAll(filepath.Join(node.root, path), 0755); err != nil {
			t.Fatal(err)
		}
	}
	addr := node.start(t)
	st := model.State{Nodes: []model.Node{{ID: "entry", Core: "xray", SSHAddr: addr, SSHUser: "root", PublicAddr: "127.0.0.1:33441"}, {ID: "exit", Core: "xray", PublicAddr: "127.0.0.2:34441"}}, Inbounds: []model.Inbound{{ID: "in", NodeID: "entry", Tag: "users", Kind: model.InboundVLESS, Security: "none", Port: 33441, Enabled: true}}, Clients: []model.Client{{ID: "c", Email: "fixture", Inbounds: []string{"in"}, Enabled: true}}, Balancers: []model.Balancer{{ID: "pool", Name: "Pool", NodeID: "entry", PrimaryTunnelIDs: []string{"a"}, FallbackTunnelID: "b"}}, Routes: []model.Rule{{ID: "before", NodeID: "entry", Enabled: true, Domain: []string{"full:bypass.test"}, Outbound: "direct"}, {ID: "sticky", NodeID: "entry", Enabled: true, Inbound: []string{"users"}, Outbound: "bal:pool"}}}
	for i, id := range []string{"a", "b"} {
		st.Tunnels = append(st.Tunnels, model.Tunnel{ID: id, Name: id, FromNode: "entry", ToNode: "exit", Kind: model.TunnelVLESS, Security: "none", ListenPortT: 34441 + i, Enabled: true})
	}
	st.Normalize()
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "state.json")
	db, err := store.Open(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Replace(st); err != nil {
		t.Fatal(err)
	}
	sec, err := secrets.Open(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := sec.Set("entry", secrets.Secret{Password: "loopback-fixture"}); err != nil {
		t.Fatal(err)
	}
	files, err := gen.Artifacts(st, "entry")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gen.WriteArtifacts(node.installed, files); err != nil {
		t.Fatal(err)
	}
	old, err := gen.XrayJSON(st, "entry")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(node.config, old, 0640); err != nil {
		t.Fatal(err)
	}
	core := exec.Command(bin, "run", "-c", node.config)
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = core.Process.Kill(); _ = core.Wait() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, e := net.DialTimeout("tcp", "127.0.0.1:62789", 50*time.Millisecond)
		if e == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("real core API did not listen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	remote := &Service{Store: db, Secrets: sec, RoutingBinary: helper}
	applier := &apply.Service{Store: db, Secrets: sec, OutDir: filepath.Join(dir, "out"), LocalNode: "exit", Method: "off", Remote: remote}
	if err := db.Patch(func(st *model.State) error { st.Routes[0].Outbound = "block"; return nil }); err != nil {
		t.Fatal(err)
	}
	res, err := applier.ApplyNode("entry")
	if err != nil || !res.OK || !strings.Contains(res.Output, "no restart") {
		t.Fatalf("ordinary real SSH routing: %+v %v", res, err)
	}
	before, _ := os.ReadFile(node.config)
	if err := db.Patch(func(st *model.State) error { st.Inbounds[0].Port++; return nil }); err != nil {
		t.Fatal(err)
	}
	res, err = applier.ApplyNode("entry")
	if err == nil || !strings.Contains(res.Err, "--allow-restart") {
		t.Fatalf("protected core edit allowed: %+v %v", res, err)
	}
	got, _ := os.ReadFile(node.config)
	if string(got) != string(before) {
		t.Fatal("protected failure changed live config")
	}
	if err := db.Patch(func(st *model.State) error { st.Inbounds[0].Port--; st.Routes[0].Outbound = "direct"; return nil }); err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	node.block = make(chan struct{})
	node.entered = make(chan struct{})
	node.release = make(chan struct{})
	node.mu.Unlock()
	done := make(chan apply.Report, 1)
	go func() { done <- applier.ApplyNow("save-ordinary") }()
	select {
	case <-node.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("ordinary save did not reach helper")
	}
	if err := db.Patch(func(st *model.State) error {
		st.Routes[1].Outbound = "direct"
		st.Balancers = nil
		st.BalancerStates = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	applier.Start("save-last-pool")
	close(node.release)
	first := <-done
	if first.Failed() != 0 {
		t.Fatalf("first save failed: %+v", first)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		last := applier.Last()
		if !last.Running && last.Reason == "save-last-pool" {
			if last.Failed() != 0 {
				t.Fatalf("queued save failed: %+v", last)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("queued save lost: %+v", last)
		}
		time.Sleep(10 * time.Millisecond)
	}
	desired, err := gen.XrayJSON(db.Snapshot(), "entry")
	if err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(node.config)
	if string(got) != string(desired) {
		t.Fatal("last-pool removal not persisted")
	}
	var oldConfig struct {
		Inbounds []struct {
			Tag  string `json:"tag"`
			Port int    `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(old, &oldConfig); err != nil {
		t.Fatal(err)
	}
	for _, in := range oldConfig.Inbounds {
		if strings.HasPrefix(in.Tag, gen.BalancerProbePrefix) {
			c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", in.Port), 100*time.Millisecond)
			if e == nil {
				_ = c.Close()
				t.Fatal("old probe still listening")
			}
		}
	}
	// The same real process must still answer the API after the queued save.
	if out, err := exec.Command(bin, "api", "lsrules", "--server=127.0.0.1:62789").CombinedOutput(); err != nil {
		t.Fatalf("core not alive after hot saves: %v: %s", err, out)
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	for _, command := range node.commands {
		for _, bad := range []string{"apt-get", "bash apply.sh", "systemctl restart", "wg-quick", "state.json", "secrets.json"} {
			if strings.Contains(command, bad) {
				t.Fatalf("ordinary SSH command invoked %s", bad)
			}
		}
	}
}
