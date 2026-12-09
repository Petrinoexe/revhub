package sshx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// uploadSSHServer uses the real SSH wire protocol over TCP loopback and runs
// received exec requests in a real shell as the unprivileged test user. Nothing
// is installed: all upload targets and the shell's working directory are private
// t.TempDir directories. No sshd, production credentials, root or VPS is used.
type uploadSSHServer struct {
	client   *Client
	mu       sync.Mutex
	commands []string
	active   int
	done     chan error
}

func startUploadSSHServer(t *testing.T, dir string, env ...string) *uploadSSHServer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &uploadSSHServer{done: make(chan error, 1)}
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			s.done <- err
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
		conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			s.done <- err
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(requests)
		var sessions sync.WaitGroup
		for incoming := range channels {
			if incoming.ChannelType() != "session" {
				_ = incoming.Reject(ssh.UnknownChannelType, "only session supported")
				continue
			}
			channel, requests, err := incoming.Accept()
			if err != nil {
				continue
			}
			s.mu.Lock()
			s.active++
			s.mu.Unlock()
			sessions.Add(1)
			go func() {
				defer sessions.Done()
				defer func() { s.mu.Lock(); s.active--; s.mu.Unlock() }()
				defer channel.Close()
				for req := range requests {
					if req.Type != "exec" {
						_ = req.Reply(false, nil)
						continue
					}
					var payload struct{ Command string }
					if ssh.Unmarshal(req.Payload, &payload) != nil {
						_ = req.Reply(false, nil)
						return
					}
					s.mu.Lock()
					s.commands = append(s.commands, payload.Command)
					s.mu.Unlock()
					_ = req.Reply(true, nil)
					go ssh.DiscardRequests(requests)
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					command := exec.CommandContext(ctx, "sh", "-c", payload.Command)
					command.Dir = dir
					command.Env = append(os.Environ(), env...)
					command.Stdout, command.Stderr = channel, channel.Stderr()
					stdin, err := command.StdinPipe()
					if err == nil {
						err = command.Start()
					}
					status := uint32(0)
					if err == nil {
						copied := make(chan struct{})
						go func() { _, _ = io.Copy(stdin, channel); _ = stdin.Close(); close(copied) }()
						err = command.Wait()
						// Close below unblocks an stdin copier when the command fails early.
						defer func() { _ = channel.Close(); <-copied }()
					}
					if err != nil {
						status = 1
						if exit, ok := err.(*exec.ExitError); ok {
							status = uint32(exit.ExitCode())
						} else {
							_, _ = fmt.Fprint(channel.Stderr(), err)
						}
					}
					_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
					return
				}
			}()
		}
		sessions.Wait()
		s.done <- conn.Wait()
	}()
	s.client, err = Dial(Target{Addr: listener.Addr().String(), User: "upload-test", Password: "test-only", Timeout: 3 * time.Second, Deadline: time.Now().Add(15 * time.Second)})
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.client.Close()
		_ = listener.Close()
		select {
		case err := <-s.done:
			if err != nil && err != io.EOF {
				t.Logf("loopback SSH transport closed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("loopback SSH server/session cleanup did not finish")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.active != 0 {
			t.Errorf("upload left %d active SSH sessions", s.active)
		}
	})
	return s
}

func TestUploadStreamsCompiledPanelBinary(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	buildDir := t.TempDir()
	binary := filepath.Join(buildDir, "revhub")
	build := exec.Command("go", "build", "-o", binary, "./cmd/revhub")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build actual panel: %v\n%s", err, out)
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 8<<20 {
		t.Fatalf("panel payload unexpectedly small: %d bytes", len(data))
	}
	if string(data[:4]) != "\x7fELF" {
		t.Fatal("payload is not the compiled ELF panel")
	}
	dir := t.TempDir()
	server := startUploadSSHServer(t, dir)
	destination := filepath.Join(dir, "private space's; literal", "panel's $(false).bin")
	if err := server.client.Upload(destination, data, 0700); err != nil {
		t.Fatalf("upload actual compiled panel (%d bytes): %s", len(data), tail(err.Error(), 400))
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	wantHash, gotHash := sha256.Sum256(data), sha256.Sum256(got)
	if len(got) != len(data) || gotHash != wantHash {
		t.Fatalf("corrupt upload: bytes=%d want=%d SHA256=%x want=%x", len(got), len(data), gotHash, wantHash)
	}
	info, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("helper permissions = %o, want 700", info.Mode().Perm())
	}
	server.mu.Lock()
	commands := append([]string(nil), server.commands...)
	server.mu.Unlock()
	if len(commands) != 1 {
		t.Fatalf("exec requests = %d, want 1", len(commands))
	}
	if len(commands[0]) >= 8<<10 {
		t.Fatalf("exec command = %d bytes, must be <8192", len(commands[0]))
	}
	if strings.Contains(commands[0], "base64") {
		t.Fatal("actual Upload still encodes payload in exec command")
	}
	t.Logf("compiled panel bytes=%d SHA256=%x; max exec command=%d bytes (<8192)", len(got), gotHash, len(commands[0]))
}

func TestUploadRelativeBinaryAndEmptyFiles(t *testing.T) {
	dir := t.TempDir()
	server := startUploadSSHServer(t, dir)
	for _, tc := range []struct {
		name string
		path string
		data []byte
		mode os.FileMode
	}{
		{"binary", "-literal ' $(false); data", []byte{0, '\n', '\r', 0xff, 0x7f, 0}, 0600},
		{"empty-replacement", "-literal ' $(false); data", nil, 0640},
		{"private-parent", "nested private's/data", []byte("secret"), 0600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := server.client.Upload(tc.path, tc.data, tc.mode); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(dir, tc.path))
			if err != nil || !bytes.Equal(got, tc.data) {
				t.Fatalf("uploaded bytes = %x, want %x, err=%v", got, tc.data, err)
			}
			info, err := os.Stat(filepath.Join(dir, tc.path))
			if err != nil || info.Mode().Perm() != tc.mode {
				t.Fatalf("uploaded permissions: %v, %v; want %o", info, err, tc.mode)
			}
		})
	}
	info, err := os.Stat(filepath.Join(dir, "nested private's"))
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("new parent directory is not private: %v, %v", info, err)
	}
	leftovers, err := filepath.Glob(filepath.Join(dir, ".revhub-upload.*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("successful uploads left staging files: %v, %v", leftovers, err)
	}
}

func TestUploadBoundsExecCommandForLongPath(t *testing.T) {
	dir := t.TempDir()
	server := startUploadSSHServer(t, dir)
	// Quotes expand during shell escaping; invalid remote paths must not become
	// oversized exec requests even when their unescaped length looks modest.
	destination := filepath.Join(dir, strings.Repeat("'", 3000))
	if err := server.client.Upload(destination, []byte("x"), 0600); err == nil {
		t.Fatal("oversized exec command accepted")
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.commands) != 0 {
		t.Fatalf("sent an oversized exec command: %d bytes", len(server.commands[0]))
	}
}

func TestUploadRefusesDestinationSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "unrelated-private-file")
	if err := os.WriteFile(victim, []byte("keep original"), 0600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "symlink")
	if err := os.Symlink(victim, destination); err != nil {
		t.Fatal(err)
	}
	server := startUploadSSHServer(t, dir)
	err := server.client.Upload(destination, []byte("must not overwrite victim"), 0700)
	got, readErr := os.ReadFile(victim)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != "keep original" {
		t.Fatalf("upload followed destination symlink and overwrote unrelated file: %q", got)
	}
	if err == nil {
		t.Fatal("upload accepted a symlink destination")
	}
}

func TestUploadRefusesSymlinkParent(t *testing.T) {
	for _, name := range []string{"link", "link\n"} {
		t.Run(fmt.Sprintf("%q", name), func(t *testing.T) {
			dir := t.TempDir()
			other := filepath.Join(dir, "unrelated")
			if err := os.Mkdir(other, 0700); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dir, name)
			if err := os.Symlink(other, link); err != nil {
				t.Fatal(err)
			}
			server := startUploadSSHServer(t, dir)
			err := server.client.Upload(filepath.Join(link, "nested", "payload"), []byte("secret"), 0600)
			entries, readErr := os.ReadDir(other)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(entries) != 0 {
				t.Fatal("upload followed a symlink ancestor into an unrelated directory")
			}
			if err == nil {
				t.Fatal("upload accepted a symlink parent")
			}
		})
	}
}

func TestUploadRejectsShortRemoteWrite(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	// Model a clean EOF after only a prefix of stdin: a partial transfer must
	// never replace a complete destination just because the reader exits zero.
	if err := os.WriteFile(filepath.Join(bin, "cat"), []byte("#!/bin/sh\ndd bs=1024 count=1 2>/dev/null\n"), 0700); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "existing")
	if err := os.WriteFile(destination, []byte("previous complete file"), 0600); err != nil {
		t.Fatal(err)
	}
	server := startUploadSSHServer(t, dir, "PATH="+bin+":"+os.Getenv("PATH"))
	err := server.client.Upload(destination, bytes.Repeat([]byte("x"), 64<<10), 0600)
	got, readErr := os.ReadFile(destination)
	if readErr != nil || string(got) != "previous complete file" {
		t.Fatalf("short remote write replaced the complete destination: bytes=%d readErr=%v uploadErr=%v", len(got), readErr, err)
	}
	if err == nil {
		t.Fatal("short remote write reported success")
	}
	leftovers, readErr := filepath.Glob(filepath.Join(dir, ".revhub-upload.*"))
	if readErr != nil || len(leftovers) != 0 {
		t.Fatalf("short remote write left staging files: %v, %v", leftovers, readErr)
	}
}

func TestUploadPropagatesRemoteSizeCheckFailure(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "wc"), []byte("#!/bin/sh\nprintf 'intentional size-check failure\\n' >&2\nexit 72\n"), 0700); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "existing")
	if err := os.WriteFile(destination, []byte("previous complete file"), 0600); err != nil {
		t.Fatal(err)
	}
	server := startUploadSSHServer(t, dir, "PATH="+bin+":"+os.Getenv("PATH"))
	err := server.client.Upload(destination, []byte("new content"), 0600)
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 72 || !strings.Contains(err.Error(), "intentional size-check failure") {
		t.Fatalf("remote size-check error was ignored: %v", err)
	}
	got, readErr := os.ReadFile(destination)
	if readErr != nil || string(got) != "previous complete file" {
		t.Fatalf("failed size check replaced destination: %q, %v", got, readErr)
	}
	leftovers, readErr := filepath.Glob(filepath.Join(dir, ".revhub-upload.*"))
	if readErr != nil || len(leftovers) != 0 {
		t.Fatalf("failed size check left staging files: %v, %v", leftovers, readErr)
	}
}

func TestUploadEarlyRemoteFailureKeepsDestinationAndCleansSession(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	// The remote reader really consumes part of stdin, verifies the open staging
	// file is private, then fails before the SSH window can accept the payload.
	reader := `#!/bin/sh
[ "$(stat -Lc %a /proc/self/fd/1)" = 600 ] || { printf 'staging was not private\n' >&2; exit 74; }
dd bs=1024 count=1 of=/dev/null 2>/dev/null
printf 'intentional remote upload failure\n' >&2
exit 73
`
	if err := os.WriteFile(filepath.Join(bin, "cat"), []byte(reader), 0700); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "existing")
	if err := os.WriteFile(destination, []byte("previous complete file"), 0644); err != nil {
		t.Fatal(err)
	}
	server := startUploadSSHServer(t, dir, "PATH="+bin+":"+os.Getenv("PATH"))
	data := bytes.Repeat([]byte{0, 0xff, 0x7f, '\n'}, 4<<20)
	started := time.Now()
	err := server.client.Upload(destination, data, 0600)
	if time.Since(started) > 3*time.Second {
		t.Fatal("early failure blocked uploading the remaining stdin until a deadline")
	}
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 73 || !strings.Contains(err.Error(), "intentional remote upload failure") {
		t.Fatalf("lost remote status/stderr: %v", err)
	}
	got, err := os.ReadFile(destination)
	if err != nil || string(got) != "previous complete file" {
		t.Fatalf("failed upload changed destination: %q, %v", got, err)
	}
	info, err := os.Stat(destination)
	if err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("failed upload changed destination permissions: %v, %v", info, err)
	}
	leftovers, err := filepath.Glob(filepath.Join(dir, ".revhub-upload.*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("failed upload left staging files: %v, %v", leftovers, err)
	}
	out, err := server.client.Run("printf 'connection-still-usable'")
	if err != nil || out != "connection-still-usable" {
		t.Fatalf("failed upload did not release its SSH session: %q, %v", out, err)
	}
}
