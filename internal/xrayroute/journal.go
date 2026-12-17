package xrayroute

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
)

const journalSuffix = ".revhub-routing.txn"
const journalLimit = 64 << 20

// A journal is written durably before any live mutation. Config bytes are
// base64-encoded by JSON so original formatting and file identity survive.
// Only the privileged applier owns this 0600 file; unprivileged local tests use
// their own effective UID in a private directory, production helpers use root.
type transactionJournal struct {
	Version   int    `json:"version"`
	Config    string `json:"config"`
	Phase     string `json:"phase"`
	Previous  []byte `json:"previous"`
	Candidate []byte `json:"candidate"`
	UID       uint32 `json:"uid"`
	GID       uint32 `json:"gid"`
	Mode      uint32 `json:"mode"`
}

func transactionParent(path string) error {
	parent := filepath.Dir(path)
	st, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("routing transaction requires an owned nonsymlink config directory")
	}
	protected := st.Mode().Perm()&0022 == 0
	// A writable inner directory is safe only when enclosed in an owned 0700
	// directory (e.g. Go's private temporary-root / writable 001 test directory).
	// Reject aliases through symlinked ancestors too, not just the final parent.
	for p := parent; ; p = filepath.Dir(p) {
		s, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if s.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlinked routing transaction directory")
		}
		if owner, ok := s.Sys().(*syscall.Stat_t); ok && owner.Uid == uint32(os.Geteuid()) && s.Mode().Perm()&0077 == 0 {
			protected = true
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	if !protected {
		return fmt.Errorf("routing transaction config directory is writable by other users")
	}
	return nil
}
func readRegular(path string, private bool) ([]byte, os.FileInfo, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("routing transaction target is not a regular file")
	}
	if private && (stat.Uid != uint32(os.Geteuid()) || st.Mode().Perm() != 0600 || stat.Nlink != 1) {
		return nil, nil, fmt.Errorf("routing journal must be owned, private 0600, and have one link")
	}
	if st.Size() > journalLimit {
		return nil, nil, fmt.Errorf("routing transaction file exceeds size limit")
	}
	data, err := io.ReadAll(io.LimitReader(f, journalLimit+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > journalLimit {
		return nil, nil, fmt.Errorf("routing transaction file exceeds size limit")
	}
	return data, st, nil
}
func (j *transactionJournal) validate(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if j.Version != 1 || j.Config != absolute || j.Mode > 0777 {
		return fmt.Errorf("unrecognized routing journal identity or metadata")
	}
	switch j.Phase {
	case "prepared", "probes", "rules", "persisted", "rollback":
	default:
		return fmt.Errorf("unrecognized routing journal phase")
	}
	change, err := Classify(j.Previous, j.Candidate)
	if err != nil || (change != RoutingOnly && change != ClientsChanged) {
		return fmt.Errorf("routing journal does not describe a supported hot-only delta")
	}
	for _, data := range [][]byte{j.Previous, j.Candidate} {
		c, err := decode(data)
		if err != nil {
			return err
		}
		if err := requireAPIRule(c); err != nil {
			return err
		}
		if _, _, err := splitProbes(c); err != nil {
			return err
		}
		if _, err := expectedRules(c); err != nil {
			return err
		}
		if _, err := apiAddress(c); err != nil {
			return err
		}
	}
	return nil
}
func sameTransaction(a, b *transactionJournal) bool {
	return a.Version == b.Version && a.Config == b.Config && a.UID == b.UID && a.GID == b.GID && a.Mode == b.Mode && bytes.Equal(a.Previous, b.Previous) && bytes.Equal(a.Candidate, b.Candidate)
}
func readJournal(path string) (*transactionJournal, error) {
	if err := transactionParent(path); err != nil {
		return nil, err
	}
	data, _, err := readRegular(path+journalSuffix, true)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read routing journal: %w", err)
	}
	var j transactionJournal
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&j); err != nil {
		return nil, fmt.Errorf("invalid routing journal: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("routing journal has trailing content")
	}
	if err := j.validate(path); err != nil {
		return nil, err
	}
	return &j, nil
}
func syncDirectory(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func writeJournal(path string, j *transactionJournal) error {
	if err := j.validate(path); err != nil {
		return err
	}
	current, err := readJournal(path)
	if err != nil {
		return err
	}
	if current != nil && !sameTransaction(current, j) {
		return fmt.Errorf("refusing to overwrite an unrelated routing journal")
	}
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if len(data) > journalLimit {
		return fmt.Errorf("routing journal exceeds size limit")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".revhub-routing-txn-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path+journalSuffix); err != nil {
		return err
	}
	return syncDirectory(path)
}
func removeJournal(path string, j *transactionJournal) error {
	current, err := readJournal(path)
	if err != nil {
		return err
	}
	if current == nil {
		return nil
	}
	if !sameTransaction(current, j) {
		return fmt.Errorf("refusing to remove an unrelated routing journal")
	}
	if err := os.Remove(path + journalSuffix); err != nil {
		return err
	}
	return syncDirectory(path)
}
func newJournal(path string, previous, candidate []byte, info os.FileInfo) (*transactionJournal, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("missing config ownership metadata")
	}
	return &transactionJournal{Version: 1, Config: absolute, Phase: "prepared", Previous: previous, Candidate: candidate, UID: stat.Uid, GID: stat.Gid, Mode: uint32(info.Mode().Perm())}, nil
}
func (j *transactionJournal) disk(path string) ([]byte, os.FileInfo, error) {
	data, info, err := readRegular(path, false)
	if err != nil {
		return nil, nil, err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Uid != j.UID || stat.Gid != j.GID || uint32(info.Mode().Perm()) != j.Mode || (!bytes.Equal(data, j.Previous) && !bytes.Equal(data, j.Candidate)) {
		return nil, nil, fmt.Errorf("routing transaction refused: disk config is outside its journal")
	}
	return data, info, nil
}

type transactionLive struct {
	clients                          []clientDelta
	clientsReady                     bool
	server                           string
	previous, next                   map[string]any
	oldProbes, newProbes, liveProbes map[string]map[string]any
	oldRules, newRules               bool
}

func (e Engine) knownTransaction(path string, j *transactionJournal) (transactionLive, error) {
	live := transactionLive{}
	if _, _, err := j.disk(path); err != nil {
		return live, err
	}
	live.previous, _ = decode(j.Previous)
	live.next, _ = decode(j.Candidate)
	_, live.oldProbes, _ = splitProbes(live.previous)
	_, live.newProbes, _ = splitProbes(live.next)
	var err error
	live.server, err = apiAddress(live.previous)
	if err != nil {
		return live, err
	}
	live.clients, _ = clientChanges(live.previous, live.next)
	_, live.clientsReady, err = e.CLI.clientState(live.server, live.clients)
	if err != nil {
		return live, err
	}
	rules, err := e.CLI.liveRules(live.server)
	if err != nil {
		return live, err
	}
	oldRules, _ := expectedRules(live.previous)
	newRules, _ := expectedRules(live.next)
	live.oldRules = reflect.DeepEqual(rules, oldRules)
	live.newRules = reflect.DeepEqual(rules, newRules)
	if !live.oldRules && !live.newRules {
		return live, fmt.Errorf("routing transaction refused: live rules are outside its journal")
	}
	live.liveProbes, err = e.CLI.liveProbes(live.server)
	if err != nil {
		return live, err
	}
	// Every changed probe may be old/new/absent (a crash can split rmi/adi).
	// Unchanged probes must remain unchanged, and foreign tags are never touched.
	for tag, p := range live.liveProbes {
		if !reflect.DeepEqual(p, live.oldProbes[tag]) && !reflect.DeepEqual(p, live.newProbes[tag]) {
			return live, fmt.Errorf("routing transaction refused: live probe %q is outside its journal", tag)
		}
	}
	for tag, p := range live.oldProbes {
		if reflect.DeepEqual(p, live.newProbes[tag]) && !reflect.DeepEqual(p, live.liveProbes[tag]) {
			return live, fmt.Errorf("routing transaction refused: unrelated probe %q changed", tag)
		}
	}
	return live, nil
}
func transactionFiles(dir string, j *transactionJournal) (string, string, error) {
	previous := filepath.Join(dir, "previous.json")
	candidate := filepath.Join(dir, "candidate.json")
	if err := os.WriteFile(previous, j.Previous, 0600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(candidate, j.Candidate, 0600); err != nil {
		return "", "", err
	}
	return previous, candidate, nil
}

// restoreTransaction touches only a known old/new rules snapshot and known
// service-probe changes. A foreign disk file or live state is never repaired.
func (e Engine) restoreTransaction(path string, j *transactionJournal, dir string) error {
	live, err := e.knownTransaction(path, j)
	if err != nil {
		return err
	}
	previous, _, err := transactionFiles(dir, j)
	if err != nil {
		return err
	}
	if err := e.CLI.validate(previous); err != nil {
		return fmt.Errorf("validate rollback config: %w", err)
	}
	j.Phase = "rollback"
	if err := writeJournal(path, j); err != nil {
		return err
	}
	if err := e.CLI.syncClients(live.server, live.clients, true, true); err != nil {
		return fmt.Errorf("client rollback: %w", err)
	}
	if err := e.CLI.syncProbes(live.server, dir, live.liveProbes, live.oldProbes); err != nil {
		return fmt.Errorf("probes rollback: %w", err)
	}
	if err := e.CLI.replace(live.server, previous); err != nil {
		return fmt.Errorf("rules rollback: %w", err)
	}
	if err := e.CLI.verifyRules(live.server, live.previous); err != nil {
		return fmt.Errorf("verify rules rollback: %w", err)
	}
	if err := e.CLI.verifyProbes(live.server, live.oldProbes); err != nil {
		return fmt.Errorf("verify probes rollback: %w", err)
	}
	if err := e.CLI.syncClients(live.server, live.clients, true, false); err != nil {
		return fmt.Errorf("restore clients: %w", err)
	}
	_, info, err := j.disk(path)
	if err != nil {
		return err
	}
	if err := atomicWrite(path, j.Previous, info); err != nil {
		return fmt.Errorf("file rollback: %w", err)
	}
	return removeJournal(path, j)
}

// recoverTransaction is called under the same config lock before classifying a
// new request. Phase is a durable hint; real live rules/probes decide recovery.
func (e Engine) recoverTransaction(path string) error {
	j, err := readJournal(path)
	if err != nil {
		return err
	}
	if j == nil {
		return nil
	}
	live, err := e.knownTransaction(path, j)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "revhub-routes-recovery-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	previous, candidate, err := transactionFiles(dir, j)
	if err != nil {
		return err
	}
	if err := e.CLI.validate(previous); err != nil {
		return fmt.Errorf("journal previous validation: %w", err)
	}
	if err := e.CLI.validate(candidate); err != nil {
		return fmt.Errorf("journal candidate validation: %w", err)
	}
	candidateLive := live.clientsReady && j.Phase != "rollback" && live.newRules && reflect.DeepEqual(live.liveProbes, live.newProbes)
	// lsrules exposes tag/target metadata, not predicates. If those snapshots
	// coincide but predicates differ, an unacknowledged replace is ambiguous:
	// restore known previous rather than falsely assume the new predicates ran.
	ambiguous := live.oldRules && live.newRules && !reflect.DeepEqual(live.previous["routing"], live.next["routing"])
	if ambiguous && j.Phase != "rules" && j.Phase != "persisted" {
		candidateLive = false
	}
	if !candidateLive {
		return e.restoreTransaction(path, j, dir)
	}
	if ambiguous {
		if err := e.CLI.replace(live.server, candidate); err != nil {
			return err
		}
	}
	if err := e.CLI.verifyRules(live.server, live.next); err != nil {
		return err
	}
	if err := e.CLI.verifyProbes(live.server, live.newProbes); err != nil {
		return err
	}
	_, info, err := j.disk(path)
	if err != nil {
		return err
	}
	if err := atomicWrite(path, j.Candidate, info); err != nil {
		return fmt.Errorf("commit recovered candidate: %w", err)
	}
	return removeJournal(path, j)
}
