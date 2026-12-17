package xrayroute

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

var ErrCoreChanged = errors.New("routing-only apply rejected: core configuration changed")
var ErrBusy = errors.New("Xray apply busy; retry")

type Engine struct {
	CLI        XrayCLI
	BackupPath string
}

// LockConfig also covers full apply-local, so helper processes cannot race a
// hot transaction with a restart. The lock file is never removed (inode lock).
func LockConfig(path string) (func(), error) {
	fd, err := syscall.Open(path+".revhub.lock", syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = syscall.Close(fd)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = syscall.Close(fd) }, nil
}
func (e Engine) Apply(path string, candidate []byte) (Change, error) {
	unlock, err := LockConfig(path)
	if err != nil {
		return CoreChanged, err
	}
	defer unlock()
	return e.ApplyLocked(path, candidate)
}

// RecoverLocked completes or safely reverts a pending routing transaction.
// Privileged callers must hold LockConfig and call this before any ordinary
// unchanged/core-change shortcut, so full-mode selection cannot bypass recovery.
func (e Engine) RecoverLocked(path string) error { return e.recoverTransaction(path) }

// ApplyLocked requires LockConfig to be held by the caller.
func (e Engine) ApplyLocked(path string, candidate []byte) (Change, error) {
	if err := e.RecoverLocked(path); err != nil {
		return CoreChanged, fmt.Errorf("recover routing transaction: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return CoreChanged, err
	}
	if !info.Mode().IsRegular() {
		return CoreChanged, fmt.Errorf("Xray config is not a regular file")
	}
	previous, err := os.ReadFile(path)
	if err != nil {
		return CoreChanged, err
	}
	change, err := Classify(previous, candidate)
	if err != nil {
		return change, err
	}
	if change == CoreChanged {
		return change, ErrCoreChanged
	}
	dir, err := os.MkdirTemp("", "revhub-routes-*")
	if err != nil {
		return change, err
	}
	defer os.RemoveAll(dir)
	nextPath := filepath.Join(dir, "candidate.json")
	if err := os.WriteFile(nextPath, candidate, 0600); err != nil {
		return change, err
	}
	if err := e.CLI.validate(nextPath); err != nil {
		return change, fmt.Errorf("candidate validation: %w", err)
	}
	old, _ := decode(previous)
	next, _ := decode(candidate)
	if err := requireAPIRule(next); err != nil {
		return change, err
	}
	if err := requireAPIRule(old); err != nil {
		return change, err
	}
	_, oldProbes, err := splitProbes(old)
	if err != nil {
		return change, err
	}
	_, nextProbes, err := splitProbes(next)
	if err != nil {
		return change, err
	}
	server, err := apiAddress(old)
	if err != nil {
		return change, err
	}
	if err := e.CLI.verifyRules(server, old); err != nil {
		return change, fmt.Errorf("preflight live routing: %w", err)
	}
	if err := e.CLI.verifyProbes(server, oldProbes); err != nil {
		return change, fmt.Errorf("preflight live probes: %w", err)
	}
	if change == Unchanged {
		return change, nil
	}
	var ds []clientDelta
	if change == ClientsChanged {
		var ok bool
		ds, ok = clientChanges(old, next)
		if !ok || len(ds) == 0 {
			return change, ErrCoreChanged
		}
		before, _, err := e.CLI.clientState(server, ds)
		if err != nil {
			return change, err
		}
		if !before {
			return change, errors.New("список клиентов Xray уже изменён")
		}
	}
	backup := e.BackupPath
	if backup == "" {
		backup = path + ".last-good"
	}
	if err := os.MkdirAll(filepath.Dir(backup), 0700); err != nil {
		return change, fmt.Errorf("backup: %w", err)
	}
	if err := atomicWrite(backup, previous, info); err != nil {
		return change, fmt.Errorf("backup: %w", err)
	}
	journal, err := newJournal(path, previous, candidate, info)
	if err != nil {
		return change, err
	}
	if err := writeJournal(path, journal); err != nil {
		return change, fmt.Errorf("prepare durable routing transaction: %w", err)
	}
	rollback := func(cause error) (Change, error) {
		if err := e.restoreTransaction(path, journal, dir); err != nil {
			return change, errors.Join(cause, fmt.Errorf("ROLLBACK FAILED: %w", err))
		}
		return change, fmt.Errorf("%w (previous live rules and config restored)", cause)
	}
	if err := e.CLI.syncClients(server, ds, false, true); err != nil {
		return rollback(err)
	}
	if err := e.CLI.syncProbes(server, dir, oldProbes, nextProbes); err != nil {
		return rollback(err)
	}
	journal.Phase = "probes"
	if err := writeJournal(path, journal); err != nil {
		return rollback(err)
	}
	if err := e.CLI.replace(server, nextPath); err != nil {
		return rollback(err)
	}
	journal.Phase = "rules"
	if err := writeJournal(path, journal); err != nil {
		return rollback(err)
	}
	if err := e.CLI.verifyRules(server, next); err != nil {
		return rollback(err)
	}
	if err := e.CLI.verifyProbes(server, nextProbes); err != nil {
		return rollback(err)
	}
	if err := e.CLI.syncClients(server, ds, false, false); err != nil {
		return rollback(err)
	}
	if _, _, err := journal.disk(path); err != nil {
		return rollback(err)
	}
	if err := atomicWrite(path, candidate, info); err != nil {
		return rollback(fmt.Errorf("persist candidate: %w", err))
	}
	journal.Phase = "persisted"
	if err := writeJournal(path, journal); err != nil {
		return rollback(err)
	}
	if err := removeJournal(path, journal); err != nil {
		return change, fmt.Errorf("candidate committed; routing journal cleanup: %w", err)
	}
	return change, nil
}

func atomicWrite(path string, data []byte, info os.FileInfo) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".revhub-config-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if err = f.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
			return err
		}
	}
	if err = f.Chmod(info.Mode().Perm()); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
