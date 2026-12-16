package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"revhub/internal/webupdate"
	"revhub/internal/xrayroute"
)

// The only elevated verb allowed to the panel. Use a fixed transient unit:
// it cannot be started twice and does not belong to revhub.service's cgroup.
func webUpdateCommand(verb string) error {
	if verb == "web-update-start" {
		old, err := webupdate.Load(webupdate.Path)
		if err != nil {
			return err
		}
		if old.Running() {
			return webupdate.ErrBusy
		}
		cmd := exec.Command("/usr/bin/systemd-run", "--quiet", "--collect", "--unit="+webupdate.Unit, "--property=RuntimeMaxSec=30min", "--property=Type=exec", "--setenv=HOME=/root", "--setenv=GIT_TERMINAL_PROMPT=0", webupdate.Binary, "web-update-worker")
		if err := cmd.Run(); err != nil {
			return err
		}
		for i := 0; i < 60; i++ {
			s, e := webupdate.Load(webupdate.Path)
			if e == nil && s.ID != "" && s.ID != old.ID {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return errors.New("нет подтверждения от службы обновления")
	}
	if verb != "web-update-worker" {
		return errors.New("неизвестная операция")
	}
	var job webupdate.Status
	if err := job.Save(webupdate.Path, "running", "git"); err != nil {
		return err
	}
	err := buildWebUpdate(&job)
	if err != nil && job.Running() {
		return errors.Join(err, job.Save(webupdate.Path, "failed", job.Stage))
	}
	return err
}

func buildWebUpdate(job *webupdate.Status) error {
	const cfg = "/usr/local/etc/xray/config.json"
	// Do not execute code from a checkout that the panel user can write to.
	// Clone only the configured upstream and use the normal root Git setup.
	dir, err := os.MkdirTemp(filepath.Dir(webupdate.Binary), ".revhub-web-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	candidate := filepath.Join(dir, "revhub")
	o := updateOptions{Repo: defaultRepoURL, Branch: "master", Source: filepath.Join(dir, "src"), Bin: candidate, Etcdir: "/etc/revhub", NoRepair: true}
	o.AfterSync = func() error { return job.Save(webupdate.Path, "running", "build") }
	if err = runUpdate(o, io.Discard); err != nil {
		return fmt.Errorf("%s: %w", job.Stage, err)
	}
	unlock, err := xrayroute.LockConfig(cfg)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := os.Lstat(cfg + ".revhub-routing.txn"); !os.IsNotExist(err) {
		return errors.New("сначала завершите транзакцию маршрутов")
	}
	return installWebCandidate(webupdate.Binary, candidate, webupdate.Path, job, func(stage string) error {
		switch stage {
		case "validate":
			return exec.Command(candidate, "validate", "--state", menuStatePath).Run()
		case "repair":
			return exec.Command(webupdate.Binary, "repair", "--etc-dir", o.Etcdir).Run()
		case "rollback":
			if err := exec.Command("/usr/bin/systemctl", "restart", "revhub.service").Run(); err != nil {
				return err
			}
		case "verify":
		default:
			return errors.New("unknown update step")
		}
		return verifyPanelBinary()
	})
}

func verifyPanelBinary() error {
	expected, err := os.Stat(webupdate.Binary)
	if err != nil {
		return err
	}
	for i := 0; i < 20; i++ {
		b, e := exec.Command("/usr/bin/systemctl", "show", "--property=MainPID", "--value", "revhub.service").Output()
		pid, parseErr := strconv.Atoi(strings.TrimSpace(string(b)))
		if e == nil && parseErr == nil && pid > 1 {
			actual, e := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
			if e == nil && os.SameFile(expected, actual) && exec.Command("/usr/bin/systemctl", "is-active", "--quiet", "revhub.service").Run() == nil {
				return nil
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("запуск установленного бинаря не подтверждён")
}

// Hard links preserve the exact previous executable for manual and automatic
// rollback. Repair may affect networking; this is a binary rollback only.
func installWebCandidate(bin, candidate, path string, job *webupdate.Status, run func(string) error) (result error) {
	defer func() {
		if result != nil && job.Running() {
			result = errors.Join(result, job.Save(path, "failed", job.Stage))
		}
	}()
	if err := job.Save(path, "running", "validate"); err != nil {
		return err
	}
	if err := run("validate"); err != nil {
		return err
	}
	if err := job.Save(path, "running", "backup"); err != nil {
		return err
	}
	backup := bin + ".bak-" + time.Now().UTC().Format("20060102-150405") + "-" + job.ID
	if err := os.Link(bin, backup); err != nil {
		return err
	}
	if err := job.Save(path, "running", "install"); err != nil {
		return err
	}
	if err := os.Rename(candidate, bin); err != nil {
		return err
	}
	for _, stage := range []string{"repair", "verify"} {
		err := job.Save(path, "running", stage)
		if err == nil {
			err = run(stage)
		}
		if err == nil {
			continue
		}
		_ = job.Save(path, "running", "rollback")
		restore := backup + ".restore"
		if e := os.Link(backup, restore); e != nil {
			return errors.Join(err, e)
		}
		if e := os.Rename(restore, bin); e != nil {
			return errors.Join(err, e)
		}
		if e := run("rollback"); e != nil {
			return errors.Join(err, e)
		}
		return errors.Join(err, job.Save(path, "rolled_back", stage))
	}
	return job.Save(path, "success", "verify")
}
