// Package webupdate shares a small status record between the panel and a
// separate systemd job. No command output or repository credentials go here.
package webupdate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

const Binary = "/usr/local/bin/revhub"
const Path = "/run/revhub-web-update.json"
const Unit = "revhub-web-update.service"

var ErrBusy = errors.New("обновление уже выполняется")

type Status struct {
	ID      string    `json:"id,omitempty"`
	Phase   string    `json:"phase"`
	Updated time.Time `json:"updated"`
	Stage   string    `json:"stage,omitempty"`
}

func (s Status) Running() bool { return s.Phase == "running" }
func Load(path string) (Status, error) {
	var s Status
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Status{Phase: "idle"}, nil
	}
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(data, &s); err != nil {
		return s, err
	}
	if s.Running() && time.Since(s.Updated) > 31*time.Minute {
		s.Phase = "interrupted"
	}
	return s, nil
}
func (s *Status) Save(path, phase, stage string) error {
	if s.ID == "" {
		s.ID = rand.Text()
	}
	s.Phase = phase
	s.Stage = stage
	s.Updated = time.Now().UTC()
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".web-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0644)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

type Service struct {
	mu     sync.Mutex
	Read   func() (Status, error)
	Launch func(context.Context) error
}

func Local() *Service {
	return &Service{Read: func() (Status, error) { return Load(Path) }, Launch: func(ctx context.Context) error {
		args := []string{Binary, "web-update-start"}
		if os.Geteuid() != 0 {
			args = append([]string{"/usr/bin/sudo", "-n"}, args...)
		}
		return exec.CommandContext(ctx, args[0], args[1:]...).Run()
	}}
}
func (s *Service) Start(ctx context.Context) (Status, error) {
	if !s.mu.TryLock() {
		return Status{}, ErrBusy
	}
	defer s.mu.Unlock()
	old, err := s.Read()
	if err != nil {
		return Status{}, err
	}
	if old.Running() {
		return old, ErrBusy
	}
	if err = s.Launch(ctx); err != nil {
		return Status{}, err
	}
	next, err := s.Read()
	if err != nil {
		return Status{}, err
	}
	if next.ID == "" || next.ID == old.ID {
		return Status{}, fmt.Errorf("нет подтверждения запуска")
	}
	return next, nil
}
