package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"revhub/internal/presence"
	"sync"
	"time"
)

type presenceCache struct {
	sync.Mutex
	started time.Time
	sample  presence.Sample
}

func (c *presenceCache) fresh(now, applied time.Time) bool {
	return !c.started.IsZero() && !c.started.Before(applied) && now.Before(c.started.Add(10*time.Second))
}

// Reuse a sample across tabs for 10 s, but never across a completed apply.
func (s *Server) localPresence() presence.Sample {
	if s.Bin == "" || s.Apply == nil || s.Apply.Method == "off" || s.LocalNode == "" {
		return presence.Sample{}
	}
	c := &s.presenceCache
	c.Lock()
	defer c.Unlock()
	started := time.Now()
	if c.fresh(started, s.Apply.Last().FinishedAt) {
		return c.sample
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	args := []string{s.Bin, "apply-local", "--presence"}
	if os.Geteuid() != 0 {
		args = append([]string{"sudo", "-n"}, args...)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	var next presence.Sample
	if err != nil || json.Unmarshal(out, &next) != nil {
		next = presence.Sample{}
	}
	c.sample = next
	c.started = started
	return next
}
func (s *Server) getPresence(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	d := s.localPresence()
	writeJSON(w, http.StatusOK, presence.Summarize(s.Store.Snapshot(), s.LocalNode, d, time.Now()))
}
