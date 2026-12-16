package main

import (
	"os"
	"path/filepath"
	"revhub/internal/auth"
	"strings"
	"testing"
	"time"
)

func TestResetAdmin(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	if err := os.WriteFile(state, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	prev, err := auth.Create(state, "old", "not-for-production")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two"} {
		file := filepath.Join(dir, name)
		if err := resetAdmin(state, file); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		st, _ := os.Stat(file)
		if st.Mode().Perm() != 0600 {
			t.Fatal("wrong mode")
		}
		fields := strings.Fields(string(raw))
		if len(fields) != 4 || len(fields[1]) < 12 || len(fields[3]) < 24 {
			t.Fatal("invalid pair")
		}
		c, err := auth.Load(state)
		if err != nil {
			t.Fatal(err)
		}
		if !c.Verify(fields[1], fields[3]) || prev.User == c.User || c.Verify(c.User, "not-for-production") || prev.Verify(prev.User, fields[3]) || c.ValidSession(prev.NewSession(time.Now()), time.Now()) {
			t.Fatal("rotation failed")
		}
		if resetAdmin(state, file) == nil {
			t.Fatal("overwrote output")
		}
		after, _ := auth.Load(state)
		if after.Secret != c.Secret {
			t.Fatal("mutated before output ready")
		}
		prev = c
	}
	raw, _ := os.ReadFile(state)
	if string(raw) != "{}" {
		t.Fatal("state changed")
	}
}
