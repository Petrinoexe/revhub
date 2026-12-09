package xrayroute

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Unit mock: simulates only CLI process IO, never reported as a live-core test.
func mockEngine(t *testing.T, failReplacement, failRollback bool) (Engine, string, *int) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, config("direct"), 0640); err != nil {
		t.Fatal(err)
	}
	live := config("direct")
	replaces := 0
	cli := XrayCLI{Run: func(args ...string) ([]byte, error) {
		switch args[0] {
		case "run":
			return nil, nil
		case "api":
			switch args[1] {
			case "lsi":
				return []byte(`{"inbounds":[]}`), nil
			case "lsrules":
				c, _ := decode(live)
				r, _ := expectedRules(c)
				out, _ := json.Marshal(map[string]any{"rules": r})
				return out, nil
			case "adrules":
				replaces++
				if (replaces == 1 && failReplacement) || (replaces > 1 && failRollback) {
					return nil, errors.New("unit mocked API failure")
				}
				live, _ = os.ReadFile(args[len(args)-1])
				return nil, nil
			}
		}
		return nil, errors.New("unexpected unit mock command")
	}}
	return Engine{CLI: cli, BackupPath: filepath.Join(dir, "last-good", "xray.json")}, path, &replaces
}
func TestUnitMockRejectsCandidateRemovingAPIPathBeforeMutation(t *testing.T) {
	engine, path, replaces := mockEngine(t, false, false)
	candidate := mutate(config("block"), func(c map[string]any) {
		c["routing"].(map[string]any)["rules"] = c["routing"].(map[string]any)["rules"].([]any)[1:]
	})
	if _, err := engine.Apply(path, candidate); err == nil {
		t.Fatal("candidate removing API routing accepted")
	}
	if *replaces != 0 {
		t.Fatal("unsafe candidate reached live API")
	}
}
func TestUnitMockRollbackFailureIsReported(t *testing.T) {
	for _, rollbackFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "restored", true: "rollback failed"}[rollbackFails], func(t *testing.T) {
			engine, path, replaces := mockEngine(t, true, rollbackFails)
			_, err := engine.Apply(path, config("block"))
			if err == nil {
				t.Fatal("API error hidden")
			}
			if *replaces != 2 {
				t.Fatalf("replacement count=%d", *replaces)
			}
			if strings.Contains(err.Error(), "ROLLBACK FAILED") != rollbackFails {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(path)
			if string(got) != string(config("direct")) {
				t.Fatal("old file lost")
			}
			_, journalErr := os.Lstat(path + journalSuffix)
			if rollbackFails {
				if journalErr != nil {
					t.Fatalf("failed rollback lost its durable journal: %v", journalErr)
				}
			} else if !os.IsNotExist(journalErr) {
				t.Fatalf("verified rollback left journal: %v", journalErr)
			}
		})
	}
}
func TestUnitMockIdenticalFileCannotHideLiveRoutingDrift(t *testing.T) {
	engine, path, _ := mockEngine(t, false, false)
	base := engine.CLI
	engine.CLI.Run = func(args ...string) ([]byte, error) {
		if len(args) > 1 && args[1] == "lsrules" {
			return []byte(`{"rules":[{"ruleTag":"api","tag":"api"},{"ruleTag":"default","tag":"block"}]}`), nil
		}
		return base.run(args...)
	}
	if _, err := engine.Apply(path, config("direct")); err == nil {
		t.Fatal("identical disk config falsely reported success despite live routing drift")
	}
}

func TestConfigLockIsRetriable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	unlock, err := LockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if release, err := LockConfig(path); !errors.Is(err, ErrBusy) {
		if release != nil {
			release()
		}
		t.Fatalf("lock error=%v", err)
	}
}
