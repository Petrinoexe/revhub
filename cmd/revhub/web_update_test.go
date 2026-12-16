package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"revhub/internal/webupdate"
	"testing"
)

func TestWebInstall(t *testing.T) {
	for _, fail := range []string{"", "validate", "repair", "verify", "rollback"} {
		t.Run("failure-"+fail, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "revhub")
			candidate := bin + ".new"
			status := filepath.Join(dir, "status")
			if err := os.WriteFile(bin, []byte("old"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(candidate, []byte("new"), 0755); err != nil {
				t.Fatal(err)
			}
			var stages []string
			job := webupdate.Status{}
			run := func(stage string) error {
				stages = append(stages, stage)
				b, err := os.ReadFile(bin)
				if err != nil {
					t.Fatal(err)
				}
				if (stage == "repair" || stage == "verify") != (string(b) == "new") {
					t.Fatalf("unexpected version at %s", stage)
				}
				if stage == fail || fail == "rollback" && stage == "repair" {
					return errors.New("private command output")
				}
				return nil
			}
			err := installWebCandidate(bin, candidate, status, &job, run)
			if (err == nil) != (fail == "") {
				t.Fatalf("failure %q: %v", fail, err)
			}
			got, e := webupdate.Load(status)
			if e != nil || got.ID == "" || got.ID != job.ID {
				t.Fatalf("status %+v, %v", got, e)
			}
			want := map[string]string{"": "success", "validate": "failed", "repair": "rolled_back", "verify": "rolled_back", "rollback": "failed"}[fail]
			if got.Phase != want {
				t.Fatalf("got %s want %s", got.Phase, want)
			}
			if fail == "" && !reflect.DeepEqual(stages, []string{"validate", "repair", "verify"}) {
				t.Fatal(stages)
			}
			b, _ := os.ReadFile(bin)
			if (string(b) == "new") != (fail == "") {
				t.Fatal("wrong installed version")
			}
		})
	}
}
