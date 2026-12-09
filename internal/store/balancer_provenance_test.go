package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"revhub/internal/model"
)

func TestBalancerGenerationStoreProvenanceControls(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if db.Snapshot().BalancerGeneration == 0 {
		t.Fatal("initial process-local generation must be valid")
	}
	st := model.Demo()
	st.ConfigRevision = 700
	st.BalancerGeneration = 9999 // Replace must not accept caller provenance.
	if err := db.Replace(st); err != nil {
		t.Fatal(err)
	}
	before := db.Snapshot()
	if before.BalancerGeneration != 2 || before.ConfigRevision != 700 {
		t.Fatalf("Replace did not own its internal generation: generation=%d public=%d", before.BalancerGeneration, before.ConfigRevision)
	}
	if err := db.Patch(func(next *model.State) error {
		if next.BalancerGeneration != before.BalancerGeneration {
			t.Fatal("Patch callback did not receive locked current generation")
		}
		next.Nodes[0].PublicAddr = "192.0.2.77"
		next.BalancerGeneration = 12345 // Patch must own the resulting provenance too.
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := db.Snapshot(); got.BalancerGeneration != before.BalancerGeneration+1 || got.ConfigRevision != before.ConfigRevision {
		t.Fatal("physical Patch did not advance exactly once independently of public revision")
	}
	// Returning to the exact input fingerprint must not resurrect the A token.
	if err := db.Replace(before); err != nil {
		t.Fatal(err)
	}
	after := db.Snapshot()
	if after.BalancerInputsFingerprint() != before.BalancerInputsFingerprint() || after.BalancerGeneration != before.BalancerGeneration+2 {
		t.Fatal("ABA restored an old generation, or fingerprint mutated its input")
	}
	if err := db.Patch(func(next *model.State) error {
		next.Nodes[0].PublicAddr = "192.0.2.88"
		return errors.New("reject candidate")
	}); err == nil {
		t.Fatal("rejected callback unexpectedly succeeded")
	}
	oldPath := db.path
	db.path = t.TempDir() // Renaming a regular state file over a directory fails.
	err = db.Patch(func(next *model.State) error { next.Nodes[0].PublicAddr = "192.0.2.99"; return nil })
	db.path = oldPath
	if err == nil {
		t.Fatal("failed persistence setup unexpectedly succeeded")
	}
	if got := db.Snapshot(); got.BalancerGeneration != after.BalancerGeneration || got.BalancerInputsFingerprint() != after.BalancerInputsFingerprint() {
		t.Fatal("failed write changed committed provenance")
	}
	data, err := json.Marshal(db.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["BalancerGeneration"] != nil || fields["balancer_generation"] != nil || fields["config_revision"] != float64(700) {
		t.Fatal("internal provenance leaked to JSON or changed public revision")
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Snapshot(); got.BalancerGeneration != 1 || got.ConfigRevision != 700 {
		t.Fatal("restart must initialize valid new process-local provenance without changing public config")
	}
}

func TestBalancerGenerationSnapshotIsAtomicWithSavedInputs(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Replace(model.Demo()); err != nil {
		t.Fatal(err)
	}
	before := db.Snapshot()
	var readers sync.WaitGroup
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				got := db.Snapshot()
				if got.BalancerGeneration-before.BalancerGeneration != got.ConfigRevision-before.ConfigRevision {
					t.Errorf("Snapshot mixed generations: internal=%d public=%d", got.BalancerGeneration, got.ConfigRevision)
					return
				}
				select {
				case <-done:
					return
				default:
				}
			}
		}()
	}
	for i := 0; i < 12; i++ {
		if err := db.Patch(func(next *model.State) error {
			next.Nodes[0].PublicAddr = fmt.Sprintf("192.0.2.%d", i+1)
			next.ConfigRevision++
			return nil
		}); err != nil {
			close(done)
			readers.Wait()
			t.Fatal(err)
		}
	}
	close(done)
	readers.Wait()
}
