package apply

import (
	"reflect"
	"testing"
	"time"

	"revhub/internal/model"
)

func TestQueuedScopedSavesPreserveUnionWithoutContactingOtherNodes(t *testing.T) {
	svc, _ := newService(t, writeHelper(t, "#!/bin/sh\necho local\n"),
		model.Node{ID: "hub"}, model.Node{ID: "entry-a"}, model.Node{ID: "exit-b"}, model.Node{ID: "untouched"})
	r := &routingRemoteMock{entered: make(chan struct{}), release: make(chan struct{})}
	svc.Remote = r
	done := make(chan error, 1)
	go func() { _, err := svc.ApplyRouting("entry-a"); done <- err }()
	<-r.entered
	svc.StartNodes("save-hub", "hub")
	svc.StartNodes("save-exit", "exit-b")
	svc.StartNodes("save-latest", "hub")
	close(r.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		last := svc.Last()
		if !last.Running && last.Reason == "save-latest" {
			got := []string{}
			for _, n := range last.Nodes {
				got = append(got, n.NodeID)
			}
			r.mu.Lock()
			calls := append([]string{}, r.normal...)
			r.mu.Unlock()
			if !reflect.DeepEqual(got, []string{"hub", "exit-b"}) || !reflect.DeepEqual(calls, []string{"exit-b"}) {
				t.Fatalf("queued scope lost or broadened: nodes=%v remote=%v", got, calls)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("queued scoped save did not finish")
}

func TestQueuedExplicitFullApplyIsNotNarrowedByScopedSave(t *testing.T) {
	for _, fullFirst := range []bool{false, true} {
		t.Run(map[bool]string{true: "full first", false: "full last"}[fullFirst], func(t *testing.T) {
			svc, _ := newService(t, writeHelper(t, "#!/bin/sh\nexit 0\n"), model.Node{ID: "hub"}, model.Node{ID: "entry"})
			r := &routingRemoteMock{entered: make(chan struct{}), release: make(chan struct{})}
			svc.Remote = r
			done := make(chan error, 1)
			go func() { _, err := svc.ApplyRouting("entry"); done <- err }()
			<-r.entered
			if fullFirst {
				svc.ApplyNow("manual")
				svc.StartNodes("scoped", "hub")
			} else {
				svc.StartNodes("scoped", "hub")
				svc.ApplyNow("manual")
			}
			close(r.release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				last := svc.Last()
				if !last.Running {
					if len(last.Nodes) != 2 {
						t.Fatalf("explicit full apply narrowed: %+v", last)
					}
					return
				}
				time.Sleep(time.Millisecond)
			}
			t.Fatal("full apply did not finish")
		})
	}
}
