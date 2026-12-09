package apply

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"revhub/internal/model"
)

// Unit mock remote transport. Records that failover never invokes bootstrap.
type routingRemoteMock struct {
	mu              sync.Mutex
	normal, routing []string
	entered         chan struct{}
	release         chan struct{}
}

func (r *routingRemoteMock) Deploy(id string) (string, error) {
	r.mu.Lock()
	r.normal = append(r.normal, id)
	r.mu.Unlock()
	return "normal", nil
}
func (r *routingRemoteMock) DeployRouting(id string) (string, error) {
	r.mu.Lock()
	r.routing = append(r.routing, id)
	r.mu.Unlock()
	if r.entered != nil {
		close(r.entered)
		<-r.release
	}
	return "routing", nil
}
func TestApplyRoutingTargetsOnlyEntryAndRoutesHelper(t *testing.T) {
	helper := writeHelper(t, "#!/bin/sh\necho \"$*\"\n")
	svc, _ := newService(t, helper, model.Node{ID: "hub"}, model.Node{ID: "entry"}, model.Node{ID: "exit"})
	remote := &routingRemoteMock{}
	svc.Remote = remote
	res, err := svc.ApplyRouting("entry")
	if err != nil || !res.OK {
		t.Fatalf("routing=%+v %v", res, err)
	}
	if strings.Join(remote.routing, ",") != "entry" || len(remote.normal) != 0 {
		t.Fatalf("remote=%+v", remote)
	}
	res, err = svc.ApplyRouting("hub")
	if err != nil || !strings.Contains(res.Output, "--routes-only") {
		t.Fatalf("local=%+v %v", res, err)
	}
}
func TestBusyRoutingQueuesLatestNormalSave(t *testing.T) {
	helper := writeHelper(t, "#!/bin/sh\necho normal\n")
	svc, dir := newService(t, helper, model.Node{ID: "hub"}, model.Node{ID: "entry"})
	remote := &routingRemoteMock{entered: make(chan struct{}), release: make(chan struct{})}
	svc.Remote = remote
	done := make(chan error, 1)
	go func() { _, err := svc.ApplyRouting("entry"); done <- err }()
	<-remote.entered
	if _, err := svc.ApplyRouting("entry"); !errors.Is(err, ErrBusy) {
		t.Fatalf("busy=%v", err)
	}
	svc.Start("save-old")
	svc.Start("save-latest")
	close(remote.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		last := svc.Last()
		if !last.Running && last.Reason == "save-latest" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("queued save forgotten: %+v", last)
		}
		time.Sleep(time.Millisecond)
	}
	remote.mu.Lock()
	defer remote.mu.Unlock()
	if len(remote.normal) != 1 || remote.normal[0] != "entry" {
		t.Fatalf("normal calls=%v", remote.normal)
	}
	if _, err := os.Stat(filepath.Join(dir, "out", "hub", "apply.sh")); err != nil {
		t.Fatal("normal save did not render")
	}
}
