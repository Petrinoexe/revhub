package balancing

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
)

type memoryBackend struct {
	mu         sync.Mutex
	pool       Pool
	applyCalls int
	applyErr   error
}

func (b *memoryBackend) Pools() []Pool {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.pool
	p.Targets = map[string]string{}
	for k, v := range b.pool.Targets {
		p.Targets[k] = v
	}
	return []Pool{p}
}
func (b *memoryBackend) Switch(p Pool, home, from, to string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur := b.pool.Targets[home]
	if cur == "" {
		cur = home
	}
	if cur != from {
		return false, nil
	}
	b.pool.Targets[home] = to
	return true, nil
}
func (b *memoryBackend) Apply(string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.applyCalls++
	return b.applyErr
}
func testBackend() *memoryBackend {
	return &memoryBackend{pool: Pool{ID: "pool", NodeID: "entry", Primaries: []string{"a", "b"}, Fallback: "r", Ports: map[string]int{"a": 1, "b": 2, "r": 3}, Targets: map[string]string{}, URLs: []string{"http://probe.test/"}}}
}
func testProbe(fail map[int]error) Probe {
	return func(_ context.Context, _ string, port int, _ string) error { return fail[port] }
}

func TestControllerMovesOnlyFailedHomeAfterThreshold(t *testing.T) {
	b := testBackend()
	fail := map[int]error{1: errors.New("tunnel down")}
	c := New(b, testProbe(fail))
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := c.CheckPool(ctx, "pool"); err != nil {
			t.Fatal(err)
		}
		if len(b.Pools()[0].Targets) != 0 {
			t.Fatal("single failure moved clients")
		}
	}
	if err := c.CheckPool(ctx, "pool"); err != nil {
		t.Fatal(err)
	}
	if got := b.Pools()[0].Targets; !reflect.DeepEqual(got, map[string]string{"a": "r"}) {
		t.Fatalf("unexpected targets: %v", got)
	}
	h := c.Health("pool")
	if h.Checks[0].State != "failed" || h.Checks[0].Failures != 3 {
		t.Fatal("health threshold not reflected")
	}
}
func TestControllerDoesNotReturnFromHealthyFallback(t *testing.T) {
	b := testBackend()
	b.pool.Targets["a"] = "r"
	c := New(b, testProbe(nil))
	for i := 0; i < 5; i++ {
		if err := c.CheckPool(context.Background(), "pool"); err != nil {
			t.Fatal(err)
		}
	}
	if b.Pools()[0].Targets["a"] != "r" {
		t.Fatal("healthy fallback was replaced just because primary recovered")
	}
}
func TestControllerRecoversOnlyWhenCurrentFallbackFails(t *testing.T) {
	b := testBackend()
	b.pool.Targets["a"] = "r"
	fail := map[int]error{3: errors.New("fallback down")}
	c := New(b, testProbe(fail))
	for i := 0; i < 3; i++ {
		if err := c.CheckPool(context.Background(), "pool"); err != nil {
			t.Fatal(err)
		}
	}
	if b.Pools()[0].Targets["a"] != "a" {
		t.Fatal("failed fallback did not return to a confirmed healthy home")
	}
}
func TestControllerBlocksWhenHomeAndFallbackFail(t *testing.T) {
	b := testBackend()
	fail := map[int]error{1: errors.New("primary down"), 3: errors.New("fallback down")}
	c := New(b, testProbe(fail))
	for i := 0; i < 3; i++ {
		if err := c.CheckPool(context.Background(), "pool"); err != nil {
			t.Fatal(err)
		}
	}
	if got := b.Pools()[0].Targets; !reflect.DeepEqual(got, map[string]string{"a": "block"}) {
		t.Fatalf("must fail closed and not move healthy b: %v", got)
	}
	delete(fail, 1)
	if err := c.CheckPool(context.Background(), "pool"); err != nil {
		t.Fatal(err)
	}
	if b.Pools()[0].Targets["a"] != "a" {
		t.Fatal("blocked group did not recover to a healthy home")
	}
}
func TestControllerDoesNotTreatUnavailableProbeAsFailedTunnel(t *testing.T) {
	b := testBackend()
	c := New(b, testProbe(map[int]error{1: ErrControlUnavailable}))
	for i := 0; i < 4; i++ {
		if err := c.CheckPool(context.Background(), "pool"); err != nil {
			t.Fatal(err)
		}
	}
	if len(b.Pools()[0].Targets) != 0 {
		t.Fatal("control-plane failure changed data-plane routes")
	}
	if got := c.Health("pool").Checks[0]; got.State != "unknown" || got.Failures != 0 {
		t.Fatalf("control unavailable is not a tunnel failure: %+v", got)
	}
}
func TestControllerRetriesFailedApplyWithoutReassigning(t *testing.T) {
	b := testBackend()
	b.applyErr = errors.New("applier busy")
	c := New(b, testProbe(nil))
	if err := c.CheckPool(context.Background(), "pool"); err == nil {
		t.Fatal("failed apply must be reported")
	}
	b.applyErr = nil
	if err := c.CheckPool(context.Background(), "pool"); err != nil {
		t.Fatal(err)
	}
	if b.applyCalls != 2 {
		t.Fatalf("pending apply not retried: %d", b.applyCalls)
	}
	if len(b.Pools()[0].Targets) != 0 {
		t.Fatal("apply failure must not reshuffle assignments")
	}
}
func TestControllerUsesSecondControlTargetBeforeDeclaringFailure(t *testing.T) {
	b := testBackend()
	b.pool.URLs = []string{"http://first.test/", "http://second.test/"}
	c := New(b, func(_ context.Context, _ string, _ int, url string) error {
		if url == "http://first.test/" {
			return errors.New("one website unavailable")
		}
		return nil
	})
	for i := 0; i < 4; i++ {
		if err := c.CheckPool(context.Background(), "pool"); err != nil {
			t.Fatal(err)
		}
	}
	if len(b.Pools()[0].Targets) != 0 {
		t.Fatal("one control website outage moved clients")
	}
}
