// Package balancing manages availability only: no traffic/load measurements.
package balancing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

var ErrControlUnavailable = errors.New("probe/control plane unavailable")
var errGenerationChanged = errors.New("balancer configuration changed; reconcile and check again")
var DefaultURLs = []string{"https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"}

type Pool struct {
	// Generation is the monotonic provenance of the saved physical inputs.
	// Backends must compare it atomically with persistence when switching.
	Generation uint64
	ID, NodeID string
	Primaries  []string
	Fallback   string
	Ports      map[string]int
	Targets    map[string]string
	URLs       []string
}
type Backend interface {
	Pools() []Pool
	Switch(Pool, string, string, string) (bool, error)
	Apply(string) error
}
type Probe func(context.Context, string, int, string) error

type Check struct {
	TunnelID  string `json:"tunnel_id"`
	State     string `json:"state"`
	Alive     bool   `json:"alive"`
	Failures  int    `json:"failures"`
	LastCheck string `json:"last_check"`
	Error     string `json:"error,omitempty"`
}
type Health struct {
	// Generation identifies the saved inputs of these samples, not merely the
	// current desired configuration. Zero means no confirmed current samples.
	Generation        uint64  `json:"-"`
	BalancerID        string  `json:"balancer_id"`
	Enabled           bool    `json:"enabled"`
	AutomaticFailover bool    `json:"automatic_failover"`
	IntervalSeconds   int     `json:"interval_seconds"`
	FailureThreshold  int     `json:"failure_threshold"`
	Checks            []Check `json:"checks"`
	Reason            string  `json:"reason,omitempty"`
}
type Controller struct {
	backend     Backend
	probe       Probe
	Interval    time.Duration
	Timeout     time.Duration
	Threshold   int
	runMu       sync.Mutex
	mu          sync.RWMutex
	checks      map[string]map[string]Check
	sampled     map[string]string
	seen        map[string]string
	pending     map[string]bool
	applyErrors map[string]string
}

func New(b Backend, p Probe) *Controller {
	return &Controller{backend: b, probe: p, Interval: 10 * time.Second, Timeout: 2 * time.Second, Threshold: 3, checks: map[string]map[string]Check{}, sampled: map[string]string{}, seen: map[string]string{}, pending: map[string]bool{}, applyErrors: map[string]string{}}
}

func poolSignature(p Pool) string {
	config := struct {
		Generation uint64
		Node       string
		Primaries  []string
		Fallback   string
		Ports      map[string]int
		URLs       []string
	}{p.Generation, p.NodeID, p.Primaries, p.Fallback, p.Ports, p.URLs}
	signature, _ := json.Marshal(config)
	return string(signature)
}
func nodeSignature(pools []Pool, node string) string {
	config := map[string]string{}
	for _, p := range pools {
		if p.NodeID == node {
			config[p.ID] = poolSignature(p)
		}
	}
	signature, _ := json.Marshal(config)
	return string(signature)
}
func samePool(p Pool, pools []Pool) bool {
	for _, current := range pools {
		if current.ID == p.ID {
			return poolSignature(current) == poolSignature(p)
		}
	}
	return false
}

// Called under runMu, without mu: invalidation must cover every pool on the
// node, and an unconfirmed apply must remain queued even after a nil Apply error.
func (c *Controller) unconfirmed(node string, pools []Pool, err error) {
	c.pending[node] = true
	c.mu.Lock()
	defer c.mu.Unlock()
	c.applyErrors[node] = err.Error()
	for _, p := range pools {
		if p.NodeID == node {
			delete(c.checks, p.ID)
			delete(c.sampled, p.ID)
		}
	}
}

// Run never blocks the HTTP listener and is stopped with the serving context.
func (c *Controller) Run(ctx context.Context) {
	_ = c.CheckAll(ctx)
	interval := c.Interval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.CheckAll(ctx)
		}
	}
}
func (c *Controller) Health(id string) Health {
	var p Pool
	for _, candidate := range c.backend.Pools() {
		if candidate.ID == id {
			p = candidate
			break
		}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	h := Health{BalancerID: id, Enabled: p.ID != "", AutomaticFailover: p.ID != "", IntervalSeconds: int(c.Interval / time.Second), FailureThreshold: c.Threshold, Checks: []Check{}, Reason: c.applyErrors[p.NodeID]}
	signature := poolSignature(p)
	valid := c.sampled[id] == signature && c.seen[id] == signature && h.Reason == ""
	if valid {
		h.Generation = p.Generation
	} else if p.ID != "" && h.Reason == "" {
		h.Reason = errGenerationChanged.Error()
	}
	ids := append(append([]string{}, p.Primaries...), p.Fallback)
	for _, tid := range ids {
		if tid == "" {
			continue
		}
		s, ok := c.checks[id][tid]
		if !ok || !valid {
			s = Check{TunnelID: tid, State: "unknown"}
		}
		h.Checks = append(h.Checks, s)
	}
	return h
}
func (c *Controller) CheckPool(ctx context.Context, id string) error {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	for _, p := range c.backend.Pools() {
		if p.ID == id {
			return c.round(ctx, []Pool{p})
		}
	}
	return fmt.Errorf("балансировщик %q не активен", id)
}

// ApplyPending serializes an explicit admin operation with health-driven changes.
// A failed application remains queued for the next controller round.
func (c *Controller) ApplyPending(ctx context.Context, nodeID string) error {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	c.pending[nodeID] = true
	return c.flush(ctx)
}

func (c *Controller) CheckAll(ctx context.Context) error {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	pools := c.backend.Pools()
	live := map[string]bool{}
	for _, p := range pools {
		live[p.ID] = true
	}
	c.mu.Lock()
	for id := range c.checks {
		if !live[id] {
			delete(c.checks, id)
			delete(c.sampled, id)
			delete(c.seen, id)
		}
	}
	c.mu.Unlock()
	return c.round(ctx, pools)
}
func (c *Controller) round(ctx context.Context, pools []Pool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, p := range pools {
		if c.seen[p.ID] != poolSignature(p) {
			c.pending[p.NodeID] = true
		}
	}
	initialErr := c.flush(ctx)
	unreconciled := map[string]bool{}
	for node := range c.pending {
		unreconciled[node] = true
	}
	var failures []error
	changed := false
	for _, p := range pools {
		if err := ctx.Err(); err != nil {
			return errors.Join(initialErr, err)
		}
		// Desired probe ports may still address different live tunnels after
		// a failed apply. Keep retries queued without interpreting those samples.
		if unreconciled[p.NodeID] {
			continue
		}
		current := c.backend.Pools()
		if c.seen[p.ID] != poolSignature(p) || !samePool(p, current) {
			c.unconfirmed(p.NodeID, append(current, p), errGenerationChanged)
			failures = append(failures, errGenerationChanged)
			continue
		}
		statuses := c.inspect(ctx, p)
		for _, home := range p.Primaries {
			current := p.Targets[home]
			if current == "" {
				current = home
			}
			next := current
			switch current {
			case home:
				if statuses[home].State == "failed" {
					if statuses[p.Fallback].State == "healthy" {
						next = p.Fallback
					} else if statuses[p.Fallback].State == "failed" {
						next = "block"
					}
				}
			case p.Fallback:
				// Do not move off a healthy fallback merely because home recovered.
				if statuses[p.Fallback].State == "failed" {
					if statuses[home].State == "healthy" {
						next = home
					} else if statuses[home].State == "failed" {
						next = "block"
					}
				}
			case "block":
				if statuses[home].State == "healthy" {
					next = home
				} else if statuses[p.Fallback].State == "healthy" {
					next = p.Fallback
				}
			}
			if next == current {
				continue
			}
			did, err := c.backend.Switch(p, home, current, next)
			if err != nil {
				failures = append(failures, err)
				continue
			}
			if did {
				changed = true
				c.pending[p.NodeID] = true
			}
		}
	}
	current := c.backend.Pools()
	for _, p := range pools {
		if !samePool(p, current) {
			c.unconfirmed(p.NodeID, append(current, p), errGenerationChanged)
			failures = append(failures, errGenerationChanged)
		}
	}
	if changed && initialErr == nil {
		failures = append(failures, c.flush(ctx))
	}
	return errors.Join(append(failures, initialErr)...)
}
func (c *Controller) flush(ctx context.Context) error {
	var errs []error
	for node := range c.pending {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		before := c.backend.Pools()
		err := c.backend.Apply(node)
		after := c.backend.Pools()
		if err == nil && nodeSignature(before, node) != nodeSignature(after, node) {
			err = errGenerationChanged
		}
		if err != nil {
			c.unconfirmed(node, append(before, after...), err)
			errs = append(errs, err)
		} else {
			c.mu.Lock()
			for _, p := range after {
				if p.NodeID == node {
					signature := poolSignature(p)
					c.seen[p.ID] = signature
					if c.sampled[p.ID] != signature {
						delete(c.checks, p.ID)
						delete(c.sampled, p.ID)
					}
				}
			}
			delete(c.pending, node)
			delete(c.applyErrors, node)
			c.mu.Unlock()
		}
	}
	return errors.Join(errs...)
}
func (c *Controller) inspect(ctx context.Context, p Pool) map[string]Check {
	ids := append(append([]string{}, p.Primaries...), p.Fallback)
	type sample struct {
		err     error
		control bool
	}
	samples := make([]sample, len(ids))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				samples[i] = sample{ctx.Err(), true}
				return
			}
			urls := p.URLs
			if len(urls) == 0 {
				urls = DefaultURLs
			}
			controlOnly := true
			var last error
			for _, url := range urls {
				timeout := c.Timeout
				if timeout <= 0 {
					timeout = 2 * time.Second
				}
				probeCtx, cancel := context.WithTimeout(ctx, timeout)
				err := c.probe(probeCtx, p.NodeID, p.Ports[id], url)
				cancel()
				if err == nil {
					samples[i] = sample{}
					return
				}
				last = err
				if !errors.Is(err, ErrControlUnavailable) && ctx.Err() == nil {
					controlOnly = false
				}
			}
			samples[i] = sample{last, controlOnly}
		}(i, id)
	}
	wg.Wait()
	current := c.backend.Pools()
	if !samePool(p, current) {
		c.unconfirmed(p.NodeID, append(current, p), errGenerationChanged)
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	c.mu.Lock()
	defer c.mu.Unlock()
	signature := poolSignature(p)
	if c.checks[p.ID] == nil || c.sampled[p.ID] != signature {
		c.checks[p.ID] = map[string]Check{}
	}
	c.sampled[p.ID] = signature
	result := map[string]Check{}
	for i, id := range ids {
		check := c.checks[p.ID][id]
		check.TunnelID = id
		check.LastCheck = now
		switch {
		case samples[i].err == nil:
			check.State = "healthy"
			check.Alive = true
			check.Failures = 0
			check.Error = ""
		case samples[i].control:
			check.State = "unknown"
			check.Alive = false
			check.Failures = 0
			check.Error = samples[i].err.Error()
		default:
			check.Failures++
			check.Error = samples[i].err.Error()
			threshold := c.Threshold
			if threshold < 1 {
				threshold = 3
			}
			if check.Failures >= threshold {
				check.State = "failed"
				check.Alive = false
			} else if check.State != "healthy" {
				check.State = "unknown"
				check.Alive = false
			}
		}
		c.checks[p.ID][id] = check
		result[id] = check
	}
	return result
}
