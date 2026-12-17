package xrayroute

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"time"
)

// XrayCLI uses the installed CLI for reads and a loopback RPC for live client changes.
// Run is a unit-test seam; nil always executes the real binary.
type XrayCLI struct {
	BeforeAlter func(tag, email string, remove bool) error // test seam for HandlerService
	Binary      string
	Timeout     time.Duration
	Run         func(args ...string) ([]byte, error)
}

func (x XrayCLI) run(args ...string) ([]byte, error) {
	if x.Run != nil {
		return x.Run(args...)
	}
	bin := x.Binary
	if bin == "" {
		bin = "xray"
	}
	timeout := x.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	// API commands build geo rules themselves; unlike `run`, they do not
	// apply the node config's env and otherwise look beside the Xray binary.
	assets := os.Getenv("XRAY_LOCATION_ASSET")
	if assets == "" {
		assets = "/usr/local/etc/xray"
	}
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assets)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return out, fmt.Errorf("Xray %s: %w", args[0], ctx.Err())
	}
	if err != nil {
		return out, fmt.Errorf("Xray %s: %w: %s", args[0], err, out)
	}
	return out, nil
}
func (x XrayCLI) validate(path string) error { _, err := x.run("run", "-test", "-c", path); return err }
func apiAddress(c map[string]any) (string, error) {
	api, ok := c["api"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("missing Xray API")
	}
	tag, _ := api["tag"].(string)
	for _, raw := range c["inbounds"].([]any) {
		in, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if in["tag"] != tag {
			continue
		}
		if in["listen"] != "127.0.0.1" || in["protocol"] != "dokodemo-door" {
			return "", fmt.Errorf("API must be loopback dokodemo-door")
		}
		p, _ := in["port"].(float64)
		if p < 1 || p > 65535 || p != float64(int(p)) {
			break
		}
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(p))), nil
	}
	return "", fmt.Errorf("missing loopback Xray API inbound")
}

// requireAPIRule protects the management channel before making a change whose
// failure otherwise could make rollback unreachable. Generated API rule is first.
func requireAPIRule(c map[string]any) error {
	api, ok := c["api"].(map[string]any)
	if !ok {
		return fmt.Errorf("missing API")
	}
	tag, _ := api["tag"].(string)
	r, ok := c["routing"].(map[string]any)
	if !ok {
		return fmt.Errorf("missing routing")
	}
	rules, ok := r["rules"].([]any)
	if !ok || len(rules) == 0 {
		return fmt.Errorf("missing API routing rule")
	}
	first, ok := rules[0].(map[string]any)
	if !ok {
		return fmt.Errorf("invalid API rule")
	}
	copy := map[string]any{}
	for k, v := range first {
		if k != "ruleTag" {
			copy[k] = v
		}
	}
	want := map[string]any{"type": "field", "inboundTag": []any{tag}, "outboundTag": tag}
	if tag == "" || !reflect.DeepEqual(copy, want) {
		return fmt.Errorf("routing-only candidate must preserve the first unconditional API rule")
	}
	return nil
}

func (x XrayCLI) replace(server, path string) error {
	_, err := x.run("api", "adrules", "--server="+server, "--append=false", path)
	return err
}

type ruleTarget struct {
	RuleTag string `json:"ruleTag"`
	Tag     string `json:"tag"`
}

func expectedRules(c map[string]any) ([]ruleTarget, error) {
	routing, ok := c["routing"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("missing routing")
	}
	rules, ok := routing["rules"].([]any)
	if !ok || len(rules) == 0 {
		return nil, fmt.Errorf("replacement rules must be nonempty")
	}
	out := make([]ruleTarget, 0, len(rules))
	for _, raw := range rules {
		r, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid rule")
		}
		tag, _ := r["ruleTag"].(string)
		target, _ := r["outboundTag"].(string)
		if target == "" {
			target, _ = r["balancerTag"].(string)
		}
		if target == "" {
			return nil, fmt.Errorf("rule %q has no target", tag)
		}
		out = append(out, ruleTarget{tag, target})
	}
	return out, nil
}
func (x XrayCLI) liveRules(server string) ([]ruleTarget, error) {
	out, err := x.run("api", "lsrules", "--server="+server)
	if err != nil {
		return nil, err
	}
	var got struct {
		Rules []ruleTarget `json:"rules"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		return nil, fmt.Errorf("lsrules: %w", err)
	}
	return got.Rules, nil
}

func (x XrayCLI) verifyRules(server string, c map[string]any) error {
	expected, err := expectedRules(c)
	if err != nil {
		return err
	}
	got, err := x.liveRules(server)
	if err != nil {
		return err
	}
	if len(got) != len(expected) {
		return fmt.Errorf("live routing rule count %d, want %d", len(got), len(expected))
	}
	for i, r := range expected {
		if got[i] != r {
			return fmt.Errorf("live rule %d tag/target differs: got %q/%q want %q/%q", i, got[i].RuleTag, got[i].Tag, r.RuleTag, r.Tag)
		}
	}
	return nil
}
