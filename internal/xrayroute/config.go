// Package xrayroute applies the narrowly supported live Xray delta without a restart.
package xrayroute

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"revhub/internal/gen"
)

type Change int

const (
	Unchanged Change = iota
	RoutingOnly
	ClientsChanged
	CoreChanged
)

const ProbePrefix = gen.BalancerProbePrefix

// A service probe has no optional knobs: a prefix alone must not grant access
// to the HandlerService. In particular public/client listeners never qualify.
func splitProbes(c map[string]any) ([]any, map[string]map[string]any, error) {
	regular := []any{}
	probes := map[string]map[string]any{}
	ins, ok := c["inbounds"].([]any)
	if !ok {
		return nil, nil, fmt.Errorf("missing inbounds")
	}
	for _, in := range ins {
		m, ok := in.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("invalid inbound")
		}
		tag, _ := m["tag"].(string)
		if !strings.HasPrefix(tag, ProbePrefix) {
			regular = append(regular, in)
			continue
		}
		port, _ := m["port"].(float64)
		expected := map[string]any{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": false}}
		if len(tag) == len(ProbePrefix) || port < 1 || port > 65535 || port != float64(int(port)) || !reflect.DeepEqual(expected, m) {
			return nil, nil, fmt.Errorf("unsafe service probe %q", tag)
		}
		if _, ok := probes[tag]; ok {
			return nil, nil, fmt.Errorf("duplicate probe %q", tag)
		}
		probes[tag] = m
	}
	return regular, probes, nil
}

func decode(b []byte) (map[string]any, error) {
	var c map[string]any
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, fmt.Errorf("Xray config must be an object")
	}
	return c, nil
}

// Classify compares JSON values rather than whitespace. Apart from client membership and probes only routing.rules is
// reloadable: domainStrategy and other routing options belong to the core.
func Classify(previous, candidate []byte) (Change, error) {
	old, err := decode(previous)
	if err != nil {
		return CoreChanged, fmt.Errorf("previous config: %w", err)
	}
	next, err := decode(candidate)
	if err != nil {
		return CoreChanged, fmt.Errorf("candidate config: %w", err)
	}
	if reflect.DeepEqual(old, next) {
		return Unchanged, nil
	}
	for _, c := range []map[string]any{old, next} {
		if r, ok := c["routing"].(map[string]any); ok {
			delete(r, "rules")
		}
		regular, _, err := splitProbes(c)
		if err != nil {
			return CoreChanged, nil
		}
		c["inbounds"] = regular
	}
	if reflect.DeepEqual(old, next) {
		return RoutingOnly, nil
	}
	changes, ok := clientChanges(old, next)
	if ok && len(changes) > 0 {
		delete(old, "inbounds")
		delete(next, "inbounds")
		if reflect.DeepEqual(old, next) {
			return ClientsChanged, nil
		}
	}
	return CoreChanged, nil
}
