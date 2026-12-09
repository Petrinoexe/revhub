package xrayroute

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

func (x XrayCLI) liveProbes(server string) (map[string]map[string]any, error) {
	out, err := x.run("api", "lsi", "--server="+server, "--isOnlyTags=false")
	if err != nil {
		return nil, err
	}
	var snapshot struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(out, &snapshot); err != nil {
		return nil, fmt.Errorf("lsi: %w", err)
	}
	probes := map[string]map[string]any{}
	for _, in := range snapshot.Inbounds {
		tag, _ := in["tag"].(string)
		if !strings.HasPrefix(tag, ProbePrefix) {
			continue
		}
		rx, rok := in["receiverSettings"].(map[string]any)
		px, pok := in["proxySettings"].(map[string]any)
		if !rok || !pok || !reflect.DeepEqual(px, map[string]any{"_TypedMessage_": "xray.proxy.socks.ServerConfig"}) || rx["listen"] != "127.0.0.1" {
			return nil, fmt.Errorf("unsafe live service probe %q", tag)
		}
		p := map[string]any{"tag": tag, "listen": rx["listen"], "port": rx["portList"], "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": false}}
		_, validated, err := splitProbes(map[string]any{"inbounds": []any{p}})
		if err != nil {
			return nil, err
		}
		if _, ok := probes[tag]; ok {
			return nil, fmt.Errorf("duplicate live probe")
		}
		probes[tag] = validated[tag]
	}
	return probes, nil
}
func (x XrayCLI) verifyProbes(server string, want map[string]map[string]any) error {
	live, err := x.liveProbes(server)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(live, want) {
		return fmt.Errorf("live service probes differ from config")
	}
	return nil
}

// syncProbes never handles public/client inbounds. Read-back makes CLI partial
// successes observable; rollback reconciles the actual live state, not guesses.
func (x XrayCLI) syncProbes(server, dir string, from, to map[string]map[string]any) error {
	tags := map[string]bool{}
	for tag := range from {
		tags[tag] = true
	}
	for tag := range to {
		tags[tag] = true
	}
	ordered := make([]string, 0, len(tags))
	for tag := range tags {
		ordered = append(ordered, tag)
	}
	sort.Strings(ordered)
	// Remove changed old listeners before additions, including same-port swaps.
	for _, tag := range ordered {
		if reflect.DeepEqual(from[tag], to[tag]) {
			continue
		}
		if from[tag] != nil {
			if _, err := x.run("api", "rmi", "--server="+server, tag); err != nil {
				return err
			}
		}
	}
	for _, tag := range ordered {
		if reflect.DeepEqual(from[tag], to[tag]) || to[tag] == nil {
			continue
		}
		data, err := json.Marshal(map[string]any{"inbounds": []any{to[tag]}})
		if err != nil {
			return err
		}
		p := filepath.Join(dir, "probe.json")
		if err := os.WriteFile(p, data, 0600); err != nil {
			return err
		}
		if _, err := x.run("api", "adi", "--server="+server, p); err != nil {
			return err
		}
	}
	return x.verifyProbes(server, to)
}
