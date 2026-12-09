package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"revhub/internal/gen"
	"revhub/internal/xrayroute"
)

// Authenticated remote root supplies only this node's generated files, never
// panel state or another node's keys. All selection and application share the
// config lock; no error is converted into permission to bootstrap/restart.
func applyNodeArtifacts(bundlePath, configPath, bin, installed, stateDir string, policy localRoutingPolicy) (string, error) {
	data, err := readRootNodeFile(bundlePath)
	if err != nil {
		return "", err
	}
	var files []gen.File
	if err := json.Unmarshal(data, &files); err != nil {
		return "", err
	}
	names := map[string]bool{}
	for _, f := range files {
		if !filepath.IsLocal(f.Name) || filepath.Base(f.Name) != f.Name || f.Name == "." || names[f.Name] {
			return "", fmt.Errorf("invalid/duplicate node artifact %q", f.Name)
		}
		names[f.Name] = true
	}
	if !names["xray.json"] || !names["apply.sh"] {
		return "", fmt.Errorf("node artifacts require xray.json and apply.sh")
	}
	dir, err := os.MkdirTemp("", "revhub-node-apply-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f.Name), []byte(f.Content), 0600); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0750); err != nil {
		return "", err
	}
	unlock, err := xrayroute.LockConfig(configPath)
	if err != nil {
		return "", err
	}
	defer unlock()
	candidate, err := os.ReadFile(filepath.Join(dir, "xray.json"))
	if err != nil {
		return "", err
	}
	engine := xrayroute.Engine{CLI: xrayroute.XrayCLI{Binary: bin}, BackupPath: configPath + ".revhub-last-good"}
	change, _, protected, err := inspectRoutingLocked(engine, candidate, configPath, false, policy)
	if err != nil {
		return "", err
	}
	networkChanged, err := nodeNetworkArtifactsChanged(files, installed, "")
	if err != nil {
		return "", err
	}
	if networkChanged && protected && !policy.AllowRestart {
		return "", fmt.Errorf("node WG/DNS/network artifacts changed; explicit full maintenance (--allow-restart) required; nothing hot-applied")
	}
	if change != xrayroute.CoreChanged && !networkChanged {
		// No stage script: even an Xray service dying after API verification
		// must not turn a routing-only save into a hidden service restart.
		if _, err := engine.ApplyLocked(configPath, candidate); err != nil {
			return "", err
		}
		return "Xray routing/service probes hot-applied and verified; network artifacts unchanged; no restart", nil
	}
	text, err := applyLocalRouting(filepath.Join(dir, "xray.json"), configPath, bin, stateDir, false, policy)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "apply.sh")
	cmd.Dir = dir
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = append(os.Environ(), "XRAY_BIN="+bin, "XRAY_CONFIG="+configPath, "STATE_DIR="+stateDir, "PATH="+os.Getenv("PATH")+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return strings.TrimSpace(text + "\n" + string(out)), fmt.Errorf("node apply failed (missing dependencies require explicit bootstrap): %w", err)
	}
	if changed, err := nodeNetworkArtifactsChanged(files, dir, ""); err != nil || changed {
		return strings.TrimSpace(text + "\n" + string(out)), fmt.Errorf("full stage completed but network artifacts are not installed as requested (explicit maintenance required): changed=%v: %v", changed, err)
	}
	if _, err := gen.WriteArtifacts(installed, files); err != nil {
		return string(out), fmt.Errorf("persist installed node artifacts: %w", err)
	}
	entries, err := os.ReadDir(installed)
	if err != nil {
		return string(out), err
	}
	for _, entry := range entries {
		if !names[entry.Name()] && managedNodeNetworkArtifact(entry.Name()) {
			if err := os.Remove(filepath.Join(installed, entry.Name())); err != nil {
				return string(out), fmt.Errorf("remove stale node artifact cache: %w", err)
			}
		}
	}
	return strings.TrimSpace(text + "\n" + string(out)), nil
}

// Compare all generated non-Xray inputs, including apply.sh: it also carries
// ports, forwarding, WG removal and kick policy not present in xray.json.
// A missing/older baseline is conservatively a full-maintenance requirement.
func nodeNetworkArtifactsChanged(files []gen.File, installed, systemRoot string) (bool, error) {
	names := map[string]bool{}
	changed := false
	for _, f := range files {
		names[f.Name] = true
		if f.Name == "xray.json" || f.Name == "rollback.sh" {
			continue
		}
		previous, err := readRootNodeFile(filepath.Join(installed, f.Name))
		if os.IsNotExist(err) {
			changed = true
			continue
		}
		if err != nil {
			return false, fmt.Errorf("previous node artifacts: %w", err)
		}
		if string(previous) != f.Content {
			changed = true
		}
		// Artifact cache equality is not deployment equality: read the actual
		// installed network inputs too. No WG/DNS mutation is attempted here.
		actual := nodeNetworkTarget(f.Name)
		if actual != "" {
			current, err := readRootNodeFile(filepath.Join(systemRoot, actual))
			if os.IsNotExist(err) {
				changed = true
				continue
			}
			if err != nil {
				return false, fmt.Errorf("actual network artifact %s: %w", f.Name, err)
			}
			if string(current) != f.Content {
				changed = true
			}
		}
	}
	entries, err := os.ReadDir(installed)
	if os.IsNotExist(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if !names[entry.Name()] && managedNodeNetworkArtifact(entry.Name()) {
			changed = true
		}
	}
	// Removal must compare the old deployed set, not just desired artifacts.
	actualWG, err := filepath.Glob(filepath.Join(systemRoot, "/etc/wireguard/*.conf"))
	if err != nil {
		return false, err
	}
	for _, path := range actualWG {
		if names[filepath.Base(path)] {
			continue
		}
		content, err := readRootNodeFile(path)
		if err != nil {
			return false, err
		}
		if strings.HasPrefix(string(content), "# revhub:") {
			changed = true
		}
	}
	for _, name := range []string{gen.DNSMasqConfName, gen.DNSHostsFileName} {
		if names[name] {
			continue
		}
		if _, err := os.Lstat(filepath.Join(systemRoot, nodeNetworkTarget(name))); err == nil {
			changed = true
		} else if !os.IsNotExist(err) {
			return false, err
		}
	}
	return changed, nil
}

func nodeNetworkTarget(name string) string {
	switch {
	case name == gen.DNSMasqConfName:
		return "/etc/dnsmasq.d/revhub.conf"
	case name == gen.DNSHostsFileName:
		return "/etc/dnsmasq.d/revhub/hosts"
	case strings.HasSuffix(name, ".conf"):
		return "/etc/wireguard/" + name
	case strings.HasPrefix(name, "kick-") && strings.HasSuffix(name, ".sh"):
		return "/usr/local/libexec/revhub/" + name
	case strings.HasPrefix(name, "revhub-kick-"):
		return "/etc/systemd/system/" + name
	default:
		return ""
	}
}

func managedNodeNetworkArtifact(name string) bool {
	return name == gen.DNSMasqConfName || name == gen.DNSHostsFileName ||
		(strings.HasPrefix(name, "wg-") || strings.HasPrefix(name, "wgc-")) && strings.HasSuffix(name, ".conf") ||
		strings.HasPrefix(name, "kick-") && strings.HasSuffix(name, ".sh") ||
		strings.HasPrefix(name, "revhub-kick-") && (strings.HasSuffix(name, ".service") || strings.HasSuffix(name, ".timer"))
}
