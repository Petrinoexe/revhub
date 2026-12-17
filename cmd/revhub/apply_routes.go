package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"revhub/internal/xrayroute"
)

// Both local and authenticated remote ordinary saves use this policy while
// holding the same config lock. Errors never authorize a restart fallback.
type localRoutingPolicy struct{ ProtectCore, AllowRestart bool }

func routingProtected(previous, candidate []byte, desired bool) bool {
	for _, data := range [][]byte{previous, candidate} {
		var config struct {
			Inbounds []struct {
				Tag string `json:"tag"`
			} `json:"inbounds"`
		}
		_ = json.Unmarshal(data, &config)
		for _, in := range config.Inbounds {
			if strings.HasPrefix(in.Tag, xrayroute.ProbePrefix) {
				return true
			}
		}
	}
	return desired
}

// inspectRoutingLocked recovers first, even before selecting a full apply.
func inspectRoutingLocked(engine xrayroute.Engine, candidate []byte, configPath string, routesOnly bool, policy localRoutingPolicy) (xrayroute.Change, []byte, bool, error) {
	if err := engine.RecoverLocked(configPath); err != nil {
		return xrayroute.CoreChanged, nil, false, fmt.Errorf("recover routing transaction: %w", err)
	}
	previous, err := os.ReadFile(configPath)
	protected := routingProtected(previous, candidate, policy.ProtectCore)
	if err != nil {
		if !routesOnly && errors.Is(err, os.ErrNotExist) {
			if protected && !policy.AllowRestart {
				return xrayroute.CoreChanged, nil, protected, fmt.Errorf("нужен явный полный apply (--allow-restart): %w", xrayroute.ErrCoreChanged)
			}
			return xrayroute.CoreChanged, nil, protected, nil
		}
		return xrayroute.CoreChanged, nil, protected, fmt.Errorf("previous Xray config: %w", err)
	}
	change, err := xrayroute.Classify(previous, candidate)
	if err != nil {
		return change, previous, protected, err
	}
	if change == xrayroute.CoreChanged {
		if routesOnly {
			return change, previous, protected, coreReason(previous, candidate)
		}
		if protected && !policy.AllowRestart {
			return change, previous, protected, fmt.Errorf("нужен явный полный apply (--allow-restart): %w", coreReason(previous, candidate))
		}
	}
	return change, previous, protected, nil
}

func applyLocalRouting(candidatePath, configPath, xrayBin, stateDir string, routesOnly bool, options ...localRoutingPolicy) (string, error) {
	text, _, err := applyLocalRoutingChange(candidatePath, configPath, xrayBin, stateDir, routesOnly, options...)
	return text, err
}

func applyLocalRoutingChange(candidatePath, configPath, xrayBin, stateDir string, routesOnly bool, options ...localRoutingPolicy) (string, xrayroute.Change, error) {
	policy := localRoutingPolicy{}
	if len(options) > 0 {
		policy = options[0]
	}
	candidate, err := os.ReadFile(candidatePath)
	if err != nil {
		return "", xrayroute.CoreChanged, err
	}
	engine := xrayroute.Engine{CLI: xrayroute.XrayCLI{Binary: xrayBin}, BackupPath: configPath + ".revhub-last-good"}
	change, previous, _, err := inspectRoutingLocked(engine, candidate, configPath, routesOnly, policy)
	if err != nil {
		return "", change, err
	}
	if change == xrayroute.CoreChanged {
		return "", change, nil
	}
	// Local unchanged ordinary mode still runs its trusted freshly-rendered script.
	// Strict hot mode always verifies runtime, including identical disk configs.
	if change != xrayroute.Unchanged || routesOnly {
		if _, err := engine.ApplyLocked(configPath, candidate); err != nil {
			return "", change, err
		}
	}
	if change == xrayroute.Unchanged {
		if err := os.WriteFile(candidatePath, previous, 0600); err != nil {
			return "", change, err
		}
		return "Xray unchanged; no restart", change, nil
	}
	if change == xrayroute.ClientsChanged {
		return "Список клиентов обновлён без перезапуска Xray", change, nil
	}
	return "Xray routing/service probes hot-applied and verified; no restart", change, nil
}
