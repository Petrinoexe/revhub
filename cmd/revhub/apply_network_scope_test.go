package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"revhub/internal/gen"
)

func TestCandidateProbesProtectOrdinaryCoreChanges(t *testing.T) {
	candidate := `{"inbounds":[{"tag":"` + gen.BalancerProbePrefix + `new"}]}`
	if !routingProtected([]byte(`{"inbounds":[]}`), []byte(candidate), false) {
		t.Fatal("candidate probes do not protect the core")
	}
}

func TestNetworkScopeReadsActualWGAndDNSNotOnlyArtifactCache(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only files: unshare -Ur")
	}
	for _, name := range []string{"wg-test.conf", gen.DNSMasqConfName, gen.DNSHostsFileName} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			installed := filepath.Join(dir, "installed")
			root := filepath.Join(dir, "system")
			files := []gen.File{{Name: "apply.sh", Content: "script"}, {Name: name, Content: "# revhub: test\nunchanged\n"}}
			for _, f := range files {
				nodeTestWrite(t, filepath.Join(installed, f.Name), f.Content)
			}
			target := filepath.Join(root, "etc/wireguard", name)
			if name == gen.DNSMasqConfName {
				target = filepath.Join(root, "etc/dnsmasq.d/revhub.conf")
			}
			if name == gen.DNSHostsFileName {
				target = filepath.Join(root, "etc/dnsmasq.d/revhub/hosts")
			}
			nodeTestWrite(t, target, files[1].Content)
			changed, err := nodeNetworkArtifactsChanged(files, installed, root)
			if err != nil || changed {
				t.Fatalf("unchanged actual network: %v %v", changed, err)
			}
			nodeTestWrite(t, target, "# revhub: test\nmanual drift\n")
			changed, err = nodeNetworkArtifactsChanged(files, installed, root)
			if err != nil || !changed {
				t.Fatalf("actual network drift silently treated as applied: %v %v", changed, err)
			}
		})
	}
}

func TestOrdinaryNetworkChangeRequiresMaintenanceBeforeHotApply(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only helper: unshare -Ur")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	bundle := filepath.Join(dir, "artifacts.json")
	installed := filepath.Join(dir, "installed")
	config := `{"inbounds":[{"tag":"api"}],"routing":{"rules":[]}}`
	nodeTestWrite(t, cfg, config)
	nodeTestWrite(t, filepath.Join(installed, "apply.sh"), "old script")
	raw, _ := json.Marshal([]gen.File{{Name: "xray.json", Content: config}, {Name: "apply.sh", Content: "new network script"}})
	nodeTestWrite(t, bundle, string(raw))
	_, err := applyNodeArtifacts(bundle, cfg, "/missing-xray", installed, dir, localRoutingPolicy{ProtectCore: true})
	if err == nil || !strings.Contains(err.Error(), "WG/DNS/network") || !strings.Contains(err.Error(), "--allow-restart") {
		t.Fatalf("network delta did not fail before API/stage: %v", err)
	}
	got, _ := os.ReadFile(cfg)
	if string(got) != config {
		t.Fatal("network refusal committed partial hot update")
	}
}
