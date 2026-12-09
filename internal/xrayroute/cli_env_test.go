package xrayroute

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIProvidesAssetDirectoryForRoutingAndRecovery(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "xray-env-check")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf '%s' \"$XRAY_LOCATION_ASSET\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, inherited, want string }{
		{"default", "", "/usr/local/etc/xray"},
		{"explicit override", "/custom/xray-assets", "/custom/xray-assets"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XRAY_LOCATION_ASSET", tc.inherited)
			cli := XrayCLI{Binary: bin}
			for _, command := range []string{"adrules", "adi", "lsrules"} {
				out, err := cli.run("api", command)
				if err != nil {
					t.Fatal(err)
				}
				if strings.TrimSpace(string(out)) != tc.want {
					t.Fatalf("%s asset dir = %q, want %q; CLI must not search beside its binary", command, out, tc.want)
				}
			}
		})
	}
}
