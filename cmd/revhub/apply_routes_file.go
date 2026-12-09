package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"syscall"

	"revhub/internal/xrayroute"
)

// Register in main.go as case "apply-routes-file": cmdApplyRoutesFile(os.Args[2:]).
// Not a sudoers entry: only authenticated remote root may supply a candidate.
func cmdApplyRoutesFile(args []string) {
	out, err := routingFileApply(args)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(out)
}
func routingFileApply(args []string) (string, error) {
	fs := flag.NewFlagSet("apply-routes-file", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	candidate := fs.String("candidate", "", "root-private node Xray candidate JSON")
	config := fs.String("config", "/usr/local/etc/xray/config.json", "live Xray configuration")
	version := fs.Bool("protocol-version", false, "print routing helper protocol")
	ordinary := fs.Bool("ordinary", false, "locked ordinary node-artifact apply; never bootstrap or fall back on errors")
	artifacts := fs.String("artifacts", "", "root-owned JSON array of this node's generated artifacts")
	protectCore := fs.Bool("protect-core", false, "desired state has an active pool; require explicit full maintenance")
	allowRestart := fs.Bool("allow-restart", false, "explicitly permit full core/network maintenance in ordinary mode")
	installed := fs.String("installed-artifacts", "/opt/revhub", "last successfully installed node artifacts")
	stateDir := fs.String("state-dir", "/etc/revhub", "node backup/state directory")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 0 {
		return "", fmt.Errorf("unexpected positional arguments")
	}
	if *version {
		if *candidate != "" || *artifacts != "" || *allowRestart || *protectCore {
			return "", fmt.Errorf("version check cannot apply candidate")
		}
		if *ordinary {
			return "revhub-node-apply-v1", nil
		}
		return "revhub-routing-v1", nil
	}
	if !*ordinary && (*artifacts != "" || *protectCore || *allowRestart) {
		return "", fmt.Errorf("artifact/restart policy flags require --ordinary")
	}
	if *ordinary {
		if *artifacts == "" || *candidate != "" {
			return "", fmt.Errorf("--ordinary requires --artifacts instead of --candidate")
		}
	} else if *candidate == "" {
		return "", fmt.Errorf("--candidate is required")
	}
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("apply-routes-file requires root")
	}
	if *ordinary {
		return applyNodeArtifacts(*artifacts, *config, routingXrayBinary(), *installed, *stateDir, localRoutingPolicy{ProtectCore: *protectCore, AllowRestart: *allowRestart})
	}
	data, err := readRootNodeFile(*candidate)
	if err != nil {
		return "", err
	}
	bin := routingXrayBinary()
	engine := xrayroute.Engine{CLI: xrayroute.XrayCLI{Binary: bin}, BackupPath: *config + ".revhub-last-good"}
	change, err := engine.Apply(*config, data)
	if err != nil {
		return "", err
	}
	if change == xrayroute.Unchanged {
		return "Xray unchanged; no restart", nil
	}
	return "Xray routing/service probes hot-applied and verified; no restart", nil
}

func readRootNodeFile(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("candidate must be a root-owned regular file without group/world write permission")
	}
	if st.Size() > 16<<20 {
		return nil, fmt.Errorf("candidate exceeds 16 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 16<<20 {
		return nil, fmt.Errorf("candidate exceeds 16 MiB")
	}
	return data, nil
}

func routingXrayBinary() string {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		bin = "/usr/local/bin/xray"
		for _, p := range []string{"/usr/local/bin/xray", "/usr/bin/xray", "/opt/xray/xray"} {
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
				bin = p
				break
			}
		}
	}
	return bin
}
