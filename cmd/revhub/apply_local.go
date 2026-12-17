package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"revhub/internal/gen"
	"revhub/internal/presence"
	"revhub/internal/store"
	"revhub/internal/xrayroute"
)

// cmdApplyLocal применяет конфигурацию узла на этой машине. Вызывается панелью
// через `sudo -n <bin> apply-local`, поэтому:
//   - работает только от root;
//   - заново рендерит артефакты из state.json в приватный каталог root, а не
//     исполняет apply.sh из каталога панели (там файлы пишет непривилегированный
//     пользователь — исполнять их от root нельзя);
//   - печатает вывод применённого скрипта в stdout, чтобы панель показала его
//     пользователю.
func cmdApplyLocal(args []string) {
	// Exactly one fixed read-only verb. Never enter config application,
	// even if collection fails or there is a pending routing transaction.
	if len(args) == 1 && args[0] == "--presence" {
		if os.Geteuid() != 0 {
			log.Fatal("presence requires root")
		}
		if err := json.NewEncoder(os.Stdout).Encode(presence.Collect()); err != nil {
			log.Fatal(err)
		}
		return
	}
	fs := flag.NewFlagSet("apply-local", flag.ExitOnError)
	statePath := fs.String("state", "/etc/revhub/state.json", "файл состояния")
	node := fs.String("node", "node-1", "id локального узла")
	routesOnly := fs.Bool("routes-only", false, "только горячее применение правил и служебных проб, без рестарта")
	allowRestart := fs.Bool("allow-restart", false, "явно разрешить полный apply при несовместимых изменениях ядра")
	_ = fs.Parse(args)
	if *allowRestart && *routesOnly {
		log.Fatal("--allow-restart несовместим с --routes-only")
	}

	if os.Geteuid() != 0 {
		log.Fatalf("apply-local требует root (uid=%d); вызывается через sudo из панели", os.Geteuid())
	}
	st, err := store.Open(*statePath)
	if err != nil {
		log.Fatalf("состояние: %v", err)
	}
	// Проверяем модель до того, как трогать сеть: иначе конфликт подсетей
	// вылезает из wg-quick как «RTNETLINK answers: Address already in use»
	// после создания интерфейса, и причина не видна.
	stst := st.Snapshot()
	if err := stst.Validate(); err != nil {
		log.Fatalf("состояние не прошло проверку, применять не буду:\n%v", err)
	}
	files, err := gen.Artifacts(stst, *node)
	if err != nil {
		log.Fatalf("артефакты узла %s: %v", *node, err)
	}
	// Приватный каталог: 0700 и mktemp, чтобы чужой процесс не подменил скрипт
	// между записью и запуском.
	dir, err := os.MkdirTemp("", "revhub-apply-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		log.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(dir+"/"+f.Name, []byte(f.Content), f.Mode); err != nil {
			log.Fatalf("запись %s: %v", f.Name, err)
		}
	}
	cmd := exec.Command("bash", "apply.sh")
	cmd.Dir = dir
	// sudo чистит PATH (secure_path), а ядро у нас в /usr/local/bin: без этого
	// apply.sh падал бы на `xray -test: command not found`.
	xrayBin := os.Getenv("XRAY_BIN")
	if xrayBin == "" {
		xrayBin = "xray"
		for _, c := range []string{"/usr/local/bin/xray", "/usr/bin/xray", "/opt/xray/xray"} {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				xrayBin = c
				break
			}
		}
	}
	pathEnv := os.Getenv("PATH")
	dirs := []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	if pathEnv != "" {
		dirs = append(strings.Split(pathEnv, ":"), dirs...)
	}
	cmd.Env = append(os.Environ(), "PATH="+joinUnique(dirs), "XRAY_BIN="+xrayBin, "STATE_DIR="+filepath.Dir(*statePath))
	configPath := os.Getenv("XRAY_CONFIG")
	if configPath == "" {
		configPath = "/usr/local/etc/xray/config.json"
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0750); err != nil {
		log.Fatal(err)
	}
	unlock, err := xrayroute.LockConfig(configPath)
	if err != nil {
		log.Fatal(err)
	}
	defer unlock()
	policy := localRoutingPolicy{AllowRestart: *allowRestart}
	for _, b := range stst.Balancers {
		if stst.ActiveBalancer(b.ID) {
			policy.ProtectCore = true
		}
	}
	text, change, err := applyLocalRoutingChange(filepath.Join(dir, "xray.json"), configPath, xrayBin, filepath.Dir(*statePath), *routesOnly, policy)
	if err != nil {
		log.Fatalf("routing apply: %v", err)
	} else if text != "" {
		fmt.Println(text)
	}
	if *routesOnly {
		return
	}
	// For a client-only change there is nothing for apply.sh to do. Compare
	// the rendered bundle against actual WG/DNS files before skipping that stage.
	if change == xrayroute.ClientsChanged && !*allowRestart {
		changed, checkErr := nodeNetworkArtifactsChanged(files, dir, "")
		if checkErr != nil {
			log.Fatalf("проверка сетевых файлов: %v", checkErr)
		}
		if !changed {
			return
		}
	}
	out, runErr := cmd.CombinedOutput()
	text = strings.TrimSpace(string(out))
	if text != "" {
		fmt.Println(text)
	}
	if runErr != nil {
		log.Fatalf("применение не удалось: %v", runErr)
	}
}

func joinUnique(dirs []string) string {
	seen := map[string]bool{}
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return strings.Join(out, ":")
}
