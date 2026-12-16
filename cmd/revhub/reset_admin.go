package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"revhub/internal/auth"
	"revhub/internal/term"
)

func cmdResetAdmin(args []string) {
	fs := flag.NewFlagSet("reset-admin", flag.ExitOnError)
	state := fs.String("state", menuStatePath, "путь к state.json")
	output := fs.String("output", "", "новый файл вместо вывода в терминал (0600)")
	fs.Parse(args)
	if fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}
	if err := resetAdmin(*state, *output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Write and sync the private delivery file before replacing credentials.
func privateOutput(path string, data string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(data)
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func resetAdmin(state, output string) error {
	path, err := filepath.EvalSymlinks(state)
	if err != nil {
		return err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return err
	}
	if path == menuStatePath && os.Geteuid() != 0 {
		return fmt.Errorf("выполните sudo revhub reset-admin")
	}
	if output == "" && !term.IsTerminal(int(os.Stdout.Fd())) {
		return fmt.Errorf("нужен терминал или --output <новый файл>")
	}
	if output != "" {
		dir, e := filepath.EvalSymlinks(filepath.Dir(output))
		if e != nil {
			return e
		}
		dir, e = filepath.Abs(dir)
		if e != nil {
			return e
		}
		if filepath.Join(dir, filepath.Base(output)) == filepath.Join(filepath.Dir(path), "credentials.json") {
			return fmt.Errorf("укажите отдельный файл для выдачи доступа")
		}
	}
	user := rand.Text()[:16]
	password := base64.RawURLEncoding.EncodeToString(randBytes(24))
	pair := fmt.Sprintf("Логин: %s\nПароль: %s\n", user, password)
	if output != "" {
		if err = privateOutput(output, pair); err != nil {
			return err
		}
	}
	if _, err = auth.Create(path, user, password); err != nil {
		if output != "" {
			_ = os.Remove(output)
		}
		return err
	}
	if output == "" {
		_, err = fmt.Print(pair)
	} else {
		fmt.Printf("Новые данные в %s (0600)\n", output)
	}
	if path == menuStatePath {
		if e := exec.Command("systemctl", "restart", "revhub.service").Run(); e != nil {
			return fmt.Errorf("данные записаны, перезапуск панели не удался: %w; выполните sudo systemctl restart revhub", e)
		}
	} else {
		fmt.Fprintln(os.Stderr, "Для нестандартного пути перезапустите соответствующую панель вручную.")
	}
	return err
}
func randBytes(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
