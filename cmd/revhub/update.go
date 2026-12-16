package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const defaultRepoURL = "https://github.com/Petrinoexe/revhub.git"

type updateOptions struct {
	Repo      string
	Branch    string
	Source    string
	GoBin     string
	Bin       string
	Etcdir    string
	NoRepair  bool
	DryRun    bool
	AfterSync func() error // optional progress notification for the web job
}

func defaultUpdateOptions() updateOptions {
	return updateOptions{
		Repo:   defaultRepoURL,
		Branch: "master",
		Source: discoverSourceDir(),
		Bin:    "/usr/local/bin/revhub",
		Etcdir: "/etc/revhub",
	}
}

func cmdUpdate(args []string) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	o := defaultUpdateOptions()
	fs.StringVar(&o.Repo, "repo", o.Repo, "git-репозиторий")
	fs.StringVar(&o.Branch, "branch", o.Branch, "ветка")
	fs.StringVar(&o.Source, "src", o.Source, "каталог исходников")
	fs.StringVar(&o.GoBin, "go", "", "путь к go (по умолчанию ищется сам)")
	fs.StringVar(&o.Bin, "bin", o.Bin, "куда установить бинарь")
	fs.StringVar(&o.Etcdir, "etc-dir", o.Etcdir, "каталог установки для repair")
	fs.BoolVar(&o.NoRepair, "no-repair", false, "не запускать repair после сборки")
	fs.BoolVar(&o.DryRun, "dry-run", false, "только показать план")
	fs.Parse(args)
	if err := runUpdate(o, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "обновление:", err)
		os.Exit(1)
	}
}

// runUpdate обновляет исходники, собирает бинарь и ставит его на место.
// State.json и конфиги Xray/WireGuard не пересоздаются: после установки
// вызывается штатный repair, который идемпотентно чинит юниты и права.
func runUpdate(o updateOptions, out io.Writer) error {
	if o.Source == "" {
		o.Source = discoverSourceDir()
	}
	if o.Repo == "" {
		o.Repo = defaultRepoURL
	}
	if o.Branch == "" {
		o.Branch = "master"
	}
	if o.Bin == "" {
		o.Bin = "/usr/local/bin/revhub"
	}
	if o.DryRun {
		fmt.Fprintf(out, "repo:   %s\nbranch: %s\nsource: %s\nbin:    %s\nrepair: %v\n",
			o.Repo, o.Branch, o.Source, o.Bin, !o.NoRepair)
		return nil
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("нужен root: sudo revhub update")
	}

	if err := syncSource(o, out); err != nil {
		return err
	}
	if o.AfterSync != nil {
		if err := o.AfterSync(); err != nil {
			return err
		}
	}
	goBin, err := findGo(o.GoBin)
	if err != nil {
		return err
	}
	version := sourceVersion(o.Source)
	fmt.Fprintf(out, "сборка %s из %s\n", version, o.Source)

	dir := filepath.Dir(o.Bin)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".revhub-build-*")
	if err != nil {
		return fmt.Errorf("временный бинарь: %w", err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(tmpPath)
	defer os.Remove(tmpPath)

	args := []string{"build", "-trimpath", "-ldflags", "-s -w -X main.version=" + version,
		"-o", tmpPath, "./cmd/revhub"}
	cmd := exec.Command(goBin, args...)
	cmd.Dir = o.Source
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s build: %w", goBin, err)
	}
	if st, err := os.Stat(tmpPath); err != nil || st.Size() == 0 {
		return fmt.Errorf("сборка не создала бинарь")
	}

	backup := o.Bin + ".bak-" + time.Now().UTC().Format("20060102-150405")
	if _, err := os.Stat(o.Bin); err == nil {
		if err := copyFile(o.Bin, backup, 0o755); err != nil {
			return fmt.Errorf("бэкап бинаря: %w", err)
		}
		fmt.Fprintf(out, "бэкап: %s\n", backup)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, o.Bin); err != nil {
		if _, statErr := os.Stat(backup); statErr == nil {
			_ = copyFile(backup, o.Bin, 0o755)
		}
		return fmt.Errorf("установка бинаря: %w", err)
	}
	fmt.Fprintf(out, "установлен %s (%s)\n", o.Bin, version)

	if o.NoRepair {
		fmt.Fprintln(out, "repair пропущен (--no-repair)")
		return nil
	}
	fmt.Fprintln(out, "repair…")
	repair := exec.Command(o.Bin, "repair", "--etc-dir", o.Etcdir)
	repair.Stdout = out
	repair.Stderr = out
	if err := repair.Run(); err != nil {
		return fmt.Errorf("бинарь обновлён, но repair упал: %w", err)
	}
	return nil
}

func syncSource(o updateOptions, out io.Writer) error {
	if _, err := os.Stat(filepath.Join(o.Source, ".git")); err == nil {
		dirty, err := gitOutput(o.Source, "status", "--porcelain")
		if err != nil {
			return err
		}
		if strings.TrimSpace(dirty) != "" {
			return fmt.Errorf("в %s есть незакоммиченные изменения — обновление остановлено; закоммить/убери их или укажи --src", o.Source)
		}
		fmt.Fprintf(out, "git pull %s в %s\n", o.Branch, o.Source)
		// Не делаем fetch --depth=1 на существующем клоне: каждый такой
		// fetch объявляет полученный коммит новым корнем (shallow boundary),
		// и git перестаёт видеть общего предка с локальным HEAD. Внешне это
		// выглядит как «ветки разошлись», хотя локальных коммитов нет.
		shallow, err := gitOutput(o.Source, "rev-parse", "--is-shallow-repository")
		if err != nil {
			return err
		}
		if strings.TrimSpace(shallow) == "true" {
			fmt.Fprintln(out, "репозиторий shallow — добираю историю (unshallow)")
			if err := runGit(o.Source, out, "fetch", "--unshallow", "origin", o.Branch); err != nil {
				return err
			}
		} else if err := runGit(o.Source, out, "fetch", "origin", o.Branch); err != nil {
			return err
		}
		if err := runGit(o.Source, out, "merge", "--ff-only", "FETCH_HEAD"); err != nil {
			return fmt.Errorf("не удалось fast-forward до origin/%s; если локальные коммиты не нужны, сохрани их в ветку и выполни git reset --hard origin/%s: %w", o.Branch, o.Branch, err)
		}
		return nil
	}

	if entries, err := os.ReadDir(o.Source); err == nil && len(entries) > 0 {
		return fmt.Errorf("каталог %s существует и не является git-репозиторием", o.Source)
	}
	fmt.Fprintf(out, "git clone %s (%s) → %s\n", o.Repo, o.Branch, o.Source)
	if err := os.MkdirAll(filepath.Dir(o.Source), 0o755); err != nil {
		return err
	}
	return runGit("", out, "clone", "--depth=1", "--branch", o.Branch, o.Repo, o.Source)
}

func discoverSourceDir() string {
	for _, d := range []string{"/root/revhub", "/var/lib/revhub/src"} {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return d
		}
	}
	if wd, err := os.Getwd(); err == nil {
		if _, err := os.Stat(filepath.Join(wd, ".git")); err == nil {
			return wd
		}
	}
	return "/var/lib/revhub/src"
}

func findGo(explicit string) (string, error) {
	if explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", fmt.Errorf("go: %s: %w", explicit, err)
		}
		return explicit, nil
	}
	if p, err := exec.LookPath("go"); err == nil {
		return p, nil
	}
	for _, p := range []string{
		"/usr/local/go/bin/go", "/usr/lib/go/bin/go", "/opt/go/bin/go",
		filepath.Join(os.Getenv("HOME"), "soft/go/bin/go"),
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("не найден go; поставь Go или укажи --go /path/to/go")
}

func sourceVersion(dir string) string {
	if v, err := gitOutput(dir, "rev-parse", "--short", "HEAD"); err == nil && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return "dev-" + time.Now().UTC().Format("20060102")
}

func runGit(dir string, out io.Writer, args ...string) error {
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func gitOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	var b bytes.Buffer
	cmd.Stdout = &b
	cmd.Stderr = &b
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(b.String()))
	}
	return b.String(), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
