package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestSyncSourceUnshallowsShallowClone — регрессия на «divergent branches»:
// update раньше делал fetch --depth=1 и объявлял новый коммит корнем, после
// чего fast-forward был невозможен. syncSource обязан сначала добрать историю.
func TestSyncSourceUnshallowsShallowClone(t *testing.T) {
	tmp := t.TempDir()
	remote := filepath.Join(tmp, "remote.git")
	work := filepath.Join(tmp, "work")
	clone := filepath.Join(tmp, "clone")

	gitTest(t, tmp, "init", "--bare", "--initial-branch=master", remote)
	gitTest(t, tmp, "init", "--initial-branch=master", work)
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTest(t, work, "add", "README.md")
	gitTest(t, work, "commit", "-m", "one")
	gitTest(t, work, "remote", "add", "origin", remote)
	gitTest(t, work, "push", "-u", "origin", "master")

	gitTest(t, tmp, "clone", "--depth=1", "file://"+remote, clone)

	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTest(t, work, "add", "README.md")
	gitTest(t, work, "commit", "-m", "two")
	gitTest(t, work, "push", "origin", "master")
	want := gitTest(t, work, "rev-parse", "HEAD")

	if err := syncSource(updateOptions{Source: clone, Branch: "master"}, io.Discard); err != nil {
		t.Fatalf("syncSource: %v", err)
	}
	if got := gitTest(t, clone, "rev-parse", "HEAD"); got != want {
		t.Fatalf("clone HEAD = %s, ожидался %s", got, want)
	}
	if shallow := gitTest(t, clone, "rev-parse", "--is-shallow-repository"); shallow != "false" {
		t.Fatalf("клонированный репозиторий остался shallow: %s", shallow)
	}
}
