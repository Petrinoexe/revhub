// Package sshx — минимальный SSH-клиент для установки и управления узлами.
//
// Единственная внешняя зависимость проекта (golang.org/x/crypto/ssh): свой
// SSH-стек — это месяцы работы и дыры. Всё остальное по-прежнему на stdlib.
package sshx

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type Target struct {
	Addr       string // host:port
	User       string
	Password   string
	KeyPEM     []byte
	Passphrase string
	HostKey    string // ожидаемый отпечаток base64(sha256(key)); пусто = TOFU
	Timeout    time.Duration
	Deadline   time.Time // крайний срок всей SSH-сессии
}

// HostKeyMismatch — сервер ответил другим ключом, чем мы записали при первой
// установке. Соединение обязано прерваться, а не «продолжить на свой риск».
type HostKeyMismatch struct {
	Want, Got string
}

func (e *HostKeyMismatch) Error() string {
	return fmt.Sprintf("ключ хоста не совпал: ожидали %s, получили %s", short(e.Want), short(e.Got))
}

type Client struct {
	c        *ssh.Client
	hostKey  string // фактический отпечаток (для TOFU-записи)
	Addr     string
	DialedAt time.Duration
}

// HostKey — отпечаток ключа сервера, который надо запомнить после установки.
func (c *Client) HostKey() string { return c.hostKey }

// Dial подключается по SSH. Порядок аутентификации: ключ, затем пароль.
func Dial(t Target) (*Client, error) {
	if t.Timeout == 0 {
		t.Timeout = 15 * time.Second
	}
	if t.User == "" {
		t.User = "root"
	}
	var auths []ssh.AuthMethod
	if len(t.KeyPEM) > 0 {
		var signer ssh.Signer
		var err error
		if t.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(t.KeyPEM, []byte(t.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(t.KeyPEM)
		}
		if err != nil {
			return nil, fmt.Errorf("приватный ключ: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if t.Password != "" {
		auths = append(auths, ssh.Password(t.Password))
	}
	if len(auths) == 0 {
		return nil, fmt.Errorf("нет ни ключа, ни пароля для %s", t.Addr)
	}

	var gotKey string
	cfg := &ssh.ClientConfig{
		User: t.User,
		Auth: auths,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			sum := sha256.Sum256(key.Marshal())
			gotKey = base64.StdEncoding.EncodeToString(sum[:])
			if t.HostKey != "" && t.HostKey != gotKey {
				return &HostKeyMismatch{Want: t.HostKey, Got: gotKey}
			}
			return nil
		},
	}
	start := time.Now()
	dialDeadline := start.Add(t.Timeout)
	if !t.Deadline.IsZero() && t.Deadline.Before(dialDeadline) {
		dialDeadline = t.Deadline
	}
	dialer := net.Dialer{Deadline: dialDeadline}
	socket, err := dialer.Dial("tcp", t.Addr)
	if err != nil {
		return nil, err
	}
	if err := socket.SetDeadline(dialDeadline); err != nil {
		socket.Close()
		return nil, err
	}
	conn, channels, reqs, err := ssh.NewClientConn(socket, t.Addr, cfg)
	if err != nil {
		socket.Close()
		// ssh.Dial заворачивает ошибку хендшейка: разворачиваем свой тип, чтобы
		// вызывающий код мог отличить подмену ключа от сетевой ошибки.
		var mism *HostKeyMismatch
		if errors.As(err, &mism) {
			return nil, mism
		}
		return nil, err
	}
	if err := socket.SetDeadline(t.Deadline); err != nil {
		socket.Close()
		return nil, err
	}
	c := ssh.NewClient(conn, channels, reqs)
	return &Client{c: c, hostKey: gotKey, Addr: t.Addr, DialedAt: time.Since(start)}, nil
}

func (c *Client) Close() error { return c.c.Close() }

// Run выполняет команду через sh -c и возвращает объединённый вывод.
// Ненулевой код возврата — ошибка с хвостом вывода: иначе на узле остаётся
// «exit status 1» без причины.
func (c *Client) Run(cmd string) (string, error) {
	sess, err := c.c.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	res := string(out)
	if err != nil {
		return res, fmt.Errorf("%s: %w: %s", firstLine(cmd), err, tail(res, 400))
	}
	return res, nil
}

// Upload кладёт файл через stdin SSH-сессии, без scp/sftp и без содержимого
// файла в exec-запросе: размер команды не зависит от размера файла.
func (c *Client) Upload(path string, data []byte, mode os.FileMode) error {
	dir := "."
	if i := strings.LastIndex(path, "/"); i >= 0 {
		dir = path[:i]
		if dir == "" {
			dir = "/"
		}
	}
	// A fresh private inode avoids following the destination symlink (including
	// a link substituted after the check) or exposing partial contents through
	// an existing permissive file. Rename only after the stream and chmod succeed.
	cmd := fmt.Sprintf(`set -eu
umask 077
dst=%s
dir=%s
parent="$dir"
while :; do
  if [ -L "$parent" ]; then printf 'upload parent is a symlink\n' >&2; exit 1; fi
  next=${parent%%/*}
  [ "$next" != "$parent" ] || next=.
  [ -n "$next" ] || next=/
  [ "$next" != "$parent" ] || break
  parent="$next"
done
mkdir -p -- "$dir"
if [ -L "$dst" ]; then printf 'upload destination is a symlink\n' >&2; exit 1; fi
tmp=$(mktemp -- "$dir/.revhub-upload.XXXXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$tmp"
size=$(wc -c < "$tmp")
if [ "$size" -ne %d ]; then printf 'incomplete upload\n' >&2; exit 1; fi
chmod %o -- "$tmp"
mv -fT -- "$tmp" "$dst"`, shellQuote(path), shellQuote(dir), len(data), mode.Perm())
	if len(cmd) >= 8<<10 {
		return fmt.Errorf("upload path produces an exec command of %d bytes (limit <8192)", len(cmd))
	}
	sess, err := c.c.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(data)
	out, err := sess.CombinedOutput(cmd)
	if err != nil {
		return fmt.Errorf("upload %s: %w: %s", path, err, tail(string(out), 400))
	}
	return nil
}

// UploadCommand — legacy helper для небольших команд и mock-тестов. Настоящий
// Upload передаёт содержимое через stdin, а не через этот base64 exec-запрос.
func UploadCommand(dir, path string, data []byte, mode os.FileMode) string {
	b64 := base64.StdEncoding.EncodeToString(data)
	var sb strings.Builder
	fmt.Fprintf(&sb, "mkdir -p %s && : > %s && ", shellQuote(dir), shellQuote(path))
	const chunk = 4000
	for i := 0; i < len(b64); i += chunk {
		end := i + chunk
		if end > len(b64) {
			end = len(b64)
		}
		fmt.Fprintf(&sb, "printf %%s %s | base64 -d >> %s && ", shellQuote(b64[i:end]), shellQuote(path))
	}
	fmt.Fprintf(&sb, "chmod %o %s", mode.Perm(), shellQuote(path))
	return sb.String()
}

// Exists проверяет наличие файла или бинаря.
func (c *Client) Exists(path string) bool {
	_, err := c.Run("test -e " + shellQuote(path))
	return err == nil
}

// ShellQuote экранирует один аргумент для POSIX shell удалённого узла.
func ShellQuote(s string) string { return shellQuote(s) }

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func short(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:8] + "…"
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
