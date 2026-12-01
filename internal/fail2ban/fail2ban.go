// Package fail2ban — настройка SSH-джайла: 5 неудачных попыток за час и
// бессрочный бан по IP. Конфиг пишется в jail.d, чтобы не затирать чужие
// настройки fail2ban.
package fail2ban

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const jailPath = "/etc/fail2ban/jail.d/revhub.local"

// Config — то, что попадает в jail.local. Отдельная функция нужна тестам:
// конфиг не зависит от системы.
func Config(sshPort int) string {
	if sshPort <= 0 {
		sshPort = 22
	}
	return fmt.Sprintf(`# revhub: SSH-защита. Генерируется панелью.
[DEFAULT]
# 5 неудачных попыток за час → бан навсегда (fail2ban: -1 = бессрочно).
bantime = -1
findtime = 1h
maxretry = 5
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled = true
port = %d
backend = systemd
`, sshPort)
}

// Configure устанавливает и перезапускает jail. Пакет fail2ban должен быть
// установлен вызывающей стороной (install/repair), здесь только конфигурация.
func Configure(sshPort int, dry bool) (string, error) {
	if dry {
		return "будет записан " + jailPath + " и перезапущен fail2ban", nil
	}
	if _, err := exec.LookPath("fail2ban-client"); err != nil {
		return "", fmt.Errorf("fail2ban не установлен (нужен пакет fail2ban)")
	}
	if err := os.MkdirAll(filepath.Dir(jailPath), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(jailPath, []byte(Config(sshPort)), 0o644); err != nil {
		return "", err
	}
	if err := run("systemctl", "enable", "--now", "fail2ban"); err != nil {
		return "", err
	}
	// reload применяет новый jail без разрыва уже забаненных соединений.
	if err := run("fail2ban-client", "reload"); err != nil {
		if err := run("systemctl", "restart", "fail2ban"); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("SSH: maxretry=5, findtime=1h, bantime=навсегда (порт %d)", sshPort), nil
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
		}
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
	}
	return nil
}
