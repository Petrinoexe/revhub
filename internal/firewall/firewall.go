// Package firewall — небольшой модуль UFW: ставит политику по умолчанию,
// открывает только те порты, которые реально нужны панели и её клиентам, и
// включает firewall. Идемпотентен: повторный вызов не сбрасывает уже открытые
// правила и не трогает политику активного UFW.
package firewall

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"revhub/internal/gen"
	"revhub/internal/model"
)

// Ports — SSH, DNS, панель и все слушатели узла. Список нужен и UFW, и
// генератору отчёта; наружу не отдаём ничего лишнего.
func Ports(st model.State, nodeID string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(spec string) {
		if spec == "" || seen[spec] {
			return
		}
		seen[spec] = true
		out = append(out, spec)
	}
	add(fmt.Sprintf("%d/tcp", SSHPort()))
	add("53/udp")
	add("53/tcp")
	for _, p := range gen.NodePorts(st, nodeID) {
		add(p)
	}
	return out
}

// SSHPort — реальный порт sshd. Сначала спрашиваем sshd -T, затем разбираем
// sshd_config; без этого включение UFW на нестандартном порту отрезало бы SSH.
func SSHPort() int {
	if out, err := exec.Command("sshd", "-T").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && strings.EqualFold(fields[0], "port") {
				if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 && n <= 65535 {
					return n
				}
			}
		}
	}
	for _, f := range []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/99-revhub.conf"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) == 2 && strings.EqualFold(fields[0], "Port") {
				if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 && n <= 65535 {
					return n
				}
			}
		}
	}
	return 22
}

// Configure открывает порты и включает UFW, если он был выключен. Активный
// firewall не переводит default policy — чужие правила не ломаем.
func Configure(st model.State, nodeID string, dry bool) (string, error) {
	ports := Ports(st, nodeID)
	if dry {
		return "будет открыто: " + strings.Join(ports, ", "), nil
	}
	if _, err := exec.LookPath("ufw"); err != nil {
		return "", fmt.Errorf("ufw не установлен (нужен пакет ufw)")
	}
	active := ufwActive()
	if !active {
		if err := run("ufw", "--force", "default", "deny", "incoming"); err != nil {
			return "", err
		}
		if err := run("ufw", "--force", "default", "allow", "outgoing"); err != nil {
			return "", err
		}
	}
	for _, p := range ports {
		if err := run("ufw", "allow", p); err != nil {
			return "", fmt.Errorf("ufw allow %s: %w", p, err)
		}
	}
	if !active {
		if err := run("ufw", "--force", "enable"); err != nil {
			return "", fmt.Errorf("ufw enable: %w", err)
		}
	}
	state := "уже был включён"
	if !active {
		state = "включён"
	}
	return fmt.Sprintf("%s; открыто: %s", state, strings.Join(ports, ", ")), nil
}

func ufwActive() bool {
	out, err := exec.Command("ufw", "status").Output()
	return err == nil && strings.Contains(strings.ToLower(string(out)), "status: active")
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
