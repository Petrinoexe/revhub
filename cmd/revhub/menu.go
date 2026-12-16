package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"revhub/internal/auth"
	"revhub/internal/certs"
	"revhub/internal/model"
	"revhub/internal/term"
)

const menuStatePath = "/etc/revhub/state.json"

// cmdMenu — интерактивный вход без аргументов, в духе 3x-ui: одно меню вместо
// запоминания subcommand'ов. Все действия остаются доступны и обычными
// командами для скриптов; меню ничего не меняет само по себе.
func cmdMenu(args []string) {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "revhub menu не принимает аргументов")
		os.Exit(2)
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		usage()
	}
	in := bufio.NewReader(os.Stdin)
	for {
		printMenuHeader()
		fmt.Print(`
  1) Статус и адреса
  2) Панель: адрес, порт, доступ
  3) Пароль администратора
  4) Сертификат панели
  5) Применить конфиг
  6) Repair (юнит xray, права, применение)
  7) WireGuard: интерфейсы и handshake
  8) DNS-зона
  9) Проверить состояние
 10) Обновление из репозитория
 11) Последние логи
 12) Перезапустить панель
 13) UFW и fail2ban (SSH)
 14) Сбросить логин и пароль администратора (случайные)
  0) Выход

выбор: `)
		choice := strings.TrimSpace(readMenuLine(in))
		switch choice {
		case "1":
			showMenuStatus()
			pause(in)
		case "2":
			menuPanel(in)
		case "3":
			c, err := auth.Load(menuStatePath)
			if err != nil {
				fmt.Println(err)
			} else {
				cmdPasswd([]string{"--state", menuStatePath, "--user", c.User})
				cmdRestart(nil)
			}
			pause(in)
		case "14":
			if confirm(in, "Сменить логин и пароль, завершить сеансы и перезапустить панель?") {
				if err := resetAdmin(menuStatePath, ""); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
			}
			pause(in)
		case "4":
			showMenuTLS()
			pause(in)
		case "5":
			if confirm(in, "Применить конфиг на этом узле?") {
				cmdApplyLocal(nil)
			}
			pause(in)
		case "6":
			if confirm(in, "Запустить repair? Он не сбрасывает state и клиентов.") {
				cmdRepair(nil)
			}
			pause(in)
		case "7":
			showMenuWG()
			pause(in)
		case "8":
			showMenuDNS()
			pause(in)
		case "9":
			cmdValidate(nil)
			pause(in)
		case "10":
			if confirm(in, "Обновить исходники, пересобрать бинарь и выполнить repair?") {
				if err := runUpdate(defaultUpdateOptions(), os.Stdout); err != nil {
					fmt.Fprintf(os.Stderr, "\nобновление не удалось: %v\n", err)
				}
			}
			pause(in)
		case "11":
			showMenuLogs()
			pause(in)
		case "12":
			if confirm(in, "Перезапустить панель? Активные VPN-сессии не рвутся.") {
				cmdRestart(nil)
			}
			pause(in)
		case "13":
			cmdSecurity(nil)
			pause(in)
		case "0", "q", "quit", "exit":
			return
		default:
			fmt.Println("нет такого пункта")
			pause(in)
		}
	}
}

func readMenuLine(in *bufio.Reader) string {
	s, _ := in.ReadString('\n')
	return strings.TrimRight(s, "\r\n")
}

func pause(in *bufio.Reader) {
	fmt.Print("\nEnter — в меню…")
	_, _ = in.ReadString('\n')
}

func confirm(in *bufio.Reader, q string) bool {
	fmt.Printf("%s [y/N]: ", q)
	a := strings.ToLower(strings.TrimSpace(readMenuLine(in)))
	return a == "y" || a == "yes" || a == "д" || a == "да"
}

func printMenuHeader() {
	fmt.Printf("revhub %s · %s\n", version, hostName())
	fmt.Println(strings.Repeat("─", 64))
}

func hostName() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "localhost"
	}
	return h
}

func showMenuStatus() {
	fmt.Println("Состояние сервисов:")
	for _, svc := range []string{"revhub", "xray", "dnsmasq"} {
		fmt.Printf("  %-9s %s\n", svc, serviceState(svc))
	}
	st, err := readMenuState()
	if err != nil {
		fmt.Printf("\nstate: %v\n", err)
		return
	}
	panel := ""
	if st.Panel != nil {
		panel = st.Panel.Addr()
	}
	fmt.Printf("\nПанель:   %s\n", orDash(panel))
	fmt.Printf("Версия:   %s\n", version)
	fmt.Printf("Узлов:    %d · инбаундов: %d · туннелей: %d · клиентов: %d\n",
		len(st.Nodes), len(st.Inbounds), len(st.Tunnels), len(st.Clients))
	fmt.Printf("Инфра:    %s\n", infraSummary(st))
	if len(st.Nodes) > 0 {
		fmt.Println("\nУзлы:")
		for _, n := range st.Nodes {
			fmt.Printf("  %-12s %-18s %s\n", n.ID, n.PublicAddr, n.Status)
		}
	}
}

func readMenuState() (model.State, error) {
	var st model.State
	b, err := os.ReadFile(menuStatePath)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, err
	}
	return st, nil
}

func infraSummary(st model.State) string {
	if st.Infra == nil || !st.Infra.Enabled {
		return "выключена"
	}
	return fmt.Sprintf("%s (%s), узел %s", st.Infra.Interface, st.Infra.Subnet, st.Infra.NodeID)
}

func serviceState(name string) string {
	out, err := exec.Command("systemctl", "is-active", name).Output()
	s := strings.TrimSpace(string(out))
	if err != nil && s == "" {
		return "не найден"
	}
	return s
}

func menuPanel(in *bufio.Reader) {
	printMenuHeader()
	fmt.Print(`
  1) Показать адрес и доступ
  2) Только localhost
  3) Адрес WireGuard (по тегу инбаунда)
  4) Наружу (Expose)
  5) Свой адрес/порт
  0) Назад

выбор: `)
	switch strings.TrimSpace(readMenuLine(in)) {
	case "1":
		cmdPanel([]string{"show"})
	case "2":
		cmdPanel([]string{"localhost"})
	case "3":
		fmt.Print("тег WireGuard-инбаунда (Enter — первый): ")
		tag := strings.TrimSpace(readMenuLine(in))
		args := []string{"wg"}
		if tag != "" {
			args = append(args, tag)
		}
		cmdPanel(args)
	case "4":
		if confirm(in, "Открыть панель наружу? Без TLS пароль пойдёт открытым текстом.") {
			cmdPanel([]string{"expose"})
		}
	case "5":
		fmt.Print("адрес (например 10.89.0.1:2096 или 0.0.0.0:2096): ")
		addr := strings.TrimSpace(readMenuLine(in))
		if addr != "" {
			cmdPanel([]string{"set", addr})
		}
	}
	pause(in)
}

func showMenuTLS() {
	fmt.Println("Сертификаты панели:")
	found := false
	for _, f := range []string{"/etc/revhub/tls/ip/fullchain.pem", "/etc/revhub/tls/fullchain.pem"} {
		if _, err := os.Stat(f); err != nil {
			continue
		}
		found = true
		info, err := certs.Describe(f)
		if err != nil {
			fmt.Printf("  %s: %v\n", f, err)
			continue
		}
		fmt.Printf("  %s\n    DNS: %v · IP: %v · до %s (%d дн.)\n",
			f, info.DNSNames, info.IPs, info.NotAfter.Format("2006-01-02"), info.DaysLeft)
	}
	if !found {
		fmt.Println("  сертификат не найден; панель может работать по HTTP или с cert_source=panel")
	}
	fmt.Println("\nПеревыпуск: revhub tls acme --domain <IP|домен> --email <mail>")
	fmt.Println("Для IP нужен TLS-ALPN на 443 (Xray на время проверки останавливается).")
}

func showMenuWG() {
	fmt.Println("WireGuard-интерфейсы:")
	out, err := exec.Command("wg", "show").CombinedOutput()
	if len(out) > 0 {
		fmt.Print(string(out))
	}
	if err != nil {
		fmt.Printf("wg show: %v\n", err)
	}
}

func showMenuDNS() {
	fmt.Printf("dnsmasq: %s\n", serviceState("dnsmasq"))
	for _, f := range []string{"/etc/dnsmasq.d/revhub.conf", "/etc/revhub/dns-hosts"} {
		if b, err := os.ReadFile(f); err == nil {
			fmt.Printf("\n--- %s ---\n%s", f, b)
		}
	}
}

func showMenuLogs() {
	cmd := exec.Command("journalctl", "-u", "revhub", "-u", "xray", "-n", "60", "--no-pager")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Printf("journalctl: %v\n", err)
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
