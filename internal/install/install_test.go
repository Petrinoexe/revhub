package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"revhub/internal/auth"
	"revhub/internal/certs"
	"revhub/internal/model"
)

// Полная установка в песочницу: системные команды не выполняются (DryRun),
// но файлы пишутся — по ним и проверяем.
func runSandbox(t *testing.T, mode string) (*Report, Options, string) {
	t.Helper()
	dir := t.TempDir()
	o := Defaults()
	o.Prefix = filepath.Join(dir, "usr-local")
	o.EtcDir = filepath.Join(dir, "etc-revhub")
	o.StateDir = filepath.Join(dir, "var-lib-revhub")
	o.Host = "203.0.113.5"
	o.Mode = mode
	o.DryRun = true
	o.NoStart = true
	o.NoApply = true
	o.SkipPkgs = true
	o.PanelOnly = false // тесты ниже проверяют стартовый инбаунд и ссылку клиента
	rep, err := Run(o)
	if err != nil {
		t.Fatalf("установка в песочницу: %v", err)
	}
	if info, err := os.Stat(filepath.Join(o.Prefix, "libexec", "revhub")); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("root-owned libexec не создан до запуска юнита: %v", err)
	}
	return rep, o, dir
}

func TestGeneratedPasswordWorksAfterReinstall(t *testing.T) {
	dir := t.TempDir()
	o := Defaults()
	o.Prefix, o.EtcDir, o.StateDir, o.UnitDir = filepath.Join(dir, "p"), filepath.Join(dir, "e"), filepath.Join(dir, "s"), filepath.Join(dir, "units")
	o.Host, o.Mode = "203.0.113.9", TLSIP
	o.DryRun, o.NoStart, o.NoApply, o.SkipPkgs, o.PrintPass = true, true, true, true, true
	first, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := auth.Load(filepath.Join(o.EtcDir, "state.json"))
	if err != nil || first.Password == "" || !credentials.Verify(o.AdminUser, first.Password) {
		t.Fatal("generated password does not authenticate")
	}
	// resetInstall deliberately does not delete files in DryRun; exercise the real reset in a sandbox.
	r := &runner{rep: &Report{}}
	if _, err := r.resetInstall(o); err != nil {
		t.Fatal(err)
	}
	second, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err = auth.Load(filepath.Join(o.EtcDir, "state.json"))
	if err != nil || second.Password == "" || !credentials.Verify(o.AdminUser, second.Password) {
		t.Fatal("new password does not authenticate")
	}
	if first.Password == second.Password || credentials.Verify(o.AdminUser, first.Password) {
		t.Fatal("old password remained valid")
	}
}

func TestInstallTLSIP(t *testing.T) {
	rep, o, _ := runSandbox(t, TLSIP)
	if rep.Pin == "" {
		t.Error("для режима ip должен быть пин сертификата")
	}
	if rep.ClientLink == "" || !strings.HasPrefix(rep.ClientLink, "vless://") {
		t.Errorf("ссылка клиента не собрана: %q", rep.ClientLink)
	}
	if !strings.Contains(rep.ClientLink, "security=tls") {
		t.Errorf("в ссылке нет security=tls: %s", rep.ClientLink)
	}
	if !strings.Contains(rep.ClientLink, "allowInsecure=1") {
		t.Errorf("для самоподписанного сертификата нужен allowInsecure: %s", rep.ClientLink)
	}
	if rep.SubURL == "" {
		t.Error("не собран URL подписки")
	}

	// состояние валидно и содержит tls-инбаунд с путями к сертификату
	raw, err := os.ReadFile(filepath.Join(o.EtcDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "cert_file") {
		t.Error("в состоянии нет cert_file")
	}
	st := model.State{}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if err := st.Validate(); err != nil {
		t.Fatalf("состояние из установщика невалидно: %v", err)
	}
	in := st.Inbounds[0]
	if in.Security != "tls" || !in.SelfSigned {
		t.Errorf("инбаунд: security=%q self_signed=%v", in.Security, in.SelfSigned)
	}
	if _, err := os.Stat(in.CertFile); err != nil {
		t.Errorf("сертификат не создан: %v", err)
	}
	if _, err := os.Stat(in.KeyFile); err != nil {
		t.Errorf("ключ не создан: %v", err)
	}

	// файл с паролем админа — 0600, и пароль не в состоянии
	pf := rep.PasswordFile
	info, err := os.Stat(pf)
	if err != nil {
		t.Fatalf("нет файла пароля: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("права файла пароля %v, ожидалось 0600", info.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(o.EtcDir, "credentials.json")); err != nil {
		t.Error("credentials.json не создан")
	}

	// юнит ссылается на реальные пути
	unit, err := os.ReadFile(filepath.Join(o.EtcDir, "revhub.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ExecStart=", "serve --state", "Restart=on-failure", "PrivateTmp=true"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("в юните нет %q", want)
		}
	}
	// артефакты отрендерены
	if rep.ArtifactsDir == "" {
		t.Fatal("артефакты не отрендерены")
	}
	if _, err := os.Stat(filepath.Join(rep.ArtifactsDir, "xray.json")); err != nil {
		t.Error("xray.json не отрендерен")
	}
}

func TestInstallReality(t *testing.T) {
	rep, o, _ := runSandbox(t, TLSReality)
	if rep.Pin != "" {
		t.Error("у reality нет сертификата и пина")
	}
	if !strings.Contains(rep.ClientLink, "security=reality") {
		t.Errorf("ссылка должна быть reality: %s", rep.ClientLink)
	}
	if !strings.Contains(rep.ClientLink, "pbk=") {
		t.Errorf("в reality-ссылке нет публичного ключа: %s", rep.ClientLink)
	}
	unit, _ := os.ReadFile(filepath.Join(o.EtcDir, "revhub.service"))
	if strings.Contains(string(unit), "--tls-cert") {
		t.Error("для reality панель не должна поднимать TLS: сертификата нет")
	}
}

// Самоподписанный сертификат на домене должен распознаваться по файлу, а не по
// флагу режима: иначе клиент получит ссылку без allowInsecure и не подключится.
func TestDomainSelfSignedDetected(t *testing.T) {
	src := t.TempDir()
	res, err := certs.SelfSigned(certs.Options{Hosts: []string{"vpn.example.com"},
		Prefix: filepath.Join(src, "vpn")})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	o := Defaults()
	o.Prefix, o.EtcDir, o.StateDir = filepath.Join(dir, "p"), filepath.Join(dir, "e"), filepath.Join(dir, "s")
	o.Host, o.Mode, o.Domain = "vpn.example.com", TLSDomain, "vpn.example.com"
	o.CertFile, o.KeyFile = res.CertFile, res.KeyFile
	o.DryRun, o.NoStart, o.NoApply, o.SkipPkgs = true, true, true, true
	o.PanelOnly = false
	rep, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.ClientLink, "allowInsecure=1") {
		t.Errorf("самоподписанный домен: нет allowInsecure в ссылке: %s", rep.ClientLink)
	}
	if rep.Pin != res.Pin {
		t.Errorf("пин %q не совпал с сертификатом %q", rep.Pin, res.Pin)
	}
}

func TestInstallIdempotent(t *testing.T) {
	dir := t.TempDir()
	o := Defaults()
	o.Prefix = filepath.Join(dir, "p")
	o.EtcDir = filepath.Join(dir, "e")
	o.StateDir = filepath.Join(dir, "s")
	o.Host = "198.51.100.1"
	o.Mode = TLSIP
	o.DryRun, o.NoStart, o.NoApply, o.SkipPkgs = true, true, true, true
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(filepath.Join(o.EtcDir, "state.json"))
	rep2, err := Run(o)
	if err != nil {
		t.Fatalf("повторная установка упала: %v", err)
	}
	second, _ := os.ReadFile(filepath.Join(o.EtcDir, "state.json"))
	if string(first) != string(second) {
		t.Error("повторная установка перетёрла состояние")
	}
	if rep2.PasswordFile != "(пароль уже был задан ранее)" {
		t.Errorf("пароль пересоздался: %q", rep2.PasswordFile)
	}
}

func TestInstallDomainNeedsCertOrACME(t *testing.T) {
	dir := t.TempDir()
	o := Defaults()
	o.Prefix, o.EtcDir, o.StateDir = filepath.Join(dir, "p"), filepath.Join(dir, "e"), filepath.Join(dir, "s")
	o.Host, o.Mode, o.Domain = "vpn.example.com", TLSDomain, ""
	o.DryRun, o.NoStart, o.NoApply, o.SkipPkgs = true, true, true, true
	if _, err := Run(o); err == nil {
		t.Fatal("без домена режим domain должен падать")
	}
	o.Domain, o.ACME = "vpn.example.com", "off"
	if _, err := Run(o); err == nil {
		t.Fatal("без --cert/--key и без acme режим domain должен падать")
	}
}

// Установка по умолчанию ставит пустую панель: только карточка хоста, все
// списки — пустые массивы (не null), ссылок клиента и подписки нет.
func TestInstallPanelOnlyEmpty(t *testing.T) {
	dir := t.TempDir()
	o := Defaults()
	o.Prefix, o.EtcDir, o.StateDir = filepath.Join(dir, "p"), filepath.Join(dir, "e"), filepath.Join(dir, "s")
	o.Host, o.Mode = "203.0.113.9", TLSIP
	o.DryRun, o.NoStart, o.NoApply, o.SkipPkgs = true, true, true, true
	rep, err := Run(o)
	if err != nil {
		t.Fatalf("установка: %v", err)
	}
	if rep.PanelURL == "" {
		t.Error("пустая панель: не собран URL панели")
	}
	if rep.ClientLink != "" || rep.SubURL != "" {
		t.Errorf("пустая панель не должна иметь клиента: link=%q sub=%q", rep.ClientLink, rep.SubURL)
	}
	raw, err := os.ReadFile(filepath.Join(o.EtcDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"inbounds": []`, `"tunnels": []`, `"clients": []`, `"routes": []`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("в state.json нет %s", want)
		}
	}
	st := model.State{}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Nodes) != 1 {
		t.Errorf("узлов %d, ожидался 1 (карточка этого хоста)", len(st.Nodes))
	}
	if err := st.Validate(); err != nil {
		t.Errorf("состояние невалидно: %v", err)
	}
	if !strings.Contains(st.Nodes[0].PublicAddr, "203.0.113.9") {
		t.Errorf("public_addr узла: %q", st.Nodes[0].PublicAddr)
	}
}

// Установщик не решает, где слушать панель: адрес задаётся потом в панели или
// через `revhub panel set`. Но адрес на все интерфейсы не должен валить
// установку — это осознанное «открыть наружу», значит expose=true.
func TestPanelConfigForInstall(t *testing.T) {
	if p := panelConfigForInstall("127.0.0.1:2096"); p.Expose {
		t.Error("петля не должна помечаться как открытая наружу")
	}
	for _, addr := range []string{"0.0.0.0:2096", ":2096"} {
		if p := panelConfigForInstall(addr); !p.Expose {
			t.Errorf("%s: адрес на все интерфейсы должен получить expose", addr)
		}
	}
	st := model.Demo()
	st.Panel = panelConfigForInstall("0.0.0.0:2096")
	st.Normalize()
	if err := st.Validate(); err != nil {
		t.Errorf("состояние с открытой панелью должно проходить валидацию: %v", err)
	}
}

func TestPanelURL(t *testing.T) {
	o := Defaults()
	if got := panelURL(o); got != "http://127.0.0.1:2096" {
		t.Errorf("URL панели = %q", got)
	}
	o.PanelAddr, o.PanelTLS = "0.0.0.0:2096", true
	if got := panelURL(o); got != "https://127.0.0.1:2096" {
		t.Errorf("URL панели = %q", got)
	}
}

// acme.sh мог встать в $HOME/.acme.sh другого пользователя: ищем и там, а не
// только в /root — иначе установка падает на «no such file or directory».
func TestAcmeScriptFindsHome(t *testing.T) {
	home := t.TempDir()
	sh := filepath.Join(home, ".acme.sh", "acme.sh")
	if err := os.MkdirAll(filepath.Dir(sh), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sh, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	if got := acmeScript(""); got != sh {
		t.Errorf("acmeScript() = %q, ожидал %q", got, sh)
	}
}

// В dry-run ничего не устанавливаем и не ходим в сеть, но путь возвращаем —
// чтобы отчёт установки оставался читаемым.
func TestEnsureACMEDryRunNoNetwork(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // гарантируем, что acme.sh не найдётся
	r := &runner{dry: true, rep: &Report{}}
	sh, err := r.ensureACME(Options{EtcDir: t.TempDir(), UnitDir: t.TempDir()})
	if err != nil {
		t.Fatalf("dry-run не должен падать: %v", err)
	}
	if sh == "" {
		t.Error("dry-run должен вернуть путь к acme.sh по умолчанию")
	}
}

// Заглушка, HTML-ошибка или обрезанный файл не должны считаться acme.sh.
func TestValidACME(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.sh")
	body := "#!/usr/bin/env sh\n# LE_WORKING_DIR acme.sh\n" + strings.Repeat("# pad\n", 5000)
	if err := os.WriteFile(good, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if !validACME(good) {
		t.Error("настоящий acme.sh не распознан")
	}
	small := filepath.Join(dir, "small.sh")
	os.WriteFile(small, []byte("#!/bin/sh\nLE_WORKING_DIR acme.sh\n"), 0o644)
	if validACME(small) {
		t.Error("обрезанный файл принят за acme.sh")
	}
	html := filepath.Join(dir, "err.html")
	os.WriteFile(html, []byte("<html>"+strings.Repeat("x", 30000)+"</html>"), 0o644)
	if validACME(html) {
		t.Error("HTML принят за acme.sh")
	}
	if validACME(filepath.Join(dir, "nope")) {
		t.Error("несуществующий файл принят за acme.sh")
	}
}

// Продление должно жить в своих юнитах: у acme.sh свой cron, а нам нужен
// предсказуемый путь и корректный LE_WORKING_DIR.
func TestAcmeTimerRendered(t *testing.T) {
	dir := t.TempDir()
	unitDir := t.TempDir()
	o := Options{EtcDir: dir, UnitDir: unitDir, Prefix: filepath.Join(dir, "prefix")}
	sh := filepath.Join(dir, "acme", "acme.sh")
	r := &runner{dry: true, rep: &Report{}}
	if err := r.writeAcmeTimer(o, sh); err != nil {
		t.Fatalf("таймер: %v", err)
	}
	// в dry-run «install» не выполняется: файлы остаются в <EtcDir>/acme
	svc, err := os.ReadFile(filepath.Join(dir, "acme", "revhub-acme-renew.service"))
	if err != nil {
		t.Fatalf("нет service: %v", err)
	}
	if !strings.Contains(string(svc), "LE_WORKING_DIR="+filepath.Join(dir, "acme")) {
		t.Errorf("в service нет LE_WORKING_DIR: %s", svc)
	}
	execPath := filepath.Join(o.Prefix, "libexec", "revhub", "acme.sh")
	if !strings.Contains(string(svc), "ExecStart="+execPath+" --cron") {
		t.Errorf("root-таймер исполняет скрипт не из root-owned libexec: %s", svc)
	}
	tm, err := os.ReadFile(filepath.Join(dir, "acme", "revhub-acme-renew.timer"))
	if err != nil {
		t.Fatalf("нет timer: %v", err)
	}
	if !strings.Contains(string(tm), "OnCalendar=") || !strings.Contains(string(tm), "Persistent=true") {
		t.Errorf("таймер неполный: %s", tm)
	}
}

// Реальная загрузка acme.sh: по умолчанию пропускается, включается
// REVHUB_NET_TESTS=1 (нужна сеть).
func TestEnsureACMEDownloads(t *testing.T) {
	if os.Getenv("REVHUB_NET_TESTS") == "" {
		t.Skip("нужна сеть: REVHUB_NET_TESTS=1 go test ./internal/install/ -run Downloads")
	}
	dir := t.TempDir()
	o := Options{EtcDir: dir, UnitDir: filepath.Join(dir, "units")}
	r := &runner{rep: &Report{}}
	sh, err := r.ensureACME(o)
	if err != nil {
		t.Fatalf("скачивание acme.sh: %v", err)
	}
	if !validACME(sh) {
		t.Errorf("скачанное не похоже на acme.sh: %s", sh)
	}
	if st, err := os.Stat(sh); err != nil || st.Size() < 100000 {
		t.Errorf("acme.sh подозрительно мал: %v", err)
	}
	for _, f := range []string{"revhub-acme-renew.service", "revhub-acme-renew.timer"} {
		if _, err := os.Stat(filepath.Join(dir, "acme", f)); err != nil {
			t.Errorf("нет %s: %v", f, err)
		}
	}
}

// acme.sh не создаёт каталог назначения: installCert обязан сделать это сам.
func TestInstallCertCreatesDir(t *testing.T) {
	dir := t.TempDir()
	r := &runner{dry: true, rep: &Report{}}
	certDir := filepath.Join(dir, "tls", "ip") // ещё не существует
	o := Options{EtcDir: dir, PanelUser: "revhub"}
	if err := r.installCert(o, "/bin/true", "203.0.113.7", certDir); err != nil {
		t.Fatalf("installCert: %v", err)
	}
	if st, err := os.Stat(certDir); err != nil || !st.IsDir() {
		t.Errorf("каталог не создан: %v", err)
	}
}

// Полный путь выпуска на IP с подставным acme.sh: проверяем аргументы, права на
// ключ и то, что ненулевой код возврата из --installcert не валит установку.
func TestAcmeIPWithStub(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "acme.log")
	sh := filepath.Join(dir, "acme", "acme.sh")
	if err := os.MkdirAll(filepath.Dir(sh), 0o755); err != nil {
		t.Fatal(err)
	}
	stub := `#!/bin/sh
printf '%s %s\n' "$LE_WORKING_DIR" "$*" >> "` + logPath + `"
case " $* " in
  *" --install-cert "*)
    fc=""; kf=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --fullchain-file) fc="$2"; shift 2 ;;
        --key-file) kf="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    [ -n "$fc" ] && printf 'CERT\n' > "$fc"
    [ -n "$kf" ] && printf 'KEY\n' > "$kf"
    exit 1
    ;;
esac
exit 0
`
	if err := os.WriteFile(sh, []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	o := Defaults()
	o.EtcDir, o.UnitDir = dir, filepath.Join(dir, "units")
	o.ACMEHTTPPort = 8089
	o.Email = "admin@example.com"
	r := &runner{rep: &Report{}}
	if err := r.acmeIP(o, "203.0.113.7"); err != nil {
		t.Fatalf("acmeIP: %v", err)
	}
	certDir := filepath.Join(dir, "tls", "ip")
	for _, f := range []string{"fullchain.pem", "key.pem"} {
		if st, err := os.Stat(filepath.Join(certDir, f)); err != nil || st.Size() == 0 {
			t.Errorf("%s не создан: %v", f, err)
		}
	}
	if st, err := os.Stat(filepath.Join(certDir, "key.pem")); err == nil && st.Mode().Perm() != 0o600 {
		t.Errorf("права ключа %v, ожидалось 0600", st.Mode().Perm())
	}
	log, _ := os.ReadFile(logPath)
	txt := string(log)
	for _, want := range []string{"--certificate-profile shortlived", "--install-cert", "--days 6", "--register-account", filepath.Join(dir, "acme")} {
		if !strings.Contains(txt, want) {
			t.Errorf("в вызовах acme.sh нет %q:\n%s", want, txt)
		}
	}
}

// acme.sh завершает --issue с кодом 2 (RENEW_SKIP), когда сертификат ещё жив.
// Это не провал: установка должна разложить файлы и идти дальше.
func TestAcmeIPSkipExit(t *testing.T) {
	dir := t.TempDir()
	sh := filepath.Join(dir, "acme", "acme.sh")
	if err := os.MkdirAll(filepath.Dir(sh), 0o755); err != nil {
		t.Fatal(err)
	}
	stub := `#!/bin/sh
case " $* " in
  *" --issue "*)
    # как настоящий acme.sh: файлы уже есть, обновление не нужно
    mkdir -p "$(dirname "$0")/203.0.113.7_ecc"
    printf 'CERT\n' > "$(dirname "$0")/203.0.113.7_ecc/fullchain.cer"
    printf 'KEY\n'  > "$(dirname "$0")/203.0.113.7_ecc/203.0.113.7.key"
    exit 2
    ;;
  *" --install-cert "*)
    fc=""; kf=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --fullchain-file) fc="$2"; shift 2 ;;
        --key-file) kf="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    [ -n "$fc" ] && printf 'CERT\n' > "$fc"
    [ -n "$kf" ] && printf 'KEY\n' > "$kf"
    exit 0
    ;;
esac
exit 0
`
	if err := os.WriteFile(sh, []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	o := Defaults()
	o.EtcDir, o.UnitDir = dir, filepath.Join(dir, "units")
	o.ACMEHTTPPort = 8088
	r := &runner{rep: &Report{}}
	if err := r.acmeIP(o, "203.0.113.7"); err != nil {
		t.Fatalf("код 2 от --issue не должен валить установку: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls", "ip", "fullchain.pem")); err != nil {
		t.Errorf("сертификат не разложен: %v", err)
	}
	got := false
	for _, st := range r.rep.Steps {
		if strings.Contains(st.Detail, "пропустил обновление") {
			got = true
		}
	}
	if !got {
		t.Error("в отчёте нет примечания про пропущенное обновление")
	}
}

func TestAcmeSkipExitCodes(t *testing.T) {
	err2 := runCmd("sh", "-c", "exit 2")
	if !acmeSkipExit(err2) {
		t.Error("код 2 должен считаться RENEW_SKIP")
	}
	if acmeSkipExit(runCmd("sh", "-c", "exit 1")) {
		t.Error("код 1 не должен считаться RENEW_SKIP")
	}
	if acmeSkipExit(nil) {
		t.Error("nil не ошибка и не skip")
	}
}

// Сервис панели не должен работать от root, а ReadWritePaths обязан указывать
// каталоги: с путём к state.json панель не может создать временный файл рядом
// (ProtectSystem=full делал /etc read-only) — это и был баг с созданием узла.
func TestUnitRunsAsPanelUser(t *testing.T) {
	o := Defaults()
	o.EtcDir, o.StateDir, o.Prefix = "/etc/revhub", "/var/lib/revhub", "/usr/local"
	o.PanelAddr, o.Mode, o.PanelTLS = "0.0.0.0:2096", TLSIP, true
	u := revhubUnit(o, "")

	for _, want := range []string{
		"User=revhub", "Group=revhub", "UMask=0027",
		"ProtectSystem=full", "StateDirectoryMode=0750",
		"ReadWritePaths=/etc/revhub /var/lib/revhub /usr/local/etc/xray /usr/local/libexec/revhub /etc/wireguard /etc/dnsmasq.d /etc/sysctl.d /etc/systemd/system -/run/sudo",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("в юните нет %q", want)
		}
	}
	for _, bad := range []string{"User=root", "ReadWritePaths=/etc/revhub/state.json", "ProtectSystem=strict"} {
		if strings.Contains(u, bad) {
			t.Errorf("в юните осталось %q", bad)
		}
	}
}

// Ядро может быть в PATH, а юнита не быть: тогда `systemctl restart xray`
// падает с «Unit xray.service not found» и установка обрывается.
func TestEnsureXrayUnitInstallsWhenMissing(t *testing.T) {
	dir := t.TempDir()
	units := filepath.Join(dir, "units")
	o := Options{EtcDir: dir, UnitDir: units, Prefix: filepath.Join(dir, "prefix")}
	if err := os.MkdirAll(units, 0o755); err != nil {
		t.Fatal(err)
	}
	r := &runner{rep: &Report{}}
	note, err := r.ensureXrayUnit(o, "/usr/local/bin/xray")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(note, "установлен") {
		t.Errorf("отчёт: %q", note)
	}
	b, err := os.ReadFile(filepath.Join(units, "xray.service"))
	if err != nil {
		t.Fatalf("юнит не установлен: %v", err)
	}
	if !strings.Contains(string(b), "/usr/local/etc/xray/config.json") {
		t.Errorf("юнит не читает наш конфиг:\n%s", b)
	}
}

// Чужой юнит (3x-ui и подобные) читает другой конфиг: его нельзя оставлять —
// панель применит файл, а ядро поднимется со старым. Копию сохраняем.
func TestEnsureXrayUnitReplacesForeignUnitWithBackup(t *testing.T) {
	dir := t.TempDir()
	units := filepath.Join(dir, "units")
	if err := os.MkdirAll(units, 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := "[Service]\nExecStart=/usr/local/x-ui/bin/xray run -config /usr/local/x-ui/bin/config.json\n"
	if err := os.WriteFile(filepath.Join(units, "xray.service"), []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	o := Options{EtcDir: dir, UnitDir: units}
	r := &runner{rep: &Report{}}
	note, err := r.ensureXrayUnit(o, "/usr/local/bin/xray")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(note, "заменён") || !strings.Contains(note, "revhub-backup") {
		t.Errorf("отчёт: %q", note)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "xray.service.revhub-backup")); err != nil || string(b) != foreign {
		t.Fatalf("бэкап чужого юнита не сохранён: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(units, "xray.service")); !strings.Contains(string(b), "/usr/local/etc/xray/config.json") {
		t.Errorf("новый юнит не установлен:\n%s", b)
	}
}

// Полный прогон установки: юнита не было, ядро в PATH — установка обязана сама
// поставить xray.service, применить конфиг и перезапустить ядро, а не упасть.
func TestInstallAppliesConfigWithFreshUnit(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("тест для непривилегированного прогона: root идёт другим путём")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "fakebin")
	if err := os.MkdirAll(fake, 0o755); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(dir, "calls.log")
	script := func(body string) {
		p := filepath.Join(fake, "systemctl")
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho \"systemctl $*\" >> "+calls+"\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script(`case "$*" in
  "cat xray.service") echo "No files found for xray.service."; exit 1;;
  "is-active --quiet xray") exit 0;;
  "is-active xray") echo active; exit 0;;
esac
exit 0`)
	if err := os.WriteFile(filepath.Join(fake, "xray"), []byte("#!/bin/sh\necho 'Configuration OK.'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fake+":"+os.Getenv("PATH"))
	t.Setenv("XRAY_CONFIG", filepath.Join(dir, "etc/xray/config.json"))

	units := filepath.Join(dir, "units")
	o := Defaults()
	o.Prefix = filepath.Join(dir, "usr/local")
	o.EtcDir = filepath.Join(dir, "etc/revhub")
	o.StateDir = filepath.Join(dir, "var/lib/revhub")
	o.UnitDir = units
	o.Mode = TLSNone
	o.Host = "203.0.113.10"
	o.PanelOnly = true
	o.SkipPkgs = true
	o.PanelUser = "revhub"

	rep, err := Run(o)
	if err != nil {
		var steps []string
		for _, s := range rep.Steps {
			steps = append(steps, s.Name+": "+s.Detail+" "+s.Err)
		}
		t.Fatalf("установка упала: %v\n%s", err, strings.Join(steps, "\n"))
	}
	if b, err := os.ReadFile(filepath.Join(units, "xray.service")); err != nil {
		t.Fatalf("xray.service не установлен: %v", err)
	} else if !strings.Contains(string(b), "/usr/local/etc/xray/config.json") {
		t.Errorf("юнит не читает наш конфиг:\n%s", b)
	}
	log, _ := os.ReadFile(calls)
	if !strings.Contains(string(log), "systemctl restart xray") {
		t.Errorf("ядро не перезапускалось:\n%s", log)
	}
}

// Каталог артефактов, созданный установщиком от root, должен достаться панели:
// иначе первое же сохранение падает с «mkdir .../.render-*: permission denied».
func TestChownTreeCoversDirParentAndFiles(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "out", "node-1")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"xray.json", "apply.sh"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	touched := map[string]bool{}
	chownTree(dir, 1234, 1234, func(p string, _, _ int) error {
		touched[p] = true
		return nil
	})
	for _, want := range []string{
		filepath.Join(root, "out"),
		dir,
		filepath.Join(dir, "xray.json"),
		filepath.Join(dir, "apply.sh"),
	} {
		if !touched[want] {
			t.Errorf("не передан панели: %s", want)
		}
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o750 {
		t.Errorf("права каталога: %v", st.Mode().Perm())
	}
}

// Repair (после обновления) в dry-run показывает план и не трогает состояние
// и сертификаты — их не должно касаться и в реальном прогоне.
func TestRepairDryRunKeepsState(t *testing.T) {
	dir := t.TempDir()
	etc := filepath.Join(dir, "etc/revhub")
	if err := os.MkdirAll(etc, 0o750); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(etc, "state.json")
	body := `{"version":1,"nodes":[{"id":"node-1","name":"Хаб","public_addr":"203.0.113.10:443"}],"inbounds":[],"tunnels":[],"routes":[],"clients":[]}`
	if err := os.WriteFile(statePath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	units := filepath.Join(dir, "units")
	if err := os.MkdirAll(units, 0o755); err != nil {
		t.Fatal(err)
	}
	o := Defaults()
	o.Prefix = filepath.Join(dir, "usr/local")
	o.EtcDir = etc
	o.StateDir = filepath.Join(dir, "var/lib/revhub")
	o.UnitDir = units
	o.DryRun = true

	rep, err := Repair(o, statePath)
	if err != nil {
		t.Fatalf("repair dry-run: %v", err)
	}
	if rep.NodeID != "node-1" {
		t.Errorf("узел = %q", rep.NodeID)
	}
	names := map[string]bool{}
	for _, s := range rep.Steps {
		names[s.Name] = true
		if s.Err != "" {
			t.Errorf("шаг %s упал: %s", s.Name, s.Err)
		}
	}
	for _, want := range []string{"юнит xray", "применение конфига панелью", "артефакты узла", "применение конфига"} {
		if !names[want] {
			t.Errorf("нет шага %q", want)
		}
	}
	if b, err := os.ReadFile(statePath); err != nil || string(b) != body {
		t.Errorf("состояние изменилось: %v", err)
	}
	if _, err := os.Stat(filepath.Join(etc, "credentials.json")); err == nil {
		t.Error("repair не должен создавать учётные данные")
	}
}

func TestRenderPrivateArtifacts(t *testing.T) {
	dir, err := renderPrivateArtifacts(model.Demo(), "hub")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("права приватного рендера = %o", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "apply.sh")); err != nil {
		t.Fatalf("apply.sh не отрендерен: %v", err)
	}
}

// В sudoers остаются только применение конфига и рестарт самой панели,
// а не любая подкоманда CLI от root.
func TestApplySudoersBodyRestrictsCommands(t *testing.T) {
	body := applySudoersBody("revhub", "/usr/local/bin/revhub")
	var rule string
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "revhub ALL=") {
			rule = line
		}
	}
	want := "revhub ALL=(root) NOPASSWD: /usr/local/bin/revhub apply-local *, /usr/local/bin/revhub restart, /usr/local/bin/revhub web-update-start"
	if rule != want {
		t.Fatalf("правило: %q", rule)
	}
}

func TestEnsureReadWritePathsDoesNotDuplicateFirstPath(t *testing.T) {
	got, changed := ensureReadWritePaths("ReadWritePaths=/usr/local/etc/xray")
	if !changed {
		t.Fatal("миграция должна дописать остальные каталоги")
	}
	if n := strings.Count(got, "/usr/local/etc/xray"); n != 1 {
		t.Fatalf("первый путь продублирован %d раза: %s", n, got)
	}
	again, changed := ensureReadWritePaths(got)
	if changed || again != got {
		t.Fatalf("повторная миграция не идемпотентна: %q → %q", got, again)
	}
}

// Repair обновляет юнит старой установки: strict → full, доступ к xray/wireguard.
func TestUpgradePanelUnitOldInstall(t *testing.T) {
	p := filepath.Join(t.TempDir(), "revhub.service")
	old := `[Service]
ExecStart=/usr/local/bin/revhub serve --addr 0.0.0.0:65423
ProtectSystem=strict
ReadWritePaths=/etc/revhub /var/lib/revhub
AmbientCapabilities=CAP_NET_BIND_SERVICE
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
`
	if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err := upgradePanelUnit(p)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	got, _ := os.ReadFile(p)
	for _, want := range []string{
		"ProtectSystem=full",
		"ReadWritePaths=/etc/revhub /var/lib/revhub /usr/local/etc/xray /usr/local/libexec/revhub /etc/wireguard /etc/dnsmasq.d /etc/sysctl.d /etc/systemd/system -/run/sudo",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
		"ExecStart=/usr/local/bin/revhub serve",
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("нет %q:\n%s", want, got)
		}
	}
	// Адрес переехал в state.json (panel.listen): флаг из старого юнита убран,
	// иначе установленная панель не смогла бы его менять.
	if strings.Contains(string(got), "--addr") {
		t.Errorf("старый --addr остался в юните:\n%s", got)
	}
	// повторный прогон ничего не меняет
	if changed, err := upgradePanelUnit(p); err != nil || changed {
		t.Errorf("повтор: changed=%v err=%v", changed, err)
	}
}

// Свой юнит уже стоит — не трогаем и не плодим бэкапы.
func TestEnsureXrayUnitKeepsOwnUnit(t *testing.T) {
	dir := t.TempDir()
	units := filepath.Join(dir, "units")
	if err := os.MkdirAll(units, 0o755); err != nil {
		t.Fatal(err)
	}
	own := "[Service]\nExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json\n"
	if err := os.WriteFile(filepath.Join(units, "xray.service"), []byte(own), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &runner{rep: &Report{}}
	note, err := r.ensureXrayUnit(Options{EtcDir: dir, UnitDir: units}, "/usr/local/bin/xray")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(note, "уже читает") {
		t.Errorf("отчёт: %q", note)
	}
	if _, err := os.Stat(filepath.Join(dir, "xray.service.revhub-backup")); err == nil {
		t.Error("бэкап не должен создаваться для своего юнита")
	}
}

// Юнит не должен запрещать sudo: именно им панель применяет конфиг ядра.
func TestUnitAllowsSudoForApply(t *testing.T) {
	o := Defaults()
	o.PanelAddr, o.Mode, o.PanelTLS = "0.0.0.0:2096", TLSIP, true
	u := revhubUnit(o, "")
	for _, bad := range []string{"NoNewPrivileges=true", "CapabilityBoundingSet="} {
		if strings.Contains(u, bad) {
			t.Errorf("в юните осталось %q: sudo не сможет применить конфиг", bad)
		}
	}
}

// Правило sudoers ровно на одну команду, в dry-run — без записи в /etc.
func TestGrantApplyLocalRule(t *testing.T) {
	r := &runner{dry: true, rep: &Report{}}
	got, err := r.grantApplyLocal(Options{Prefix: "/usr/local", PanelUser: "revhub"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/etc/sudoers.d/revhub", "revhub", "/usr/local/bin/revhub"} {
		if !strings.Contains(got, want) {
			t.Errorf("в отчёте нет %q: %s", want, got)
		}
	}
	// root-панели правило не нужно
	if s, _ := r.grantApplyLocal(Options{PanelUser: "root"}); !strings.Contains(s, "не нужно") {
		t.Errorf("для root правило не должно ставиться: %s", s)
	}
}

// В dry-run пользователя не создаём, но отчёт должен быть внятным.
func TestEnsurePanelUserDry(t *testing.T) {
	r := &runner{dry: true, rep: &Report{}}
	got, err := r.ensurePanelUser(Options{PanelUser: "revhub", StateDir: "/var/lib/revhub"})
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if !strings.Contains(got, "revhub") {
		t.Errorf("отчёт: %q", got)
	}
}

// Без root владельцев не меняем: шаг пропускается, а не падает.
func TestGrantPanelAccessNotRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("тест для непривилегированного запуска")
	}
	r := &runner{rep: &Report{}}
	_, err := r.grantPanelAccess(Options{EtcDir: t.TempDir(), StateDir: t.TempDir(), PanelUser: "revhub"})
	if err != errSkip {
		t.Errorf("ожидался пропуск шага, получено %v", err)
	}
}

// Продление сертификата идёт от root: reloadcmd должен вернуть права группе,
// иначе панель перестанет читать обновлённый ключ.
func TestAcmeReloadCmdFixesPerms(t *testing.T) {
	cmd := acmeReloadCmd(Options{EtcDir: "/etc/revhub", PanelUser: "revhub"})
	for _, want := range []string{"chgrp -R revhub /etc/revhub/tls", "chmod 0640 /etc/revhub/tls/key.pem", "systemctl try-restart revhub"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("в reloadcmd нет %q: %s", want, cmd)
		}
	}
}

// Без пользователя (не-root прогон) юнит не должен содержать пустых User=/Group=
func TestReinstallBackupFailureStopsBeforeReset(t *testing.T) {
	dir := t.TempDir()
	o := Defaults()
	o.EtcDir, o.StateDir, o.Prefix, o.UnitDir = filepath.Join(dir, "etc"), filepath.Join(dir, "state"), filepath.Join(dir, "usr"), filepath.Join(dir, "units")
	o.Host, o.Mode, o.Reinstall = "203.0.113.5", TLSIP, true
	o.NoStart, o.NoApply, o.SkipPkgs = true, true, true
	if err := os.MkdirAll(filepath.Join(o.EtcDir, "credentials.json"), 0700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(o.EtcDir, "state.json")
	if err := os.WriteFile(state, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "бэкап") {
		t.Fatalf("expected backup error, got %v", err)
	}
	got, err := os.ReadFile(state)
	if err != nil || string(got) != "original" {
		t.Fatalf("original state changed: %q %v", got, err)
	}
}

func TestReinstallBacksUpOldBinaryAndUnit(t *testing.T) {
	dir := t.TempDir()
	o := Defaults()
	o.EtcDir, o.StateDir, o.Prefix, o.UnitDir = filepath.Join(dir, "etc"), filepath.Join(dir, "state"), filepath.Join(dir, "usr"), filepath.Join(dir, "units")
	for _, p := range []string{o.EtcDir, filepath.Join(o.Prefix, "bin"), o.UnitDir} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for p, content := range map[string]string{filepath.Join(o.EtcDir, "state.json"): "state", filepath.Join(o.Prefix, "bin", "revhub"): "oldbinary", filepath.Join(o.UnitDir, "revhub.service"): "oldunit"} {
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := &runner{rep: &Report{}}
	if _, err := r.resetInstall(o); err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(filepath.Join(o.EtcDir, "backup-*"))
	if len(matches) != 1 {
		t.Fatalf("backups: %v", matches)
	}
	for _, f := range []string{"revhub", "revhub.service", "state.json"} {
		if _, err := os.Stat(filepath.Join(matches[0], f)); err != nil {
			t.Errorf("missing %s: %v", f, err)
		}
	}
}

func TestUnitWithoutPanelUser(t *testing.T) {
	o := Defaults()
	o.EtcDir, o.StateDir = "/etc/revhub", "/var/lib/revhub"
	o.PanelUser = ""
	u := revhubUnit(o, "")
	if strings.Contains(u, "User=") || strings.Contains(u, "Group=") {
		t.Errorf("в юните пустой User=/Group=:\n%s", u)
	}
	if !strings.Contains(u, "ExecStart=") {
		t.Error("юнит без ExecStart")
	}
}
