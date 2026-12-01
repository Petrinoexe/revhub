package fail2ban

import (
	"strings"
	"testing"
)

func TestConfigHasFiveAttemptsPerHourPermanent(t *testing.T) {
	cfg := Config(2222)
	for _, want := range []string{
		"maxretry = 5",
		"findtime = 1h",
		"bantime = -1",
		"port = 2222",
		"backend = systemd",
		"[sshd]",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("в jail нет %q:\n%s", want, cfg)
		}
	}
}

func TestConfigDefaultPort(t *testing.T) {
	if !strings.Contains(Config(0), "port = 22") {
		t.Error("без порта должен быть 22")
	}
}
