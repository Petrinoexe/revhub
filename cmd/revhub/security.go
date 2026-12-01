package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"revhub/internal/fail2ban"
	"revhub/internal/firewall"
	"revhub/internal/model"
)

// cmdSecurity применяет только сетевую защиту: UFW-порты и SSH-jail
// fail2ban. Конфиг Xray/WireGuard не трогает; используется меню и вручную.
func cmdSecurity(args []string) {
	fs := flag.NewFlagSet("security", flag.ExitOnError)
	statePath := fs.String("state", "/etc/revhub/state.json", "файл состояния")
	nodeID := fs.String("node", "node-1", "локальный узел")
	dry := fs.Bool("dry-run", false, "только показать")
	fs.Parse(args)

	if os.Geteuid() != 0 && !*dry {
		log.Fatal("security требует root: sudo revhub security")
	}
	b, err := os.ReadFile(*statePath)
	if err != nil {
		log.Fatalf("состояние: %v", err)
	}
	var st model.State
	if err := json.Unmarshal(b, &st); err != nil {
		log.Fatalf("состояние: %v", err)
	}
	st.Normalize()
	if *nodeID == "" && len(st.Nodes) > 0 {
		*nodeID = st.Nodes[0].ID
	}
	ufw, err := firewall.Configure(st, *nodeID, *dry)
	if err != nil {
		log.Fatalf("UFW: %v", err)
	}
	fmt.Println("UFW:", ufw)
	f2b, err := fail2ban.Configure(firewall.SSHPort(), *dry)
	if err != nil {
		log.Fatalf("fail2ban: %v", err)
	}
	fmt.Println("fail2ban:", f2b)
}
