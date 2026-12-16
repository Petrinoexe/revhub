// Package presence reports recent activity, not an open session count.
package presence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"revhub/internal/model"
	"strconv"
	"strings"
	"time"
)

const window = 180
const maxRecords = 12000

// Sample crosses the root helper boundary. No raw log entries, destinations,
// peer keys, usernames or UUIDs are returned even to the calling process.
type Sample struct {
	Installed  map[string]int64 `json:"installed"`
	Handshakes map[string]int64 `json:"handshakes"`
	Complete   bool             `json:"complete"`
}
type Entry struct {
	Status string `json:"status"`
	Last   int64  `json:"last_seen,omitempty"`
}
type Report struct {
	Clients map[string]Entry `json:"clients"`
	Infra   map[string]Entry `json:"infra"`
	Window  int              `json:"window"`
}

func fingerprint(parts ...string) string {
	b, _ := json.Marshal(parts)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Collect is a fixed, read-only operation. No flags, state paths, interface
// names, log filters or executable paths come from the panel or request.
func Collect() Sample {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	query := func(bin string, args ...string) []byte {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.WaitDelay = time.Second
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
		out, err := cmd.Output()
		if err != nil {
			return nil
		}
		return out
	}
	wg := query("/usr/bin/wg", "show", "wg-infra", "latest-handshakes")
	cfg, err := os.ReadFile("/usr/local/etc/xray/config.json")
	var logs []byte
	if err == nil && query("/usr/bin/systemctl", "is-active", "xray.service") != nil {
		logs = query("/usr/bin/journalctl", "-b", "-q", "--no-pager", "-u", "xray.service", "--since=-180s", "-n", strconv.Itoa(maxRecords), "-o", "short-unix")
	}
	return observe(time.Now(), cfg, logs, wg)
}

func observe(now time.Time, config, logs, wg []byte) Sample {
	d := Sample{Handshakes: map[string]int64{}}
	for _, row := range strings.Split(string(wg), "\n") {
		fields := strings.Fields(row)
		if len(fields) != 2 {
			continue
		}
		t, e := strconv.ParseInt(fields[1], 10, 64)
		if e == nil && t >= 0 && t <= now.Unix() {
			d.Handshakes[fingerprint(fields[0])] = t
		}
	}
	var x struct {
		Inbounds []struct {
			Tag, Protocol string
			Settings      struct {
				Peers []struct {
					PublicKey  string
					AllowedIPs []string
				}
				Clients []struct{ ID, Email string }
			}
		}
	}
	if json.Unmarshal(config, &x) != nil || x.Inbounds == nil {
		return d
	}
	d.Installed = make(map[string]int64)
	type source struct{ tag, identity string }
	users := map[source]string{}
	peers := map[source]string{}
	for _, in := range x.Inbounds {
		switch in.Protocol {
		case "wireguard":
			for _, p := range in.Settings.Peers {
				for _, cidr := range p.AllowedIPs {
					ip, _, _ := strings.Cut(cidr, "/")
					key := fingerprint(in.Tag, cidr, p.PublicKey)
					peers[source{in.Tag, ip}] = key
					d.Installed[key] = 0
				}
			}
		case "vless":
			for _, u := range in.Settings.Clients {
				if u.Email == "" {
					continue
				}
				key := fingerprint(in.Tag, u.Email, u.ID)
				users[source{in.Tag, u.Email}] = key
				d.Installed[key] = 0
			}
		}
	}
	// Xray prints a VLESS email, but for userspace WireGuard it logs the
	// inner source IP. Both must match the installed inbound, not just an IP.
	for _, row := range strings.Split(string(logs), "\n") {
		stamp, _, ok := strings.Cut(row, ".")
		if !ok {
			continue
		}
		t, e := strconv.ParseInt(stamp, 10, 64)
		if e != nil || t < now.Unix()-window || t > now.Unix() {
			continue
		}
		left, right, ok := strings.Cut(row, " accepted ")
		if !ok {
			continue
		}
		_, src, ok := strings.Cut(left, " from ")
		if !ok {
			continue
		}
		_, route, ok := strings.Cut(right, " [")
		if !ok {
			continue
		}
		path, _, ok := strings.Cut(route, "]")
		if !ok {
			continue
		}
		// Inbound tags can contain spaces. Only a route separator ends the tag.
		tag := path
		for _, sep := range []string{" -> ", " >> ", " ==> "} {
			tag, _, _ = strings.Cut(tag, sep)
		}
		if tag == path {
			continue
		}
		var key string
		if _, email, found := strings.Cut(route, "] email: "); found {
			key = users[source{tag, strings.TrimSpace(email)}]
		} else {
			src = strings.TrimPrefix(strings.TrimPrefix(src, "tcp:"), "udp:")
			ip, _, err := net.SplitHostPort(src)
			if err != nil {
				continue
			}
			key = peers[source{tag, ip}]
		}
		if key != "" {
			d.Installed[key] = max(d.Installed[key], t)
			d.Complete = true
		}
	}
	// A silent/disabled access log or truncated window is not proof of absence.
	if bytes.Count(logs, []byte("\n")) >= maxRecords {
		d.Complete = false
	}
	return d
}

func Summarize(st model.State, node string, d Sample, now time.Time) Report {
	report := Report{Clients: map[string]Entry{}, Infra: map[string]Entry{}, Window: window}
	entry := func(t int64) Entry {
		if t > 0 && t <= now.Unix() && now.Unix()-t <= window {
			return Entry{"online", t}
		}
		return Entry{"offline", t}
	}
	ins := map[string]model.Inbound{}
	for _, in := range st.Inbounds {
		ins[in.ID] = in
	}
	for _, c := range st.Clients {
		result := Entry{Status: "unknown"}
		var last int64
		var local, missing, remote bool
		for _, id := range c.Inbounds {
			in, ok := ins[id]
			if !ok || !in.Enabled {
				continue
			}
			if in.NodeID != node {
				remote = true
				continue
			}
			local = true
			key := fingerprint(in.Tag, c.Email, c.UUID)
			if in.Kind == model.InboundWireGuard {
				p := c.WireGuard[id]
				key = fingerprint(in.Tag, p.Address, p.PublicKey)
			}
			t, ok := d.Installed[key]
			if !ok {
				missing = true
			}
			last = max(last, t)
		}
		switch {
		case !c.Enabled || c.Expired():
			result.Status = "disabled"
		case last > 0:
			result = entry(last)
		case missing && d.Installed != nil:
			result.Status = "pending"
		case local && !remote && d.Complete:
			result.Status = "offline"
		}
		report.Clients[c.ID] = result
	}
	for _, p := range st.InfraPeers {
		result := Entry{Status: "unknown"}
		if !p.Enabled || st.Infra == nil || !st.Infra.Enabled {
			result.Status = "disabled"
		} else if st.Infra.NodeID == node {
			if t, ok := d.Handshakes[fingerprint(p.PublicKey)]; ok {
				result = entry(t)
			}
		}
		report.Infra[p.ID] = result
	}
	return report
}
