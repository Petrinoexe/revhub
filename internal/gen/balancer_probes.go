package gen

import (
	"sort"

	"revhub/internal/model"
)

const BalancerProbePrefix = "revhub-probe:"

type BalancerProbe struct {
	TunnelID string
	Tag      string
	Port     int
}

func balancerProbeTunnelIDs(st model.State, nodeID string) []string {
	used := map[string]bool{}
	for _, b := range st.Balancers {
		if b.NodeID == nodeID && st.ActiveBalancer(b.ID) {
			for _, id := range b.PrimaryTunnelIDs {
				used[id] = true
			}
			used[b.FallbackTunnelID] = true
		}
	}
	ids := make([]string, 0, len(used))
	for id := range used {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// BalancerProbes is shared with the health controller. It describes only
// selected pools, once per physical tunnel, in stable ID order. Port exhaustion
// returns a partial list; XrayConfig fails rather than apply incomplete probes.
func BalancerProbes(st model.State, nodeID string) []BalancerProbe {
	ids := balancerProbeTunnelIDs(st, nodeID)
	ports := map[int]bool{62789: true}
	if st.Panel != nil && st.Panel.NodeID == nodeID {
		ports[st.Panel.Port()] = true
	}
	for _, in := range st.Inbounds {
		if in.NodeID == nodeID {
			ports[in.Port] = true
		}
	}
	for _, t := range st.Tunnels {
		if !t.Enabled {
			continue
		}
		if t.Kind == model.TunnelVLESS {
			if t.ToNode == nodeID {
				ports[t.ListenPortT] = true
			}
		} else if t.ListenerNode() == nodeID {
			ports[t.ListenPort] = true
		}
	}
	var probes []BalancerProbe
	port := 62790
	for _, id := range ids {
		for port <= 65535 && ports[port] {
			port++
		}
		if port > 65535 {
			break
		}
		probes = append(probes, BalancerProbe{TunnelID: id, Tag: BalancerProbePrefix + id, Port: port})
		port++
	}
	return probes
}

func balancerProbeInbound(probe BalancerProbe) map[string]any {
	return map[string]any{"tag": probe.Tag, "listen": "127.0.0.1", "port": probe.Port, "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": false}}
}
