package apply

import (
	"crypto/sha256"
	"encoding/json"
	"sort"

	"revhub/internal/gen"
	"revhub/internal/model"
)

// Configuration is a local, in-memory fingerprint of each node's desired
// artifacts. It contains no credentials and never probes or connects to nodes.
// Failed renders are absent so they cannot silently become successful no-ops.
type Configuration map[string][sha256.Size]byte

func Capture(st model.State) Configuration {
	out := Configuration{}
	for _, n := range st.Nodes {
		files, err := gen.Artifacts(st, n.ID)
		if err != nil {
			continue
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
		data, err := json.Marshal(files)
		if err == nil {
			out[n.ID] = sha256.Sum256(data)
		}
	}
	return out
}

// StartChanged compares saved configurations locally, before any helper or SSH
// invocation. New/changed nodes are applied; unchanged nodes are not contacted.
func (s *Service) StartChanged(reason string, before Configuration) Report {
	st := s.Store.Snapshot()
	after := Capture(st)
	var ids []string
	for _, n := range st.Nodes {
		old, hadOld := before[n.ID]
		next, hasNext := after[n.ID]
		if !hadOld || !hasNext || old != next {
			ids = append(ids, n.ID)
		}
	}
	return s.StartNodes(reason, ids...)
}

// StartNodes schedules an explicit set, including an empty no-op set. Only an
// intentional Start/ApplyNow request means all nodes; queued saves union scopes.
func (s *Service) StartNodes(reason string, nodeIDs ...string) Report {
	nodes := make(map[string]bool, len(nodeIDs))
	for _, id := range nodeIDs {
		nodes[id] = true
	}
	return s.start(reason, nodes)
}

// Caller holds mu. nil means an explicitly requested full apply and dominates
// narrower pending scopes; otherwise preserve every affected node, not only the
// last save's selection.
func (s *Service) queueLocked(reason string, nodes map[string]bool) {
	if !s.pending {
		s.pendingNodes = nodes
	} else if s.pendingNodes != nil {
		if nodes == nil {
			s.pendingNodes = nil
		} else {
			for id := range nodes {
				s.pendingNodes[id] = true
			}
		}
	}
	s.pending = true
	s.pendingReason = reason
}
