package apply

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"revhub/internal/model"
)

var ErrBusy = errors.New("apply busy; retry after current operation")

// RemoteRouting is optional: never degrade a failover to heavy Deploy/bootstrap.
type RemoteRouting interface {
	DeployRouting(nodeID string) (string, error)
}

// ApplyRouting applies exactly one entry's rules/service probes. It shares the
// normal apply reservation; controllers may retry ErrBusy without losing saves.
func (s *Service) ApplyRouting(nodeID string) (NodeResult, error) {
	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		return NodeResult{}, ErrBusy
	}
	s.busy = true
	s.last = Report{Running: true, Reason: "routing", StartedAt: time.Now().UTC()}
	s.mu.Unlock()
	defer s.complete()
	st := s.Store.Snapshot()
	var node model.Node
	for _, n := range st.Nodes {
		if n.ID == nodeID {
			node = n
			break
		}
	}
	if node.ID == "" {
		return NodeResult{}, fmt.Errorf("node %q not found", nodeID)
	}
	res := NodeResult{NodeID: node.ID, Name: node.Name, Local: node.ID == s.LocalNode}
	started := time.Now()
	var out string
	var err error
	if s.effectiveMethod() == "off" {
		res.Skipped = true
		out = "routing apply disabled (--apply=off)"
	} else if res.Local {
		out, err = s.runHelperMode(node.ID, true)
	} else if remote, ok := s.Remote.(RemoteRouting); ok {
		out, err = remote.DeployRouting(node.ID)
	} else {
		err = fmt.Errorf("routing-only remote apply unavailable for node %s", node.ID)
	}
	res.Duration = time.Since(started)
	res.Output = strings.TrimSpace(out)
	res.OK = err == nil
	if err != nil {
		res.Err = err.Error()
	}
	s.append(res)
	return res, err
}
