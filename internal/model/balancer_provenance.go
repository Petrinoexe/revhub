package model

import (
	"crypto/sha256"
	"encoding/json"
)

// BalancerInputsFingerprint detects saved physical/routing input changes, not
// runtime observations or the controller's own target overrides. Store uses it
// to advance a monotonic generation on EVERY accepted change, including ABA;
// the fingerprint itself must never be used as an ABA-safe provenance token.
func (s State) BalancerInputsFingerprint() [32]byte {
	s.ConfigRevision = 0
	s.BalancerStates = nil
	s.Nodes = append([]Node(nil), s.Nodes...)
	for i := range s.Nodes {
		n := &s.Nodes[i]
		n.Name = ""
		n.Status, n.LastCheck, n.LastBootstrap, n.MgmtVia, n.BootstrapLog = "", "", "", "", ""
		n.LatencyMS, n.HandshakeAge = 0, 0
	}
	s.Inbounds = append([]Inbound(nil), s.Inbounds...)
	for i := range s.Inbounds {
		s.Inbounds[i].Name = ""
	}
	s.Routes = append([]Rule(nil), s.Routes...)
	for i := range s.Routes {
		s.Routes[i].Name = ""
	}
	s.Balancers = append([]Balancer(nil), s.Balancers...)
	for i := range s.Balancers {
		s.Balancers[i].Name = ""
	}
	s.Clients = append([]Client(nil), s.Clients...)
	for i := range s.Clients {
		s.Clients[i].SubToken = ""
	}
	data, _ := json.Marshal(s)
	return sha256.Sum256(data)
}
