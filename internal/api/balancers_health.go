package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"time"

	"revhub/internal/apply"
	"revhub/internal/balancing"
	"revhub/internal/gen"
	"revhub/internal/model"
)

type balancerBackend struct{ s *Server }

func poolFor(st model.State, b model.Balancer) balancing.Pool {
	p := balancing.Pool{Generation: st.BalancerGeneration, ID: b.ID, NodeID: b.NodeID, Primaries: append([]string{}, b.PrimaryTunnelIDs...), Fallback: b.FallbackTunnelID, URLs: append([]string{}, b.ProbeURLs...), Ports: map[string]int{}, Targets: map[string]string{}}
	for _, probe := range gen.BalancerProbes(st, b.NodeID) {
		p.Ports[probe.TunnelID] = probe.Port
	}
	for _, runtime := range st.BalancerStates {
		if runtime.BalancerID == b.ID {
			for home, target := range runtime.Overrides {
				p.Targets[home] = target
			}
		}
	}
	return p
}
func (b balancerBackend) Pools() []balancing.Pool {
	st := b.s.Store.Snapshot()
	pools := []balancing.Pool{}
	for _, pool := range st.Balancers {
		if st.ActiveBalancer(pool.ID) {
			pools = append(pools, poolFor(st, pool))
		}
	}
	return pools
}
func (b balancerBackend) Switch(expected balancing.Pool, home, from, to string) (bool, error) {
	changed := false
	err := b.s.Store.Patch(func(st *model.State) error {
		if expected.Generation != st.BalancerGeneration {
			return nil
		}
		for _, cfg := range st.Balancers {
			if cfg.ID != expected.ID || !st.ActiveBalancer(cfg.ID) {
				continue
			}
			current := poolFor(*st, cfg)
			if current.NodeID != expected.NodeID || current.Fallback != expected.Fallback || !reflect.DeepEqual(current.Primaries, expected.Primaries) || !reflect.DeepEqual(current.URLs, expected.URLs) || !reflect.DeepEqual(current.Ports, expected.Ports) {
				return nil
			}
			target := current.Targets[home]
			if target == "" {
				target = home
			}
			if target != from {
				return nil
			}
			if err := st.SetBalancerTarget(cfg.ID, home, to); err != nil {
				return err
			}
			changed = true
			return nil
		}
		return nil
	})
	return changed, err
}
func (b balancerBackend) Apply(node string) error {
	if b.s.Apply == nil {
		return fmt.Errorf("routing-only применение не подключено")
	}
	type routingApplier interface {
		ApplyRouting(string) (apply.NodeResult, error)
	}
	runner, ok := any(b.s.Apply).(routingApplier)
	if !ok {
		return fmt.Errorf("routing-only применение недоступно в этой сборке")
	}
	result, err := runner.ApplyRouting(node)
	if err != nil {
		return err
	}
	if result.Skipped {
		return fmt.Errorf("routing-only применение пропущено: %s", result.Output)
	}
	return nil
}

// StartBalancers is explicitly disabled in the local UI's --apply=off mode.
func (s *Server) StartBalancers(ctx context.Context) {
	s.balancerOnce.Do(func() {
		if s.Apply == nil || s.Apply.Method == "off" {
			return
		}
		probe := func(ctx context.Context, node string, port int, url string) error {
			if node == s.LocalNode {
				return balancing.LocalProbe(ctx, node, port, url)
			}
			type remoteProber interface {
				ProbeRouting(string, int, string, time.Duration) error
			}
			remote, ok := any(s.Prov).(remoteProber)
			if !ok || s.Prov == nil {
				return fmt.Errorf("%w: SSH probe не подключён", balancing.ErrControlUnavailable)
			}
			timeout := 2 * time.Second
			if deadline, ok := ctx.Deadline(); ok {
				timeout = time.Until(deadline)
			}
			if timeout <= 0 {
				return ctx.Err()
			}
			err := remote.ProbeRouting(node, port, url, timeout)
			var unavailable interface{ ControlUnavailable() bool }
			if errors.As(err, &unavailable) && unavailable.ControlUnavailable() {
				return fmt.Errorf("%w: %w", balancing.ErrControlUnavailable, err)
			}
			return err
		}
		s.BalancerHealth = balancing.New(balancerBackend{s}, probe)
		go s.BalancerHealth.Run(ctx)
	})
}
func (s *Server) balancerByID(id string) (model.Balancer, bool) {
	for _, b := range s.Store.Snapshot().Balancers {
		if b.ID == id {
			return b, true
		}
	}
	return model.Balancer{}, false
}
func (s *Server) balancerHealthStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("balancer")
	if _, ok := s.balancerByID(id); !ok {
		writeBalancerError(w, errBalancerNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if s.BalancerHealth == nil {
		writeJSON(w, http.StatusOK, balancing.Health{BalancerID: id, IntervalSeconds: 10, FailureThreshold: 3, Checks: []balancing.Check{}, Reason: "Автопроверки отключены: применение выключено или контроллер не подключён"})
		return
	}
	status := s.BalancerHealth.Health(id)
	if !status.Enabled {
		status.Reason = "Балансировщик пока не выбран во включённом маршруте"
	}
	writeJSON(w, http.StatusOK, status)
}
func (s *Server) checkBalancer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("balancer")
	if _, ok := s.balancerByID(id); !ok {
		writeBalancerError(w, errBalancerNotFound)
		return
	}
	if s.BalancerHealth == nil {
		writeErr(w, http.StatusServiceUnavailable, "автопроверки выключены (--apply=off) или контроллер не подключён")
		return
	}
	if !s.Store.Snapshot().ActiveBalancer(id) {
		writeErr(w, http.StatusUnprocessableEntity, "сначала выберите балансировщик во включённом маршруте")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := s.BalancerHealth.CheckPool(ctx, id); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "проверка/применение не подтверждены: "+err.Error())
		return
	}
	s.balancerHealthStatus(w, r)
}
func (s *Server) returnBalancer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("balancer")
	cfg, ok := s.balancerByID(id)
	if !ok {
		writeBalancerError(w, errBalancerNotFound)
		return
	}
	if s.BalancerHealth == nil {
		writeErr(w, http.StatusServiceUnavailable, "контроллер не подключён; нельзя подтвердить работоспособность основных туннелей")
		return
	}
	var request struct {
		PrimaryTunnelIDs []string `json:"primary_tunnel_ids"`
	}
	if r.ContentLength != 0 {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&request); err != nil {
			writeErr(w, http.StatusBadRequest, "не разобрал параметры возврата")
			return
		}
		if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "ожидался один JSON-объект")
			return
		}
	}
	wanted := request.PrimaryTunnelIDs
	if len(wanted) == 0 {
		wanted = cfg.PrimaryTunnelIDs
	}
	allowed := map[string]bool{}
	for _, home := range cfg.PrimaryTunnelIDs {
		allowed[home] = true
	}
	health := s.BalancerHealth.Health(id)
	healthy := map[string]bool{}
	for _, check := range health.Checks {
		at, err := time.Parse(time.RFC3339, check.LastCheck)
		age := time.Since(at)
		if err == nil && age >= 0 && age <= 30*time.Second && check.State == "healthy" && check.Alive && check.Failures == 0 && check.Error == "" {
			healthy[check.TunnelID] = true
		}
	}
	changed := false
	err := s.Store.Patch(func(st *model.State) error {
		// Snapshot's process-local generation is preserved in Patch's locked
		// copy. Do not fetch another Snapshot/Health here (Store.mu is held).
		if health.Generation == 0 || health.Generation != st.BalancerGeneration {
			return fmt.Errorf("настройки изменились после проверки; сначала выполните новую проверку")
		}
		if !st.ActiveBalancer(id) {
			return fmt.Errorf("балансировщик не выбран во включённом маршруте")
		}
		current, exists := findBalancer(*st, id)
		if !exists || current.NodeID != cfg.NodeID || !reflect.DeepEqual(current.PrimaryTunnelIDs, cfg.PrimaryTunnelIDs) || current.FallbackTunnelID != cfg.FallbackTunnelID {
			return fmt.Errorf("настройки изменились; обновите вкладку")
		}
		for _, home := range wanted {
			if !allowed[home] || !healthy[home] {
				return fmt.Errorf("основной туннель %q не подтверждён как исправный; сначала выполните проверку", home)
			}
		}
		for _, runtime := range st.BalancerStates {
			if runtime.BalancerID == id {
				for _, home := range wanted {
					if runtime.Overrides[home] != "" {
						changed = true
					}
				}
			}
		}
		for _, home := range wanted {
			if err := st.SetBalancerTarget(id, home, home); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if changed {
		if err := s.BalancerHealth.ApplyPending(r.Context(), cfg.NodeID); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "назначения сохранены, применение ещё не подтверждено и будет повторено: "+err.Error())
			return
		}
	}
	writeBalancerList(w, http.StatusOK, s.Store.Snapshot(), "")
}
func findBalancer(st model.State, id string) (model.Balancer, bool) {
	for _, b := range st.Balancers {
		if b.ID == id {
			return b, true
		}
	}
	return model.Balancer{}, false
}
