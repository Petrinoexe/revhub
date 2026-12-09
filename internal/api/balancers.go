package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"revhub/internal/gen"
	"revhub/internal/model"
)

// Balancer configuration has its own write path: never start Apply here.
func (s *Server) getBalancers(w http.ResponseWriter, r *http.Request) {
	writeBalancerList(w, http.StatusOK, s.Store.Snapshot(), "")
}

func writeBalancerList(w http.ResponseWriter, status int, st model.State, createdID string) {
	balancers := st.Balancers
	if balancers == nil {
		balancers = []model.Balancer{}
	}
	active := []string{}
	for _, b := range balancers {
		if st.ActiveBalancer(b.ID) {
			active = append(active, b.ID)
		}
	}
	response := map[string]any{"balancers": balancers, "routing_available": true,
		"routing_enabled": len(active) > 0, "active_balancer_ids": active, "automatic_failover_available": true}
	if createdID != "" {
		response["created_id"] = createdID
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, response)
}

func decodeBalancer(w http.ResponseWriter, r *http.Request) (model.Balancer, bool) {
	var b model.Balancer
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		writeErr(w, http.StatusBadRequest, "не разобрал настройки балансировщика: "+err.Error())
		return b, false
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "ожидался один JSON-объект")
		return b, false
	}
	return b, true
}

func (s *Server) createBalancer(w http.ResponseWriter, r *http.Request) {
	b, ok := decodeBalancer(w, r)
	if !ok {
		return
	}
	if b.ID != "" {
		writeErr(w, http.StatusUnprocessableEntity, "id нового балансировщика назначается панелью")
		return
	}
	b.ID = model.NewID("bal")
	if err := s.Store.Patch(func(st *model.State) error {
		st.Balancers = append(st.Balancers, b)
		return nil
	}); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeBalancerList(w, http.StatusCreated, s.Store.Snapshot(), b.ID)
}

var errBalancerNotFound = errors.New("балансировщик не найден")

func (s *Server) updateBalancer(w http.ResponseWriter, r *http.Request) {
	b, ok := decodeBalancer(w, r)
	if !ok {
		return
	}
	id := r.PathValue("balancer")
	if b.ID != "" && b.ID != id {
		writeErr(w, http.StatusUnprocessableEntity, "id балансировщика нельзя менять")
		return
	}
	b.ID = id
	var previous []byte
	var applyNode string
	err := s.Store.Patch(func(st *model.State) error {
		for i := range st.Balancers {
			if st.Balancers[i].ID == id {
				if st.ActiveBalancer(id) {
					applyNode = st.Balancers[i].NodeID
					var err error
					previous, err = gen.XrayJSON(*st, applyNode)
					if err != nil {
						return err
					}
				}
				st.Balancers[i] = b
				return nil
			}
		}
		return errBalancerNotFound
	})
	if err != nil {
		writeBalancerError(w, err)
		return
	}
	if applyNode != "" && s.Apply != nil {
		next, err := gen.XrayJSON(s.Store.Snapshot(), applyNode)
		if err != nil || !bytes.Equal(previous, next) {
			s.Apply.StartNodes("balancer-config", applyNode)
		}
	}
	writeBalancerList(w, http.StatusOK, s.Store.Snapshot(), "")
}

func (s *Server) deleteBalancer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("balancer")
	err := s.Store.Patch(func(st *model.State) error {
		for i := range st.Balancers {
			if st.Balancers[i].ID == id {
				st.Balancers = append(st.Balancers[:i], st.Balancers[i+1:]...)
				return nil
			}
		}
		return errBalancerNotFound
	})
	if err != nil {
		writeBalancerError(w, err)
		return
	}
	writeBalancerList(w, http.StatusOK, s.Store.Snapshot(), "")
}

func writeBalancerError(w http.ResponseWriter, err error) {
	status := http.StatusUnprocessableEntity
	if errors.Is(err, errBalancerNotFound) {
		status = http.StatusNotFound
	}
	writeErr(w, status, err.Error())
}
