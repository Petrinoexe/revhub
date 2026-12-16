package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"revhub/internal/webupdate"
)

func (s *Server) panelUpdate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	available := s.Update != nil && !s.NoAuth && s.Auth != nil
	result := struct {
		webupdate.Status
		Version   string `json:"version"`
		Available bool   `json:"available"`
	}{Version: s.Version, Available: available}
	if r.Method == http.MethodGet {
		if available {
			var err error
			result.Status, err = s.Update.Read()
			if err != nil {
				writeErr(w, 503, "Статус обновления недоступен")
				return
			}
		}
		writeJSON(w, 200, result)
		return
	}
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	if !available || r.Header.Get("Origin") != scheme+r.Host || r.Header.Get("X-Revhub-Confirm") != "update-repair-restart" {
		writeErr(w, 403, "Запуск обновления запрещён")
		return
	}
	if r.ContentLength != 0 || r.URL.RawQuery != "" {
		writeErr(w, 400, "Параметры не допускаются")
		return
	}
	if s.Apply != nil && s.Apply.Last().Running {
		writeErr(w, 409, "Дождитесь применения конфигурации")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	state, err := s.Update.Start(ctx)
	if errors.Is(err, webupdate.ErrBusy) {
		writeErr(w, 409, "Обновление уже выполняется")
		return
	}
	if err != nil {
		writeErr(w, 503, "Запуск не подтверждён. Проверьте статус обновления и права sudo для web-update-start.")
		return
	}
	result.Status = state
	writeJSON(w, http.StatusAccepted, result)
}
