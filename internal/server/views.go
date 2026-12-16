package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/karmine05/fleet-hound/internal/app"
	"github.com/karmine05/fleet-hound/internal/httpx"
)

// handleViewsList serves the shared saved views, newest first. An empty or
// unreadable store yields an empty list, never an error.
func (s *Server) handleViewsList(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"views": s.deps.Views.Load()})
}

// strField reads an optional string field, treating nil/absent as "".
func strField(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// sanitizeViewPins keeps only the {id, name, type} pin shape the UI writes,
// dropping anything else; returns nil when the field is absent.
func sanitizeViewPins(v any) ([]any, bool) {
	if v == nil {
		return nil, true
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	if len(arr) > 20 {
		arr = arr[:20]
	}
	out := make([]any, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		id, _ := m["id"].(string)
		if id == "" || len([]rune(id)) > 200 {
			continue
		}
		pin := map[string]any{"id": id}
		if name, ok := m["name"].(string); ok && len([]rune(name)) <= 200 {
			pin["name"] = name
		}
		if typ, ok := m["type"].(string); ok && len([]rune(typ)) <= 32 {
			pin["type"] = typ
		}
		out = append(out, pin)
	}
	return out, true
}

// handleViewsSave upserts a named view (POST /api/views). The server stamps
// ts; the client's timestamp is never trusted.
func (s *Server) handleViewsSave(w http.ResponseWriter, r *http.Request) {
	body := httpx.DecodeJSONBody(r, 64<<10)
	data, ok := body.(map[string]any)
	if !ok {
		httpx.Error(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	name := strings.TrimSpace(strField(data, "name"))
	if name == "" || len([]rune(name)) > 100 || strings.ContainsAny(name, "\n\r") {
		httpx.ErrorMsg(w, http.StatusBadRequest, "Invalid view name",
			"name must be 1-100 characters without line breaks")
		return
	}
	scope := strField(data, "scope")
	if len(scope) > 4000 {
		httpx.ErrorMsg(w, http.StatusBadRequest, "Scope too long", "scope must be <= 4000 characters")
		return
	}
	layout := strField(data, "layout")
	if layout != "" && layout != "force" && layout != "radial" {
		httpx.ErrorMsg(w, http.StatusBadRequest, "Invalid layout", "layout must be force or radial")
		return
	}
	colorMode := strField(data, "colorMode")
	switch colorMode {
	case "", "type", "bucket", "team", "vendor", "risk":
	default:
		httpx.ErrorMsg(w, http.StatusBadRequest, "Invalid color mode",
			"colorMode must be type, bucket, team, vendor or risk")
		return
	}
	pins, ok := sanitizeViewPins(data["pins"])
	if !ok {
		httpx.ErrorMsg(w, http.StatusBadRequest, "Invalid pins", "pins must be an array of {id, name, type} objects")
		return
	}
	entry := app.ViewEntry{
		Name:      name,
		Scope:     scope,
		Layout:    layout,
		ColorMode: colorMode,
		Pins:      pins,
		Ts:        time.Now().UnixMilli(),
	}
	entries, err := s.deps.Views.Upsert(r.Context(), entry)
	if err != nil {
		s.log.Error("Error saving view", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "could not save view")
		return
	}
	s.deps.Audit("view_save", "saved view: "+name)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"status": "success", "views": entries})
}

// handleViewsDelete removes a named view (DELETE /api/views/{name}).
func (s *Server) handleViewsDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" || len([]rune(name)) > 100 || strings.ContainsAny(name, "\n\r") {
		httpx.Error(w, http.StatusBadRequest, "Invalid view name")
		return
	}
	entries, err := s.deps.Views.Delete(r.Context(), name)
	if err != nil {
		s.log.Error("Error deleting view", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "could not delete view")
		return
	}
	s.deps.Audit("view_delete", "deleted view: "+name)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"status": "success", "views": entries})
}
