package server

import (
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/karmine05/fleet-hound/internal/graphdb"
	"github.com/karmine05/fleet-hound/internal/httpx"
)

// handleMeta replaces get_meta (/api/meta). Never fails: DB problems yield
// 200 with connected=false.
func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	zero := func(connected bool) map[string]any {
		return map[string]any{"hosts": 0, "users": 0, "software": 0, "connected": connected}
	}
	if !s.db.Available(r.Context()) {
		httpx.WriteJSON(w, http.StatusOK, zero(false))
		return
	}
	row, err := s.db.Single(r.Context(), `
                MATCH (h:Host) WITH count(h) AS hosts
                OPTIONAL MATCH (u:User)-[:USES]->(:Host) WITH hosts, count(DISTINCT u) AS users
                OPTIONAL MATCH (s:Software)-[:INSTALLED_ON]->(:Host)
                RETURN hosts, users, count(DISTINCT s) AS software
            `, nil)
	if err != nil {
		s.log.Warn("meta query failed", "err", err)
		httpx.WriteJSON(w, http.StatusOK, zero(false))
		return
	}
	if row == nil {
		httpx.WriteJSON(w, http.StatusOK, zero(true))
		return
	}
	n := func(k string) int64 { v, _ := graphdb.AsInt64(row[k]); return v }
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"hosts": n("hosts"), "users": n("users"), "software": n("software"), "connected": true,
	})
}

// handleHealth replaces health_check (/api/health). A healthy probe also
// boots the background workers (python's autonomy bootstrap).
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !s.db.Available(r.Context()) {
		httpx.WriteJSON(w, http.StatusServiceUnavailable,
			map[string]any{"status": "unhealthy", "database": "disconnected"})
		return
	}
	if _, err := s.db.Single(r.Context(), "RETURN 1", nil); err != nil {
		s.log.Error("Health check failed", "err", err)
		payload := map[string]any{"status": "unhealthy", "database": "error"}
		if s.cfg.DebugErrorDetails {
			payload["error"] = err.Error()
		}
		httpx.WriteJSON(w, http.StatusServiceUnavailable, payload)
		return
	}
	s.ensureEnricherStarted()
	s.ensureOODAStarted()
	s.ensureExtensionWorkerStarted()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"status": "healthy", "database": "connected"})
}

// handleAuthorizeSoftware replaces authorize_software (POST
// /api/authorize-software).
func (s *Server) handleAuthorizeSoftware(w http.ResponseWriter, r *http.Request) error {
	body := httpx.DecodeJSONBody(r, 0)
	if body == nil {
		body = map[string]any{}
	}
	data, ok := body.(map[string]any)
	if !ok {
		// Python: `get_json(...) or {}` turns falsy JSON ([], 0, "") into {},
		// so only a truthy non-object reaches this branch.
		if isFalsyJSON(body) {
			data = map[string]any{}
		} else {
			httpx.Error(w, http.StatusBadRequest, "Invalid JSON body")
			return nil
		}
	}
	var name string
	switch v := data["software_name"].(type) {
	case nil:
	case string:
		name = v
	case bool:
		if v {
			return s.authorizeError(w, fmt.Errorf("'bool' object has no attribute 'strip'"))
		}
	default:
		if !isFalsyJSON(v) {
			return s.authorizeError(w, fmt.Errorf("software_name is not a string"))
		}
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		httpx.Error(w, http.StatusBadRequest, "Software name required")
		return nil
	}
	if len([]rune(name)) > 500 {
		httpx.ErrorMsg(w, http.StatusBadRequest, "Software name too long",
			"software_name must be <= 500 characters")
		return nil
	}
	added, err := s.deps.Whitelist.Add(r.Context(), name)
	if err != nil {
		return s.authorizeError(w, err)
	}
	if added {
		s.deps.Audit("AUTHORIZE", "Authorized software: "+name)
		s.log.Info("Authorized software: " + name)
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"status": "success", "message": name + " authorized"})
	return nil
}

func (s *Server) authorizeError(w http.ResponseWriter, err error) error {
	s.log.Error("Error authorizing software", "err", err)
	payload := map[string]any{"error": "Internal server error"}
	if s.cfg.DebugErrorDetails {
		payload["details"] = err.Error()
	}
	httpx.WriteJSON(w, http.StatusInternalServerError, payload)
	return nil
}

func isFalsyJSON(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case bool:
		return !t
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	case int64:
		return t == 0
	case float64:
		return t == 0
	}
	return false
}

// handleIndex replaces index(): static/index.html with no-store headers.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-cache, no-store, must-revalidate")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "0")
	s.serveFile(w, r, "index.html", false)
}

// handleStatic replaces Flask's /static/<path:filename> with
// SEND_FILE_MAX_AGE_DEFAULT=0 (revalidate every time via ETag).
func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	s.serveFile(w, r, r.PathValue("path"), true)
}

// serveFile serves name from the static dir through an os.Root, so ".." and
// symlinks cannot escape it. Directories and missing files are JSON 404s.
func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, name string, revalidate bool) {
	if name == "" || !fs.ValidPath(name) {
		httpx.NotFound(w)
		return
	}
	root, err := os.OpenRoot(s.cfg.StaticDir)
	if err != nil {
		s.log.Error("static dir unavailable", "dir", s.cfg.StaticDir, "err", err)
		httpx.NotFound(w)
		return
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		httpx.NotFound(w)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		httpx.NotFound(w)
		return
	}
	h := w.Header()
	base := path.Base(name)
	if strings.HasSuffix(base, ".js") {
		h.Set("Content-Type", "application/javascript; charset=utf-8")
	}
	h.Set("Content-Disposition", "inline; filename="+base)
	h.Set("ETag", fmt.Sprintf(`"%d-%d"`, st.ModTime().UnixNano(), st.Size()))
	if revalidate {
		h.Set("Cache-Control", "no-cache, max-age=0")
		h.Set("Expires", time.Now().UTC().Format(http.TimeFormat))
	}
	http.ServeContent(w, r, base, st.ModTime(), f)
}

// handleAudit serves the tail of the operator audit log (config/audit.log)
// as JSON, newest first: "<utc> - <ACTION> - <details>" lines. Read-only and
// additive; the limit is clamped so the response stays small.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	limit = max(limit, 1)
	limit = min(limit, 200)
	entries, err := readAuditTail(s.cfg.AuditFile, limit, auditReadCap, true)
	if err != nil {
		if os.IsNotExist(err) {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"entries": []auditEntry{}})
			return
		}
		httpx.Error(w, http.StatusInternalServerError, "audit log unreadable")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// auditReadCap bounds how much of audit.log is read: the file is
// append-only and grows with OODA cycle telemetry, but the tail is all the
// UI ever needs.
const auditReadCap int64 = 1 << 20 // 1 MiB

type auditEntry struct {
	Ts      string `json:"ts"`
	Action  string `json:"action"`
	Details string `json:"details"`
}

// readAuditTail returns the newest `limit` parsable audit entries, newest
// first. Each line is "<utc> - <ACTION> - <details>"; when the file exceeds
// capBytes only its tail is read and the first (likely partial) line is
// skipped, so a mid-line cut never yields a truncated entry. When
// skipCycles is set, OODA_CYCLE telemetry rows are ignored — they have
// their own surface (/api/ooda/cycles) and would otherwise crowd out the
// sparse operator actions this tail exists for.
func readAuditTail(path string, limit int, capBytes int64, skipCycles bool) ([]auditEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	var rd io.Reader = f
	skipFirst := false
	if st.Size() > capBytes {
		rd = io.NewSectionReader(f, st.Size()-capBytes, capBytes)
		skipFirst = true
	}
	data, err := io.ReadAll(rd)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	if skipFirst && len(lines) > 0 {
		lines = lines[1:]
	}
	out := make([]auditEntry, 0, limit)
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		line := strings.TrimRight(lines[i], "\r")
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " - ", 3)
		if len(parts) < 3 {
			continue // malformed line
		}
		if skipCycles && parts[1] == "OODA_CYCLE" {
			continue
		}
		out = append(out, auditEntry{Ts: parts[0], Action: parts[1], Details: parts[2]})
	}
	return out, nil
}
