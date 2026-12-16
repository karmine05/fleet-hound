// Package shadowit ports webviz/routes/shadow_it.py: GET /api/shadow-it
// (outlier / high-risk / version-sprawl detection) with its short
// per-process response cache.
package shadowit

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/karmine05/fleet-hound/internal/app"
	"github.com/karmine05/fleet-hound/internal/catalog"
	"github.com/karmine05/fleet-hound/internal/enrich"
	"github.com/karmine05/fleet-hound/internal/graphdb"
	"github.com/karmine05/fleet-hound/internal/hostfilter"
	"github.com/karmine05/fleet-hound/internal/httpx"
)

// Response cache. Keyed on the query args plus the whitelist mtime, so
// approving software is visible on the next read; graph changes from an ETL
// cycle show up within the TTL.
const (
	cacheTTL = 30 * time.Second // SHADOW_CACHE_TTL_SEC
	cacheMax = 64               // _SHADOW_CACHE_MAX
)

// minSwarmNewInstalls is the least number of first-seen installs inside the
// swarm window that marks one host as a new-install swarm (tool-drop /
// fresh-onboarding shape).
const minSwarmNewInstalls = 3

// extBandToLevel maps extension worker bands to Shadow IT levels (the Shadow
// IT UI has no "critical").
var extBandToLevel = map[string]string{"critical": "high", "high": "high", "medium": "medium", "low": "low"}

var levelRank = map[string]int{"low": 0, "medium": 1, "high": 2}

// recommendations: category-specific advice. Keys match highRiskPatterns.
var recommendations = map[string]string{
	"Remote Access Tools":   "Verify authorization. Remote access tools can be used for data exfiltration. Replace with approved enterprise solution.",
	"File Sharing":          "Verify authorization. File sharing apps may lead to data leakage. Use approved enterprise file sharing.",
	"Communication Apps":    "Verify authorization. Unofficial communication apps may bypass DLP policies. Use approved enterprise messaging.",
	"Cryptocurrency Mining": "CRITICAL: Remove immediately. Cryptocurrency miners consume resources and may indicate compromise.",
	"Tor/Privacy Tools":     "CRITICAL: Investigate immediately. Privacy/anonymity tools may indicate malicious activity or policy violation.",
}

type cacheEntry struct {
	at   time.Time
	body []byte
}

type handler struct {
	d     *app.Deps
	mu    sync.Mutex
	cache map[string]cacheEntry
}

// Register mounts GET /api/shadow-it. DB errors escape to httpx.Handle
// (ClientError -> 400 body, anything else -> 500), like the Flask view.
func Register(mux *http.ServeMux, d *app.Deps) {
	h := &handler{d: d, cache: map[string]cacheEntry{}}
	mux.Handle("GET /api/shadow-it", httpx.Handle(d.Debug(), h.serve))
}

func (h *handler) log() *slog.Logger {
	if h.d.Log != nil {
		return h.d.Log
	}
	return slog.Default()
}

// cacheKey is (tuple(sorted(request.args.items(multi=True))), wl_mtime).
func (h *handler) cacheKey(r *http.Request) string {
	var pairs [][2]string
	for k, vs := range r.URL.Query() {
		for _, v := range vs {
			pairs = append(pairs, [2]string{k, v})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i][0] != pairs[j][0] {
			return pairs[i][0] < pairs[j][0]
		}
		return pairs[i][1] < pairs[j][1]
	})
	var mtime int64
	if h.d.Cfg != nil {
		if st, err := os.Stat(h.d.Cfg.WhitelistFile); err == nil {
			mtime = st.ModTime().UnixNano()
		}
	}
	return fmt.Sprintf("%q|%d", pairs, mtime)
}

func (h *handler) serve(w http.ResponseWriter, r *http.Request) error {
	key := h.cacheKey(r)
	now := time.Now()
	h.mu.Lock()
	hit, ok := h.cache[key]
	h.mu.Unlock()
	if ok && now.Sub(hit.at) < cacheTTL {
		writeBody(w, hit.body)
		return nil
	}
	status, payload, err := h.uncached(r.Context(), r)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		httpx.WriteJSON(w, status, payload)
		return nil
	}
	// Render once through WriteJSON so cached hits replay identical bytes.
	buf := &bufWriter{header: http.Header{}}
	httpx.WriteJSON(buf, status, payload)
	if buf.status == http.StatusOK {
		h.mu.Lock()
		if len(h.cache) >= cacheMax {
			clear(h.cache)
		}
		h.cache[key] = cacheEntry{at: now, body: buf.body.Bytes()}
		h.mu.Unlock()
	}
	for k, v := range buf.header {
		w.Header()[k] = v
	}
	w.WriteHeader(buf.status)
	_, _ = w.Write(buf.body.Bytes())
	return nil
}

func writeBody(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// bufWriter captures a response so it can be cached.
type bufWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufWriter) Header() http.Header { return b.header }
func (b *bufWriter) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}
func (b *bufWriter) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

func errBody(msg string) map[string]any { return map[string]any{"error": msg} }

// truthy is python bool(v) for record values.
func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case int64:
		return t != 0
	case int:
		return t != 0
	case float64:
		return t != 0
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	}
	return true
}

// or returns v when truthy, else def (python `v or def`).
func or(v, def any) any {
	if truthy(v) {
		return v
	}
	return def
}

// pyStr is python str(v) for the scalar values interpolated into messages.
func pyStr(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case string:
		return t
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return pyFloat(t)
	}
	return fmt.Sprint(v)
}

// pyFloat is python repr(float): shortest round-trip digits, scientific when
// the exponent is < -4 or >= 16, and always a '.' or exponent.
func pyFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	case math.IsNaN(f):
		return "nan"
	}
	if a := math.Abs(f); a != 0 && (a < 1e-4 || a >= 1e16) {
		return strconv.FormatFloat(f, 'e', -1, 64)
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

func asInt(v any) int64 {
	n, _ := graphdb.AsInt64(v)
	return n
}

func stringsOf(v any) []string { return catalog.SourcesFrom(v) }

// listOr returns v as a JSON list, [] when absent (python `x or []` for lists).
func listOr(v any) any {
	if l, ok := v.([]any); ok && l != nil {
		return l
	}
	if v == nil {
		return []any{}
	}
	return v
}

func mergeParams(base map[string]any, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// detectSoftwareType: the osquery install source is authoritative (an
// extension named "binhex.ninja" carries no name hint); name heuristics are
// the fallback.
func detectSoftwareType(name string, sources []string) string {
	if t := catalog.ClassifyExtensionType(sources); t != "" {
		return t
	}
	n := strings.ToLower(name)
	containsAny := func(xs ...string) bool {
		for _, x := range xs {
			if strings.Contains(n, x) {
				return true
			}
		}
		return false
	}
	switch {
	case containsAny("-extension", "chrome extension", "firefox addon", "safari extension", "edge extension"):
		return "Browser Extension"
	case containsAny("vscode-", ".vscode", "code-extension"):
		return "VSCode Extension"
	case strings.HasPrefix(n, "npm:") || strings.HasPrefix(n, "@"):
		return "npm Package"
	case strings.HasPrefix(n, "pip:") || strings.HasPrefix(n, "python-"):
		return "Python Package"
	case strings.HasPrefix(n, "gem:"):
		return "Ruby Gem"
	case containsAny("microsoft", "windows", "macos", "darwin", "linux", "ubuntu"):
		return "OS Component"
	case containsAny("git", "node", "python", "java", "docker", "kubernetes"):
		return "Developer Tool"
	}
	return "Application"
}

// normFilter trims a filter value and maps the empty string and the
// case-insensitive "all" sentinel to the canonical "all", so every filter
// param of this endpoint accepts the same leniency as hostfilter.
func normFilter(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.EqualFold(v, "all") {
		return "all"
	}
	return v
}

// softwareTypeMatches is the ?software_type= comparison: "all" matches
// everything, otherwise a case-insensitive exact match on the
// detectSoftwareType vocabulary.
func softwareTypeMatches(got, filter string) bool {
	return filter == "all" || strings.EqualFold(got, filter)
}

// countFilterRejects is the python host_count / user_count filter: "1", "2"
// or "3+" against n; any other non-"all" value never rejects.
// seenCutoffFor turns the new_within_days query param into a cutoff
// timestamp; zero (or negative) disables the window.
func seenCutoffFor(r *http.Request) time.Time {
	days := httpx.ArgInt(r, "new_within_days", 0)
	if days <= 0 {
		return time.Time{}
	}
	return time.Now().AddDate(0, 0, -days)
}

// parseSeenISO parses the Python-style ISO timestamps the graph stores for
// first_seen/last_seen (e.g. "2026-12-11T14:36:32.302998+00:00").
func parseSeenISO(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// recentFirstSeen reports whether a detection's earliest first_seen falls
// inside the new-window cutoff. Unknown or unparseable age is not "new".
func recentFirstSeen(v any, cutoff time.Time) bool {
	t, ok := parseSeenISO(graphdb.AsString(v))
	return ok && t.After(cutoff)
}

// channelList is the deduplicated, sorted set of observation channels (the
// INSTALLED_ON edge sources that reported the install).
func channelList(v any) []string {
	out := []string{}
	for _, s := range stringsOf(v) {
		if s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func countFilterRejects(filter string, n int64) bool {
	switch filter {
	case "1":
		return n != 1
	case "2":
		return n != 2
	case "3+":
		return n < 3
	}
	return false
}

// usersBySoftware is _shadow_it_users_by_software: one batched query mapping
// software name -> sorted usernames on in-scope hosts.
func (h *handler) usersBySoftware(ctx context.Context, names []string, scopeClause string, scopeParams map[string]any) (map[string][]string, error) {
	seen := map[string]struct{}{}
	uniq := make([]any, 0, len(names))
	for _, n := range names {
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		uniq = append(uniq, n)
	}
	out := map[string][]string{}
	if len(uniq) == 0 {
		return out, nil
	}
	rows, err := h.d.DB.Query(ctx, `
        MATCH (s:Software)-[:INSTALLED_ON]->(h:Host)<-[:USES]-(u:User)
        WHERE s.name IN $names `+scopeClause+`
        RETURN s.name AS name, COLLECT(DISTINCT u.username) AS users
        `, mergeParams(scopeParams, map[string]any{"names": uniq}))
	if err != nil {
		return nil, fmt.Errorf("shadow-it users lookup: %w", err)
	}
	for _, r := range rows {
		users := stringsOf(r["users"])
		users = append([]string{}, users...)
		sort.Strings(users)
		out[graphdb.AsString(r["name"])] = users
	}
	return out, nil
}

func (h *handler) uncached(ctx context.Context, r *http.Request) (int, any, error) {
	d := h.d
	if d.DB == nil || !d.DB.Available(ctx) {
		return http.StatusInternalServerError, errBody("Database connection failed"), nil
	}

	// Filters are normalized like hostfilter.ApplyHostFilters: trimmed, empty
	// and case-insensitive "all" all mean "no filter". Without this, ?team=
	// (explicit empty) bound team_id="" and silently returned zero detections,
	// and ?software_type=application missed on case.
	teamFilter := normFilter(httpx.Arg(r, "team", "all"))
	platformFilter := normFilter(strings.ToLower(httpx.Arg(r, "platform", "all")))
	riskFilter := normFilter(strings.ToLower(httpx.Arg(r, "risk", "all")))
	detectionTypeFilter := normFilter(strings.ToLower(httpx.Arg(r, "detection_type", "all")))
	hostCountFilter := httpx.Arg(r, "host_count", "all")
	userCountFilter := httpx.Arg(r, "user_count", "all")
	softwareTypeFilter := normFilter(httpx.Arg(r, "software_type", "all"))
	// new_within_days=N keeps only detections whose earliest install edge
	// first_seen is newer than now-N days (the "what just appeared" lens).
	seenCutoff := seenCutoffFor(r)

	labelClause, labelParams, err := hostfilter.ApplyLabelFilter(r.URL.Query(), "h")
	if err != nil {
		if hostfilter.IsValidationError(err) {
			return http.StatusBadRequest, map[string]any{"error": "Invalid filter", "message": err.Error()}, nil
		}
		return 0, nil, fmt.Errorf("label filter: %w", err)
	}

	detections := []map[string]any{}
	counter := 1
	// shadowAISummary is the fleet AI footprint (per-host quantification, scope
	// §4); nil when the shadow_ai detection did not run. Rides the response.
	var shadowAISummary map[string]any

	whitelist := d.Whitelist.Normalized()
	teamClause, platformClause, whitelistClause := "", "", ""
	filterParams := map[string]any{}
	if teamFilter != "all" {
		teamClause = "AND toString(h.team_id) = $team_id"
		filterParams["team_id"] = teamFilter
	}
	if platformFilter != "all" {
		platformClause = "AND toLower(h.platform) CONTAINS toLower($platform)"
		filterParams["platform"] = platformFilter
	}
	if len(whitelist) > 0 {
		whitelistClause = httpx.WhitelistClause("s")
		filterParams["whitelist"] = whitelist
	}
	for k, v := range labelParams {
		filterParams[k] = v
	}
	// Same host scope for affected_users, so user counts match affected_hosts.
	userScope := teamClause + " " + platformClause + " " + labelClause
	scope := fmt.Sprintf("%s %s %s %s", teamClause, platformClause, whitelistClause, labelClause)

	// Per-platform outlier thresholds (SHADOW_IT_OUTLIER_PCT, default 3%)
	// computed from the same host scope as the detections: a small team or
	// label slice must not be compared against fleet-wide platform counts.
	outlierPct := catalog.GetOutlierPct()
	scopeHostParams := map[string]any{}
	if teamFilter != "all" {
		scopeHostParams["team_id"] = teamFilter
	}
	if platformFilter != "all" {
		scopeHostParams["platform"] = platformFilter
	}
	for k, v := range labelParams {
		scopeHostParams[k] = v
	}
	thresholdRows, err := d.DB.Query(ctx,
		"MATCH (h:Host) WHERE h.platform IS NOT NULL AND h.platform <> '' "+
			teamClause+" "+platformClause+" "+labelClause+
			" RETURN h.platform AS platform, count(h) AS total", scopeHostParams)
	if err != nil {
		return 0, nil, fmt.Errorf("platform thresholds: %w", err)
	}
	thresholds := make(map[string]int, len(thresholdRows))
	for _, r := range thresholdRows {
		p, _ := r["platform"].(string)
		total, _ := graphdb.AsInt64(r["total"])
		thresholds[p] = max(catalog.MinOutlierHosts, int(float64(total)*outlierPct))
	}
	var outlierThreshold int
	if len(thresholds) > 0 {
		// Use the most restrictive matching platform threshold (lowest count
		// still qualifies as an outlier); fall back to the largest threshold
		// across the scoped platforms.
		maxAll, minMatched, matched := 0, 0, false
		for p, t := range thresholds {
			if t > maxAll {
				maxAll = t
			}
			if platformFilter != "" && platformFilter != "all" && p != "" && strings.Contains(strings.ToLower(p), platformFilter) {
				if !matched || t < minMatched {
					minMatched = t
				}
				matched = true
			}
		}
		outlierThreshold = maxAll
		if matched {
			outlierThreshold = minMatched
		}
	} else {
		row, err := d.DB.Single(ctx,
			"MATCH (h:Host) WHERE 1=1 "+teamClause+" "+platformClause+" "+labelClause+" RETURN count(h) AS count",
			scopeHostParams)
		if err != nil {
			return 0, nil, fmt.Errorf("host count: %w", err)
		}
		total := int64(0)
		if row != nil {
			total = asInt(row["count"])
		}
		if total == 0 {
			total = 1
		}
		outlierThreshold = max(catalog.MinOutlierHosts, int(float64(total)*outlierPct))
	}

	// ===== DETECTION 1: Outlier Software (installed on very few hosts) =====
	if detectionTypeFilter == "all" || detectionTypeFilter == "outlier" {
		outlierQuery := fmt.Sprintf(`
                MATCH (s:Software)-[io:INSTALLED_ON]->(h:Host)
                WHERE 1=1 %s
                OPTIONAL MATCH (s)-[:IN_CATEGORY]->(cat:Category)
                WITH s.name AS software_name,
                     coalesce(s.display_name, s.name) AS display_name,
                     s.last_version AS version,
                     s.category AS db_category, s.wikidata_description AS db_desc,
                     s.sources AS db_sources,
                     s.risk_band AS ext_band, s.risk_score AS ext_score,
                     coalesce(s.is_builtin, false) AS ext_builtin,
                     s.vendor AS vendor,
                     min(io.first_seen) AS first_seen,
                     max(io.last_seen) AS last_seen,
                     collect(DISTINCT io.source) AS channels,
                     collect(DISTINCT cat.bucket) AS buckets,
                     COUNT(DISTINCT h) AS host_count,
                     COLLECT(DISTINCT h.hostname) AS hosts,
                     COLLECT(DISTINCT h.platform) AS platforms
                WHERE host_count <= $outlier_threshold
                RETURN software_name, display_name, version, host_count, hosts, platforms,
                       db_category, db_desc, db_sources, ext_band, ext_score, ext_builtin, buckets,
                       vendor, first_seen, last_seen, channels
                ORDER BY host_count ASC, display_name ASC
            `, scope)
		filterParams["outlier_threshold"] = outlierThreshold
		rows, err := d.DB.Query(ctx, outlierQuery, filterParams)
		if err != nil {
			return 0, nil, fmt.Errorf("outlier query: %w", err)
		}
		names := make([]string, len(rows))
		for i, rec := range rows {
			names[i] = graphdb.AsString(rec["software_name"])
		}
		usersByName, err := h.usersBySoftware(ctx, names, userScope, filterParams)
		if err != nil {
			return 0, nil, err
		}
		for _, rec := range rows {
			name := graphdb.AsString(rec["software_name"])
			sources := stringsOf(rec["db_sources"])
			if catalog.IsSystemPackage(name, stringsOf(rec["db_category"]), sources) {
				continue
			}
			users := usersOrEmpty(usersByName[name])
			hostCount := asInt(rec["host_count"])

			// Install-count risk unless the extension worker scored this
			// node: its band wins. Built-ins take the higher of the two.
			riskLevel := "medium"
			if hostCount == 1 {
				riskLevel = "high"
			}
			riskReason := fmt.Sprintf("Risk is %s because this software is installed on only %d host(s) (<%d threshold).",
				strings.ToUpper(riskLevel), hostCount, outlierThreshold)
			if band, ok := rec["ext_band"].(string); ok {
				if lvl, ok := extBandToLevel[band]; ok && (!truthy(rec["ext_builtin"]) || levelRank[lvl] > levelRank[riskLevel]) {
					riskLevel = lvl
					riskReason = fmt.Sprintf("Risk is %s from the risk score (%s/100, band %s). Installed on %d host(s).",
						strings.ToUpper(riskLevel), pyStr(rec["ext_score"]), band, hostCount)
				}
			}
			// Rarity x sensitivity: rare software in a security-sensitive
			// derived category is the core shadow-IT anomaly.
			if riskLevel != "high" {
				if sb := sensitiveBucketOf(stringsOf(rec["buckets"])); sb != "" {
					riskLevel = "high"
					riskReason = fmt.Sprintf("Risk is HIGH: installed on only %d host(s) AND classified in the sensitive category '%s' - rare plus sensitive is the core shadow-IT anomaly.", hostCount, sb)
				}
			}
			if hostCountFilter != "all" && countFilterRejects(hostCountFilter, hostCount) {
				continue
			}
			if userCountFilter != "all" && countFilterRejects(userCountFilter, int64(len(users))) {
				continue
			}
			softwareType := detectSoftwareType(name, sources)
			if !softwareTypeMatches(softwareType, softwareTypeFilter) {
				continue
			}
			if !seenCutoff.IsZero() && !recentFirstSeen(rec["first_seen"], seenCutoff) {
				continue
			}
			if riskFilter == "all" || riskFilter == riskLevel {
				detections = append(detections, map[string]any{
					"id":                   fmt.Sprintf("outlier_%d", counter),
					"software_name":        rec["software_name"],
					"display_name":         or(rec["display_name"], rec["software_name"]),
					"software_type":        softwareType,
					"risk_level":           riskLevel,
					"risk_band":            or(rec["ext_band"], ""),
					"risk_score":           rec["ext_score"],
					"category":             "Outlier Software",
					"db_category":          rec["db_category"],
					"wikidata_description": rec["db_desc"],
					"detection_type":       "outlier",
					"host_count":           rec["host_count"],
					"affected_hosts":       listOr(rec["hosts"]),
					"affected_users":       users,
					"platforms":            listOr(rec["platforms"]),
					"version":              or(rec["version"], "Unknown"),
					"vendor":               or(rec["vendor"], ""),
					"first_seen":           or(rec["first_seen"], ""),
					"last_seen":            or(rec["last_seen"], ""),
					"channels":             channelList(rec["channels"]),
					"recommendation":       fmt.Sprintf("Verify if this software is authorized. Found on only %d host(s). Consider removing if unauthorized.", hostCount),
					"details":              fmt.Sprintf("Installed on %d host(s) only - unusual for enterprise software", hostCount),
					"risk_reason":          riskReason,
				})
				counter++
			}
		}
	}

	// ===== DETECTION 2: High-Risk Category Software =====
	if detectionTypeFilter == "all" || detectionTypeFilter == "high_risk" {
		allSoftwareQuery := fmt.Sprintf(`
                MATCH (s:Software)-[io:INSTALLED_ON]->(h:Host)
                WHERE 1=1 %s
                WITH s.name AS software_name,
                     coalesce(s.display_name, s.name) AS display_name,
                     s.last_version AS version,
                     s.category AS db_category, s.wikidata_description AS db_desc,
                     s.sources AS db_sources,
                     s.vendor AS vendor,
                     s.risk_score AS risk_score, s.risk_band AS risk_band,
                     min(io.first_seen) AS first_seen,
                     max(io.last_seen) AS last_seen,
                     collect(DISTINCT io.source) AS channels,
                     COUNT(DISTINCT h) AS host_count
                RETURN software_name, display_name, version, host_count,
                       db_category, db_desc, db_sources, vendor, risk_score, risk_band,
                       first_seen, last_seen, channels
            `, scope)
		// Two passes: classify from the light aggregate, then collect
		// hosts/platforms/users only for the matches.
		rows, err := d.DB.Query(ctx, allSoftwareQuery, filterParams)
		if err != nil {
			return 0, nil, fmt.Errorf("high-risk query: %w", err)
		}
		type match struct {
			rec      map[string]any
			category string
		}
		var matches []match
		for _, rec := range rows {
			name := graphdb.AsString(rec["software_name"])
			dbCategories := stringsOf(rec["db_category"])
			if catalog.IsSystemPackage(name, dbCategories, stringsOf(rec["db_sources"])) {
				continue
			}
			// Shared classifier (catalog) so detection 2, detection 6
			// and OODA Decide never disagree on what is high-risk.
			matched := catalog.MatchHighRiskCategory(name,
				graphdb.AsString(or(rec["display_name"], rec["software_name"])), dbCategories)
			if matched != "" {
				matches = append(matches, match{rec, matched})
			}
		}

		matchedNames := make([]string, len(matches))
		for i, m := range matches {
			matchedNames[i] = graphdb.AsString(m.rec["software_name"])
		}
		hostDetail := map[string]map[string]any{}
		if len(matchedNames) > 0 {
			detailQuery := fmt.Sprintf(`
                    MATCH (s:Software)-[:INSTALLED_ON]->(h:Host)
                    WHERE s.name IN $matched_names %s
                    RETURN s.name AS software_name,
                           COLLECT(DISTINCT h.hostname) AS hosts,
                           COLLECT(DISTINCT h.platform) AS platforms
                `, scope)
			names := make([]any, len(matchedNames))
			for i, n := range matchedNames {
				names[i] = n
			}
			drows, err := d.DB.Query(ctx, detailQuery, mergeParams(filterParams, map[string]any{"matched_names": names}))
			if err != nil {
				return 0, nil, fmt.Errorf("high-risk detail query: %w", err)
			}
			for _, dr := range drows {
				hostDetail[graphdb.AsString(dr["software_name"])] = dr
			}
		}
		usersByName, err := h.usersBySoftware(ctx, matchedNames, userScope, filterParams)
		if err != nil {
			return 0, nil, err
		}
		for _, m := range matches {
			rec := m.rec
			name := graphdb.AsString(rec["software_name"])
			var hosts, platforms any = []any{}, []any{}
			if dt, ok := hostDetail[name]; ok {
				hosts, platforms = listOr(dt["hosts"]), listOr(dt["platforms"])
			}
			users := usersOrEmpty(usersByName[name])
			hostCount := asInt(rec["host_count"])
			riskLevel := "high"
			if hostCountFilter != "all" && countFilterRejects(hostCountFilter, hostCount) {
				continue
			}
			if userCountFilter != "all" && countFilterRejects(userCountFilter, int64(len(users))) {
				continue
			}
			softwareType := detectSoftwareType(name, stringsOf(rec["db_sources"]))
			if !softwareTypeMatches(softwareType, softwareTypeFilter) {
				continue
			}
			if !seenCutoff.IsZero() && !recentFirstSeen(rec["first_seen"], seenCutoff) {
				continue
			}
			if riskFilter == "all" || riskFilter == riskLevel {
				det := map[string]any{
					"id":             fmt.Sprintf("highrisk_%d", counter),
					"software_name":  rec["software_name"],
					"display_name":   or(rec["display_name"], rec["software_name"]),
					"software_type":  softwareType,
					"risk_level":     riskLevel,
					"risk_band":      or(rec["risk_band"], ""),
					"risk_score":     rec["risk_score"],
					"category":       m.category,
					"detection_type": "high_risk",
					"host_count":     rec["host_count"],
					"affected_hosts": hosts,
					"affected_users": users,
					"platforms":      platforms,
					"version":        or(rec["version"], "Unknown"),
					"vendor":         or(rec["vendor"], ""),
					"first_seen":     or(rec["first_seen"], ""),
					"last_seen":      or(rec["last_seen"], ""),
					"channels":       channelList(rec["channels"]),
					"recommendation": recommendationFor(m.category),
					"details":        "High-risk category: " + m.category,
					"risk_reason":    fmt.Sprintf("Risk is HIGH because '%s' matches the '%s' category, which is flagged for security review.", name, m.category),
				}
				detections = append(detections, det)
				counter++
			}
		}
	}

	// ===== DETECTION 3: Version Sprawl =====
	// Distinct versions across INSTALLED_ON edges (r.version), not the
	// single-valued s.last_version; the 'unknown' sentinel is excluded.
	if detectionTypeFilter == "all" || detectionTypeFilter == "version_sprawl" {
		sprawlQuery := fmt.Sprintf(`
                MATCH (s:Software)-[r:INSTALLED_ON]->(h:Host)
                WHERE r.version IS NOT NULL
                  AND r.version <> ''
                  AND r.version <> 'unknown'
                  %s
                WITH s.name AS software_name,
                     coalesce(s.display_name, s.name) AS display_name,
                     s.category AS db_category,
                     s.sources AS db_sources,
                     s.vendor AS vendor,
                     min(r.first_seen) AS first_seen,
                     max(r.last_seen) AS last_seen,
                     collect(DISTINCT r.source) AS channels,
                     COUNT(DISTINCT r.version) AS version_count,
                     COLLECT(DISTINCT r.version) AS versions,
                     COUNT(DISTINCT h) AS host_count,
                     COLLECT(DISTINCT h.hostname) AS hosts
                WHERE version_count > 2
                RETURN software_name, display_name, db_category, db_sources, version_count, versions, host_count, hosts,
                       vendor, first_seen, last_seen, channels
                ORDER BY version_count DESC
            `, scope)
		rows, err := d.DB.Query(ctx, sprawlQuery, filterParams)
		if err != nil {
			return 0, nil, fmt.Errorf("version sprawl query: %w", err)
		}
		names := make([]string, len(rows))
		for i, rec := range rows {
			names[i] = graphdb.AsString(rec["software_name"])
		}
		usersByName, err := h.usersBySoftware(ctx, names, userScope, filterParams)
		if err != nil {
			return 0, nil, err
		}
		// No SQL LIMIT: the 20-row cap applies to the filtered set below —
		// a SQL-side cap silently dropped titles ranked past #20 that the
		// active filters would have kept. ORDER BY version_count DESC keeps
		// the strongest signals first.
		sprawlShown := 0
		for _, rec := range rows {
			if sprawlShown >= 20 {
				break
			}
			name := graphdb.AsString(rec["software_name"])
			sources := stringsOf(rec["db_sources"])
			if catalog.IsSystemPackage(name, stringsOf(rec["db_category"]), sources) {
				continue
			}
			users := usersOrEmpty(usersByName[name])
			versionCount := asInt(rec["version_count"])
			riskLevel := "low"
			if versionCount > 5 {
				riskLevel = "high"
			} else if versionCount > 3 {
				riskLevel = "medium"
			}
			hostCount := asInt(rec["host_count"])
			if hostCountFilter != "all" && countFilterRejects(hostCountFilter, hostCount) {
				continue
			}
			if userCountFilter != "all" && countFilterRejects(userCountFilter, int64(len(users))) {
				continue
			}
			softwareType := detectSoftwareType(name, sources)
			if !softwareTypeMatches(softwareType, softwareTypeFilter) {
				continue
			}
			if !seenCutoff.IsZero() && !recentFirstSeen(rec["first_seen"], seenCutoff) {
				continue
			}
			if riskFilter == "all" || riskFilter == riskLevel {
				versions := stringsOf(rec["versions"])
				shown := versions
				if len(shown) > 3 {
					shown = shown[:3]
				}
				ellipsis := ""
				if len(versions) > 3 {
					ellipsis = "..."
				}
				detections = append(detections, map[string]any{
					"id":             fmt.Sprintf("sprawl_%d", counter),
					"software_name":  rec["software_name"],
					"display_name":   or(rec["display_name"], rec["software_name"]),
					"software_type":  softwareType,
					"risk_level":     riskLevel,
					"category":       "Version Management",
					"detection_type": "version_sprawl",
					"host_count":     rec["host_count"],
					"affected_hosts": listOr(rec["hosts"]),
					"affected_users": users,
					"platforms":      []any{},
					"version":        fmt.Sprintf("%d versions: %s%s", versionCount, strings.Join(shown, ", "), ellipsis),
					"vendor":         or(rec["vendor"], ""),
					"first_seen":     or(rec["first_seen"], ""),
					"last_seen":      or(rec["last_seen"], ""),
					"channels":       channelList(rec["channels"]),
					"recommendation": fmt.Sprintf("Standardize software versions across fleet. Currently running %d different versions.", versionCount),
					"details":        fmt.Sprintf("Version sprawl detected - %d different versions installed", versionCount),
					"risk_reason":    fmt.Sprintf("Risk is %s because there are %d distinct versions installed, indicating poor patch management.", strings.ToUpper(riskLevel), versionCount),
				})
				counter++
				sprawlShown++
			}
		}
	}

	// ===== DETECTION 4: Default / built-in accounts =====
	// Built-in and service accounts should not be doing day-to-day work. They
	// are also the noise that floods exploratory views, so the UI hides them
	// behind a toggle while still counting them here as a finding.
	if detectionTypeFilter == "all" || detectionTypeFilter == "builtin_account" {
		// userScope, not scope: built-in accounts are users, not software —
		// the software whitelist clause references s.name/s.display_name, and
		// this query binds no s, so reusing the software scope 500s the whole
		// endpoint as soon as one software item is whitelisted.
		builtinQuery := fmt.Sprintf(`
                MATCH (u:User)-[:USES]->(h:Host)
                WHERE toLower(u.username) IN $builtin_users %s
                WITH u.username AS username,
                     COUNT(DISTINCT h) AS host_count,
                     COLLECT(DISTINCT h.hostname) AS hosts,
                     COLLECT(DISTINCT h.platform) AS platforms
                RETURN username, host_count, hosts, platforms
                ORDER BY host_count DESC, username ASC
            `, userScope)
		rows, err := d.DB.Query(ctx, builtinQuery, mergeParams(filterParams, map[string]any{
			"builtin_users": catalog.BuiltinAccountList(),
		}))
		if err != nil {
			return 0, nil, fmt.Errorf("builtin account query: %w", err)
		}
		for _, rec := range rows {
			username := graphdb.AsString(rec["username"])
			if username == "" {
				continue
			}
			// USES edges carry no time dimension, so a built-in account
			// cannot be proven "new" — the window filter excludes it.
			if !seenCutoff.IsZero() {
				continue
			}
			hostCount := asInt(rec["host_count"])
			riskLevel := "low"
			riskReason := fmt.Sprintf("Risk is LOW: built-in account '%s' seen on %d host(s) - usually inert, but should be disabled or renamed.", username, hostCount)
			switch {
			case catalog.IsSuperuserAccount(username):
				riskLevel = "high"
				riskReason = fmt.Sprintf("Risk is HIGH: default superuser account '%s' present on %d host(s). Confirm it is locked to break-glass use and review recent activity.", username, hostCount)
			case hostCount >= 5:
				riskLevel = "medium"
				riskReason = fmt.Sprintf("Risk is MEDIUM: built-in account '%s' present on %d host(s) - disable or rename it and verify it is not used for logins.", username, hostCount)
			}
			if hostCountFilter != "all" && countFilterRejects(hostCountFilter, hostCount) {
				continue
			}
			// A built-in account always has exactly one affected user.
			if userCountFilter != "all" && countFilterRejects(userCountFilter, 1) {
				continue
			}
			if riskFilter == "all" || riskFilter == riskLevel {
				detections = append(detections, map[string]any{
					"id":             fmt.Sprintf("builtin_%d", counter),
					"software_name":  username,
					"display_name":   username + " (default account)",
					"software_type":  "Default Account",
					"risk_level":     riskLevel,
					"category":       "Default Accounts",
					"detection_type": "builtin_account",
					"host_count":     rec["host_count"],
					"affected_hosts": listOr(rec["hosts"]),
					"affected_users": []string{username},
					"platforms":      listOr(rec["platforms"]),
					"version":        "—",
					"recommendation": "Disable or rename default accounts and confirm they are not used for day-to-day work. Review recent activity on hosts where present.",
					"details":        fmt.Sprintf("Built-in account present on %d host(s).", hostCount),
					"risk_reason":    riskReason,
				})
				counter++
			}
		}
	}

	// ===== DETECTION 5: New-install swarms =====
	// A host that gained several new installs inside a short window is the
	// classic tool-drop / fresh-onboarding shape: worth a human look even
	// when every individual package looks innocent. Window is its own knob
	// (swarm_days, default 7) because it answers a different question than
	// the new_within_days table filter.
	swarmDays := httpx.ArgInt(r, "swarm_days", 7)
	if swarmDays > 0 && (detectionTypeFilter == "all" || detectionTypeFilter == "new_swarm") {
		swarmCutoff := time.Now().UTC().AddDate(0, 0, -swarmDays).
			Format("2006-01-02T15:04:05.000000+00:00")
		swarmQuery := fmt.Sprintf(`
                MATCH (h:Host)<-[io:INSTALLED_ON]-(s:Software)
                WHERE 1=1 %s AND io.first_seen >= $swarm_cutoff
                WITH h,
                     collect(DISTINCT s.name) AS names,
                     min(io.first_seen) AS first_seen,
                     max(io.last_seen) AS last_seen,
                     collect(DISTINCT io.source) AS channels
                WHERE size(names) >= %d
                RETURN h.hostname AS hostname, h.platform AS platform,
                       h.fleet_host_id AS fleet_host_id,
                       names, first_seen, last_seen, channels,
                       size(names) AS new_count
                ORDER BY new_count DESC, hostname ASC
            `, scope, minSwarmNewInstalls)
		rows, err := d.DB.Query(ctx, swarmQuery, mergeParams(filterParams, map[string]any{
			"swarm_cutoff": swarmCutoff,
		}))
		if err != nil {
			return 0, nil, fmt.Errorf("new-install swarm query: %w", err)
		}
		// No SQL LIMIT: row-level filters run below, and the 50-row cap is
		// applied to the filtered set — a SQL-side cap silently dropped
		// matching hosts ranked past #50.
		swarmShown := 0
		for _, rec := range rows {
			if swarmShown >= 50 {
				break
			}
			hostname := graphdb.AsString(rec["hostname"])
			if hostname == "" {
				continue
			}
			newCount := asInt(rec["new_count"])
			firstSeen := graphdb.AsString(rec["first_seen"])
			if !seenCutoff.IsZero() && !recentFirstSeen(firstSeen, seenCutoff) {
				continue
			}
			if hostCountFilter != "all" && countFilterRejects(hostCountFilter, 1) {
				continue
			}
			// A swarm finding names hosts, not users.
			if userCountFilter != "all" && countFilterRejects(userCountFilter, 0) {
				continue
			}
			if riskFilter == "all" || riskFilter == "high" {
				names := stringsOf(rec["names"])
				shown := names
				if len(shown) > 8 {
					shown = shown[:8]
				}
				ellipsis := ""
				if len(names) > 8 {
					ellipsis = ", …"
				}
				platforms := []any{}
				if p := graphdb.AsString(rec["platform"]); p != "" {
					platforms = append(platforms, p)
				}
				det := map[string]any{
					"id":             fmt.Sprintf("swarm_%d", counter),
					"software_name":  hostname,
					"display_name":   fmt.Sprintf("%d new installs on %s", newCount, hostname),
					"software_type":  "Fleet Activity",
					"risk_level":     "high",
					"category":       "Recent Activity",
					"detection_type": "new_swarm",
					"host_count":     1,
					"affected_hosts": []any{hostname},
					"affected_users": []string{},
					"platforms":      platforms,
					"version":        "—",
					"vendor":         "",
					"first_seen":     firstSeen,
					"last_seen":      graphdb.AsString(rec["last_seen"]),
					"channels":       channelList(rec["channels"]),
					"recommendation": fmt.Sprintf("Review each install first seen on %s in the last %d day(s); a burst of new tools is a tool-drop or fresh-onboarding shape.", hostname, swarmDays),
					"details":        fmt.Sprintf("%d software first seen on this host in the last %d day(s): %s%s", newCount, swarmDays, strings.Join(shown, ", "), ellipsis),
					"risk_reason":    fmt.Sprintf("Risk is HIGH: %d installs first appeared on this host within %d day(s) — verify each one was deliberate.", newCount, swarmDays),
				}
				// Give the graph jump a typed host seed so a swarm finding
				// deep-links to the host (host_<fleet_host_id>); absent when
				// the Host node has no fleet_host_id, and the UI then shows
				// no jump. Additive: no existing field changes.
				if fid := rec["fleet_host_id"]; fid != nil {
					det["host_fleet_id"] = fid
				}
				detections = append(detections, det)
				counter++
				swarmShown++
			}
		}
	}

	// ===== DETECTION 6: Rare titles next to bad titles =====
	// A rarely-installed title that shares hosts with high/critical-risk
	// software is the co-residence shape of a possible bundle or dropper:
	// the rare title deserves a human look even when its own intel is
	// thin. rare_max (default 2) is the "rare" knob; 0 turns the
	// detection off, like swarm_days.
	rareMax := httpx.ArgInt(r, "rare_max", 2)
	if rareMax > 0 && (detectionTypeFilter == "all" || detectionTypeFilter == "rare_next_to_bad") {
		// One pass over installed software with its host lists (bounded
		// by fleet size), then Go-side: the bad set is whatever the
		// high-risk classification flags (same patterns detection 2 uses
		// plus a stored critical/high risk_band); the signal set is the
		// rare titles sharing a host with the bad set.
		rows, err := d.DB.Query(ctx, fmt.Sprintf(`
                MATCH (s:Software)-[io:INSTALLED_ON]->(h:Host)
                WHERE 1=1 %s
                RETURN s.name AS name,
                       coalesce(s.display_name, s.name) AS display_name,
                       s.category AS db_category, s.wikidata_description AS db_desc,
                       s.sources AS db_sources,
                       s.vendor AS vendor, s.risk_band AS risk_band,
                       collect(DISTINCT h.hostname) AS hosts,
                       collect(DISTINCT h.platform) AS platforms,
                       COUNT(DISTINCT h) AS host_count,
                       min(io.first_seen) AS first_seen,
                       max(io.last_seen) AS last_seen,
                       collect(DISTINCT io.source) AS channels
            `, scope), filterParams)
		if err != nil {
			return 0, nil, fmt.Errorf("rare-next-to-bad query: %w", err)
		}
		badTitles := map[string][]string{}
		rareRows := []map[string]any{}
		for _, rec := range rows {
			name := graphdb.AsString(rec["name"])
			if name == "" {
				continue
			}
			// Same eligibility gate as the other software detectors:
			// OS plumbing and transitive deps are never a signal.
			if catalog.IsSystemPackage(name, stringsOf(rec["db_category"]), stringsOf(rec["db_sources"])) {
				continue
			}
			hosts := stringsOf(rec["hosts"])
			band := graphdb.AsString(rec["risk_band"])
			if catalog.MatchHighRiskCategory(name, graphdb.AsString(rec["display_name"]),
				stringsOf(rec["db_category"])) != "" || band == "high" || band == "critical" {
				badTitles[name] = hosts
				continue
			}
			if asInt(rec["host_count"]) <= int64(rareMax) {
				rareRows = append(rareRows, rec)
			}
		}
		type adjacency struct {
			rec   map[string]any
			bads  []string
			hosts []string
		}
		var flagged []adjacency
		for _, rec := range rareRows {
			// Row-level filters run before the adjacency sort+50 cap, so an
			// active filter selects from the full candidate set instead of
			// silently dropping matches ranked past the cap.
			if !seenCutoff.IsZero() && !recentFirstSeen(graphdb.AsString(rec["first_seen"]), seenCutoff) {
				continue
			}
			if hostCountFilter != "all" && countFilterRejects(hostCountFilter, asInt(rec["host_count"])) {
				continue
			}
			// A rare title's affected_users list is always empty here.
			if userCountFilter != "all" && countFilterRejects(userCountFilter, 0) {
				continue
			}
			// Same software-type vocabulary as the other software detectors;
			// the hardcoded "Software" this replaced matched no filter option,
			// so the UI filter silently kept every row.
			if !softwareTypeMatches(detectSoftwareType(graphdb.AsString(rec["name"]), stringsOf(rec["db_sources"])), softwareTypeFilter) {
				continue
			}
			hosts := stringsOf(rec["hosts"])
			a := adjacency{rec: rec}
			for badName, badHosts := range badTitles {
				if sharedHosts := catalog.IntersectStrings(hosts, badHosts); len(sharedHosts) > 0 {
					a.bads = append(a.bads, badName)
					a.hosts = append(a.hosts, sharedHosts...)
				}
			}
			if len(a.bads) > 0 {
				flagged = append(flagged, a)
			}
		}
		sort.Slice(flagged, func(i, j int) bool {
			if len(flagged[i].bads) != len(flagged[j].bads) {
				return len(flagged[i].bads) > len(flagged[j].bads)
			}
			return graphdb.AsString(flagged[i].rec["name"]) < graphdb.AsString(flagged[j].rec["name"])
		})
		if len(flagged) > 50 {
			flagged = flagged[:50]
		}
		for _, a := range flagged {
			rec := a.rec
			name := graphdb.AsString(rec["name"])
			firstSeen := graphdb.AsString(rec["first_seen"])
			rareHosts := asInt(rec["host_count"])
			softwareType := detectSoftwareType(name, stringsOf(rec["db_sources"]))
			// Every row this block emits is high-risk, so a medium/low risk
			// lens hides all of them — the same gate the other detectors use.
			// (seenCutoff / host_count / user_count / software_type were
			// applied to the full candidate set before the cap above.)
			if riskFilter != "all" && riskFilter != "high" {
				continue
			}
			sort.Strings(a.bads)
			shownBad := a.bads
			if len(shownBad) > 6 {
				shownBad = shownBad[:6]
			}
			ellipsis := ""
			if len(a.bads) > 6 {
				ellipsis = ", …"
			}
			shownHosts := a.hosts
			if len(shownHosts) > 6 {
				shownHosts = shownHosts[:6]
			}
			detections = append(detections, map[string]any{
				"id":             fmt.Sprintf("rare_next_%d", counter),
				"software_name":  name,
				"display_name":   fmt.Sprintf("%s sits next to %s on %d host(s)", name, strings.Join(shownBad, ", "), rareHosts),
				"software_type":  softwareType,
				"risk_level":     "high",
				"category":       "Co-residence Risk",
				"detection_type": "rare_next_to_bad",
				"host_count":     rareHosts,
				"affected_hosts": listOr(rec["hosts"]),
				"affected_users": []string{},
				"platforms":      stringsOf(rec["platforms"]),
				"version":        "—",
				"vendor":         graphdb.AsString(rec["vendor"]),
				"first_seen":     firstSeen,
				"last_seen":      graphdb.AsString(rec["last_seen"]),
				"channels":       channelList(rec["channels"]),
				"recommendation": fmt.Sprintf("Verify %s on %s: a rare title sharing hosts with flagged software (%s%s) is a bundle/dropper shape.", name, strings.Join(shownHosts, ", "), strings.Join(shownBad, ", "), ellipsis),
				"details":        fmt.Sprintf("Installed on %d host(s) fleet-wide, next to flagged software: %s%s", rareHosts, strings.Join(shownBad, ", "), ellipsis),
				"risk_reason":    fmt.Sprintf("Risk is HIGH: rare title co-resident with %d flagged title(s) — review before the next install wave.", len(a.bads)),
			})
			counter++
		}
	}

	// ===== DETECTION 7: Shadow AI =====
	// Software classified into an AI capability class (enrich.IsAICategory — the
	// same vocabulary the risk scorer uses, so the two never disagree). The
	// anomaly is a fleet-wide AI footprint: how many hosts, how many distinct AI
	// tools, and the data-flow class (cloud LLM / coding agent / local model) —
	// scope §4 "quantified per host". Risk rides the node's persisted risk band
	// (an AI tool's capability already feeds its score); unscored nodes default
	// to medium because an unmanaged AI tool sends prompts/credentials/code off-host.
	if detectionTypeFilter == "all" || detectionTypeFilter == "shadow_ai" {
		aiQuery := fmt.Sprintf(`
                MATCH (s:Software)-[io:INSTALLED_ON]->(h:Host)
                WHERE 1=1 %s
                OPTIONAL MATCH (s)-[:IN_CATEGORY]->(cat:Category)
                WITH s.name AS software_name,
                     coalesce(s.display_name, s.name) AS display_name,
                     s.last_version AS version,
                     s.category AS db_category, s.wikidata_description AS db_desc,
                     s.sources AS db_sources,
                     s.risk_band AS ext_band, s.risk_score AS ext_score,
                     coalesce(s.is_builtin, false) AS ext_builtin,
                     s.vendor AS vendor,
                     min(io.first_seen) AS first_seen,
                     max(io.last_seen) AS last_seen,
                     collect(DISTINCT io.source) AS channels,
                     collect(DISTINCT cat.bucket) AS buckets,
                     COUNT(DISTINCT h) AS host_count,
                     COLLECT(DISTINCT h.hostname) AS hosts,
                     COLLECT(DISTINCT h.platform) AS platforms
                RETURN software_name, display_name, version, host_count, hosts, platforms,
                       db_category, db_desc, db_sources, ext_band, ext_score, ext_builtin, buckets,
                       vendor, first_seen, last_seen, channels
                ORDER BY host_count DESC, display_name ASC
            `, scope)
		rows, err := d.DB.Query(ctx, aiQuery, filterParams)
		if err != nil {
			return 0, nil, fmt.Errorf("shadow-ai query: %w", err)
		}
		// One pass: keep the AI nodes and gather their names for the batched
		// user lookup. The footprint summary is built AFTER the row-level
		// filters below, so the summary and the rows can never disagree.
		aiNames := make([]string, 0, len(rows))
		type aiNode struct {
			rec    map[string]any
			subcat string
			flow   string
		}
		var aiNodes []aiNode
		for _, rec := range rows {
			name := graphdb.AsString(rec["software_name"])
			cats := stringsOf(rec["db_category"])
			if catalog.IsSystemPackage(name, cats, stringsOf(rec["db_sources"])) {
				continue
			}
			sub := mostSpecificAICategory(cats)
			if sub == "" {
				continue
			}
			aiNodes = append(aiNodes, aiNode{rec, sub, aiFlowClass(sub)})
			aiNames = append(aiNames, name)
		}
		usersByName, err := h.usersBySoftware(ctx, aiNames, userScope, filterParams)
		if err != nil {
			return 0, nil, err
		}
		totalHostsRow, terr := d.DB.Single(ctx, "MATCH (h:Host) RETURN count(h) AS c", nil)
		if terr != nil {
			return 0, nil, fmt.Errorf("shadow-ai fleet total: %w", terr)
		}

		// keptAI collects the AI nodes that survive the row-level filters;
		// the footprint summary below is built from it, so the summary and
		// the table rows can never disagree under an active filter.
		var keptAI []aiNode
		for _, n := range aiNodes {
			rec := n.rec
			name := graphdb.AsString(rec["software_name"])
			hostCount := asInt(rec["host_count"])
			users := usersOrEmpty(usersByName[name])
			// Risk: persisted band wins (an AI tool's capability already feeds its
			// score); unscored AI tools default to medium. Built-ins take the higher.
			riskLevel := "medium"
			riskReason := "Risk is MEDIUM: an AI tool sends prompts, credentials or code to a third-party API or a local model; an unmanaged install is an uncontrolled data flow."
			if band, ok := rec["ext_band"].(string); ok {
				if lvl, ok := extBandToLevel[band]; ok && (!truthy(rec["ext_builtin"]) || levelRank[lvl] > levelRank[riskLevel]) {
					riskLevel = lvl
					riskReason = fmt.Sprintf("Risk is %s from the persisted risk score (%s/100, band %s). An AI tool sends prompts, credentials or code to a third-party API or a local model.",
						strings.ToUpper(riskLevel), pyStr(rec["ext_score"]), band)
				}
			}
			if hostCountFilter != "all" && countFilterRejects(hostCountFilter, hostCount) {
				continue
			}
			if userCountFilter != "all" && countFilterRejects(userCountFilter, int64(len(users))) {
				continue
			}
			softwareType := detectSoftwareType(name, stringsOf(rec["db_sources"]))
			if !softwareTypeMatches(softwareType, softwareTypeFilter) {
				continue
			}
			if !seenCutoff.IsZero() && !recentFirstSeen(rec["first_seen"], seenCutoff) {
				continue
			}
			if riskFilter == "all" || riskFilter == riskLevel {
				detections = append(detections, map[string]any{
					"id":             fmt.Sprintf("shadow_ai_%d", counter),
					"software_name":  rec["software_name"],
					"display_name":   or(rec["display_name"], rec["software_name"]),
					"software_type":  softwareType,
					"risk_level":     riskLevel,
					"risk_band":      or(rec["ext_band"], ""),
					"risk_score":     rec["ext_score"],
					"category":       "Shadow AI",
					"db_category":    rec["db_category"],
					"ai_subcategory": n.subcat,
					"data_flow":      n.flow,
					"detection_type": "shadow_ai",
					"host_count":     rec["host_count"],
					"affected_hosts": listOr(rec["hosts"]),
					"affected_users": users,
					"platforms":      listOr(rec["platforms"]),
					"version":        or(rec["version"], "Unknown"),
					"vendor":         or(rec["vendor"], ""),
					"first_seen":     or(rec["first_seen"], ""),
					"last_seen":      or(rec["last_seen"], ""),
					"channels":       channelList(rec["channels"]),
					"recommendation": fmt.Sprintf("Verify this AI tool is authorized. %s Installed on %d host(s); confirm a data-flow review before wider rollout.", aiFlowReason(n.flow), hostCount),
					"details":        fmt.Sprintf("AI tool (%s, %s data flow) installed on %d host(s).", n.subcat, n.flow, hostCount),
					"risk_reason":    riskReason,
				})
				counter++
				keptAI = append(keptAI, n)
			}
		}
		// The footprint summary rides the response so the Fleet Posture Report can
		// show a per-host AI footprint without re-deriving it. Built from the
		// surviving rows only (fleet_hosts stays the global denominator).
		aiHosts := map[string]struct{}{}
		aiUserSet := map[string]struct{}{}
		cloudFlow, agentFlow, localFlow := 0, 0, 0
		for _, n := range keptAI {
			for _, hh := range stringsOf(n.rec["hosts"]) {
				aiHosts[hh] = struct{}{}
			}
			for _, u := range stringsOf(usersByName[graphdb.AsString(n.rec["software_name"])]) {
				aiUserSet[u] = struct{}{}
			}
			switch n.flow {
			case "cloud":
				cloudFlow++
			case "agent":
				agentFlow++
			default:
				localFlow++
			}
		}
		shadowAISummary = map[string]any{
			"ai_tool_count":   len(keptAI),
			"hosts_with_ai":   len(aiHosts),
			"users_with_ai":   len(aiUserSet),
			"fleet_hosts":     asInt(or(totalHostsRow["c"], 0)),
			"cloud_llm_tools": cloudFlow,
			"coding_agents":   agentFlow,
			"local_models":    localFlow,
		}
	}

	// ===== Software-type scope =====
	// ?software_type= narrows the table to detections of that exact type.
	// Detections that name no software (built-in accounts, swarms) carry a
	// type outside the software vocabulary, so an active filter drops them —
	// otherwise selecting a type in the UI would leave those rows untouched.
	// The per-block checks stay: they skip the expensive user lookups too.
	detections = applySoftwareTypeScope(detections, softwareTypeFilter)

	// ===== B1 software-side scope =====
	// ?category/?family/?vendor/?kinds/?source narrow the detections to the
	// scoped software names — the same resolver /api/graph/full uses. Rows
	// about users (builtin accounts) or hosts (swarms) name nothing in the
	// software set, so an active scope drops them, like the graph view.
	if swNames, _, swActive, serr := hostfilter.ResolveSoftwareScope(ctx, d.DB, r.URL.Query()); serr != nil {
		return 0, nil, fmt.Errorf("software scope: %w", serr)
	} else if swActive {
		inScope := make(map[string]struct{}, len(swNames))
		for _, n := range swNames {
			inScope[n] = struct{}{}
		}
		kept := make([]map[string]any, 0, len(detections))
		for _, det := range detections {
			// Built-in account and swarm rows reuse software_name for a
			// username/hostname; never let a same-named scoped software title
			// keep those non-software detections.
			dt := pyStr(det["detection_type"])
			if dt == "builtin_account" || dt == "new_swarm" {
				continue
			}
			if name, ok := det["software_name"].(string); ok {
				if _, ok := inScope[name]; ok {
					kept = append(kept, det)
				}
			}
		}
		detections = kept
	}

	// The AI footprint summary must describe the same surviving rows as the
	// table: recompute it after the software_type and B1 software-scope
	// filters so filtered responses cannot report fleet-wide AI counts.
	if shadowAISummary != nil {
		aiTools := 0
		aiHosts := map[string]struct{}{}
		aiUserSet := map[string]struct{}{}
		cloudFlow, agentFlow, localFlow := 0, 0, 0
		for _, det := range detections {
			if pyStr(det["detection_type"]) != "shadow_ai" {
				continue
			}
			aiTools++
			for _, hh := range stringValues(det["affected_hosts"]) {
				aiHosts[hh] = struct{}{}
			}
			for _, u := range stringValues(det["affected_users"]) {
				aiUserSet[u] = struct{}{}
			}
			switch pyStr(det["data_flow"]) {
			case "cloud":
				cloudFlow++
			case "agent":
				agentFlow++
			default:
				localFlow++
			}
		}
		shadowAISummary["ai_tool_count"] = aiTools
		shadowAISummary["hosts_with_ai"] = len(aiHosts)
		shadowAISummary["users_with_ai"] = len(aiUserSet)
		shadowAISummary["cloud_llm_tools"] = cloudFlow
		shadowAISummary["coding_agents"] = agentFlow
		shadowAISummary["local_models"] = localFlow
	}

	// ===== Rank by risk, not rarity alone (I4) =====
	// Findings were appended in detection-type order with the outlier list
	// sorted by host_count. Surface the most dangerous first: coarse triage
	// level, then the persisted 0-100 risk score, then rarest, then name.
	// Detections that name no software (built-in accounts, swarms) carry no
	// risk_score, so they rank by level alone.
	sort.SliceStable(detections, func(i, j int) bool {
		di, dj := detections[i], detections[j]
		ri, rj := levelRank[pyStr(di["risk_level"])], levelRank[pyStr(dj["risk_level"])]
		if ri != rj {
			return ri > rj
		}
		si, sj := asInt(di["risk_score"]), asInt(dj["risk_score"])
		if si != sj {
			return si > sj
		}
		hi, hj := asInt(di["host_count"]), asInt(dj["host_count"])
		if hi != hj {
			return hi < hj
		}
		return pyStr(di["software_name"]) < pyStr(dj["software_name"])
	})

	// ===== Summary =====
	var high, medium, low int
	hostSet, userSet := map[string]struct{}{}, map[string]struct{}{}
	riskDistribution := map[string]any{}
	for _, det := range detections {
		switch det["risk_level"] {
		case "high":
			high++
		case "medium":
			medium++
		case "low":
			low++
		}
		// affected_hosts arrives as []any from Memgraph queries and as
		// []string from Go-built rows; accept both rather than silently
		// dropping one shape from the summary.
		for _, x := range stringValues(det["affected_hosts"]) {
			hostSet[x] = struct{}{}
		}
		for _, u := range stringValues(det["affected_users"]) {
			userSet[u] = struct{}{}
		}
		cat := det["category"].(string)
		n, _ := riskDistribution[cat].(int)
		riskDistribution[cat] = n + 1
	}
	summary := map[string]any{
		"total_detections": len(detections),
		"high_risk":        high,
		"medium_risk":      medium,
		"low_risk":         low,
		"affected_hosts":   len(hostSet),
		"affected_users":   len(userSet),
	}
	h.log().Info(fmt.Sprintf("Shadow IT scan (team: %s, platform: %s): %d detections", teamFilter, platformFilter, len(detections)))

	resp := map[string]any{
		"summary":           summary,
		"detections":        detections,
		"risk_distribution": riskDistribution,
		"filters": map[string]any{
			"team":            teamFilter,
			"platform":        platformFilter,
			"risk":            riskFilter,
			"detection_type":  detectionTypeFilter,
			"software_type":   softwareTypeFilter,
			"host_count":      hostCountFilter,
			"user_count":      userCountFilter,
			"new_within_days": httpx.ArgInt(r, "new_within_days", 0),
		},
	}
	if shadowAISummary != nil {
		resp["shadow_ai_summary"] = shadowAISummary
	}
	return http.StatusOK, resp, nil
}

// applySoftwareTypeScope keeps only detections whose software_type equals the
// filter ("all" keeps everything). Centralized so no detection block — current
// or future — can bypass the UI's Software Type select.
func applySoftwareTypeScope(detections []map[string]any, filter string) []map[string]any {
	if filter == "all" {
		return detections
	}
	kept := make([]map[string]any, 0, len(detections))
	for _, det := range detections {
		if softwareTypeMatches(pyStr(det["software_type"]), filter) {
			kept = append(kept, det)
		}
	}
	return kept
}

func usersOrEmpty(u []string) []string {
	if u == nil {
		return []string{}
	}
	return u
}

// stringValues normalizes a slice-shaped JSON field that may be []any,
// []string or nil into a string slice for summary aggregation.
func stringValues(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s := pyStr(x); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// aiFlowClass buckets an AI tool's data flow (scope §4: "cloud LLM vs local
// model vs coding agent"). It takes the matched AI subcategory (the specific
// category that made this software an AI tool), not the parent "AI Tool"
// bucket: a coding agent ships code, an LLM/chat tool sends prompts to a
// third-party API, and anything else (local runtimes, image gen) is a local
// model.
func aiFlowClass(subcategory string) string {
	switch subcategory {
	case "AI Coding Agent", "AI Agent":
		return "agent"
	case "AI Assistant", "LLM":
		return "cloud"
	default:
		return "local"
	}
}

// aiFlowReason is the one-line why behind a data-flow class.
func aiFlowReason(flow string) string {
	switch flow {
	case "cloud":
		return "Cloud LLM / chat tool — prompts may leave the host to a third-party API."
	case "agent":
		return "AI coding agent — can read, write and ship code from the host."
	default:
		return "Local model / generative tool — runs on-host but still an unmanaged AI capability."
	}
}

// mostSpecificAICategory returns the most specific AI category on a node, or ""
// when it carries no AI category. A node's category list usually holds the
// generic "AI Tool" plus a specific sub-class (AI Coding Agent, AI Assistant,
// LLM, AI Agent, …); the sub-class is what says what the tool actually does, so
// it wins over the generic parent for the data-flow classification. Specificity
// order: coding agent > agent > assistant > LLM > ML > generative > plain AI.
func mostSpecificAICategory(cats []string) string {
	rank := map[string]int{
		"AI Coding Agent": 7, "AI Agent": 6, "AI Assistant": 5,
		"LLM": 4, "Machine Learning": 3, "Generative AI": 2, "AI Tool": 1,
	}
	best, bestRank := "", 0
	for _, c := range cats {
		if !enrich.IsAICategory(c) {
			continue
		}
		if r, ok := rank[c]; ok && r > bestRank {
			best, bestRank = c, r
		}
	}
	return best
}

// sensitiveBucketOf returns the first security-sensitive derived bucket in
// buckets, or "" when none is sensitive.
func sensitiveBucketOf(buckets []string) string {
	for _, b := range buckets {
		if catalog.IsSensitiveBucket(b) {
			return b
		}
	}
	return ""
}

func recommendationFor(category string) string {
	if r, ok := recommendations[category]; ok {
		return r
	}
	return "Review and verify authorization"
}
