package enrich

// V3 per-source health (docs/enrichment-scope.md §5 V3): "a source that dies
// must read as 'source down', never as 'data missing'". Every enrichment source
// that reaches the network records its last healthy response and last failure
// here; the leader flushes a snapshot into the status file on every tick, and
// the enricher status endpoint + panel surface it. In-repo sources (catalog,
// AI seed list) cannot go down and are deliberately not tracked.
//
// The health convention mirrors the resolvers' own transient/miss split:
//   - a protocol-valid response (HTTP 200 with a parseable body) is healthy;
//   - a definitive item miss (404 — the source answered, the item simply is
//     not there) records reachability as healthy: a source that only ever
//     404s must not read as "not seen yet";
//   - network errors, timeouts, other 4xx, 5xx, 429s and unparseable bodies
//     are failures.
//
// A source is "down" after downAfterFailures consecutive failures and merely
// "degraded" while it is still recovering. Cached-index sources (cask, winget)
// only record a failure when a refresh is actually attempted and fails, so a
// fresh cache never false-alarms; a persistent outage climbs to "down".

import (
	"fmt"
	"sync"
	"time"
)

// sourceState is one source's persisted health. Timestamps are RFC3339 UTC so
// they sort and round-trip through the status file unchanged.
type sourceState struct {
	LastOK      string `json:"last_ok,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	LastErrorAt string `json:"last_error_at,omitempty"`
	Failures    int    `json:"failures"`
}

// observedSources are the network sources whose health is tracked, in the
// order the panel lists them.
var observedSources = []string{
	"vscode_marketplace",
	"homebrew_formula",
	"homebrew_cask",
	"winget",
	"wikipedia",
}

// downAfterFailures is the consecutive-failure count at which a source reads
// as "down" instead of "degraded". Live sources are queried every tick
// (default 300s), so an outage of ~15 minutes pages as "down".
const downAfterFailures = 3

var (
	srcHealthMu   sync.Mutex
	srcHealthData = map[string]*sourceState{}
)

func srcStateLocked(source string) *sourceState {
	st, ok := srcHealthData[source]
	if !ok {
		st = &sourceState{}
		srcHealthData[source] = st
	}
	return st
}

// srcMarkOK records a healthy response from source and clears its failure run.
func srcMarkOK(source string) {
	srcHealthMu.Lock()
	defer srcHealthMu.Unlock()
	st := srcStateLocked(source)
	st.LastOK = time.Now().UTC().Format(time.RFC3339)
	st.LastError = ""
	st.LastErrorAt = ""
	st.Failures = 0
}

// srcMarkError records a failed attempt against source.
func srcMarkError(source string, err any) {
	srcHealthMu.Lock()
	defer srcHealthMu.Unlock()
	st := srcStateLocked(source)
	st.LastError = fmt.Sprint(err)
	st.LastErrorAt = time.Now().UTC().Format(time.RFC3339)
	st.Failures++
}

// srcSnapshot is the plain-map form written into the status file.
func srcSnapshot() map[string]any {
	srcHealthMu.Lock()
	defer srcHealthMu.Unlock()
	out := make(map[string]any, len(srcHealthData))
	for src, st := range srcHealthData {
		out[src] = map[string]any{
			"last_ok":       st.LastOK,
			"last_error":    st.LastError,
			"last_error_at": st.LastErrorAt,
			"failures":      st.Failures,
		}
	}
	return out
}

// srcRestore seeds the tracker from a previous status file so a redeploy does
// not erase a "down" history — health must survive the restart that would
// otherwise make every dead source look brand-new.
func srcRestore(raw any) {
	m, ok := raw.(map[string]any)
	if !ok {
		return
	}
	srcHealthMu.Lock()
	defer srcHealthMu.Unlock()
	for src, v := range m {
		row, ok := v.(map[string]any)
		if !ok {
			continue
		}
		st := srcStateLocked(src)
		st.LastOK = jsonString(row["last_ok"])
		st.LastError = jsonString(row["last_error"])
		st.LastErrorAt = jsonString(row["last_error_at"])
		st.Failures = healthInt(row["failures"])
	}
}

// SourceHealthView is the read-time shape the API and panel consume: it derives
// the human status and the age from the persisted timestamps fresh at request
// time, rather than freezing them at the last 300s status-file flush.
func SourceHealthView(raw any) map[string]any {
	persisted := map[string]map[string]any{}
	if m, ok := raw.(map[string]any); ok {
		for src, v := range m {
			if row, ok := v.(map[string]any); ok {
				persisted[src] = row
			}
		}
	}
	now := time.Now()
	out := make(map[string]any, len(observedSources))
	for _, src := range observedSources {
		out[src] = formatSourceHealth(persisted[src], now)
	}
	return out
}

func formatSourceHealth(row map[string]any, now time.Time) map[string]any {
	lastOK := jsonString(row["last_ok"])
	lastErr := jsonString(row["last_error"])
	lastErrAt := jsonString(row["last_error_at"])
	failures := healthInt(row["failures"])

	tOK, okOK := parseRFC3339(lastOK)
	tErr, okErr := parseRFC3339(lastErrAt)

	status := "unknown"
	switch {
	case okErr && (!okOK || tErr.After(tOK)):
		// The most recent event is a failure.
		if failures >= downAfterFailures {
			status = "down"
		} else {
			status = "degraded"
		}
	case okOK:
		status = "ok"
	}

	var age any
	if okOK {
		age = int64(now.Sub(tOK).Seconds())
	}
	return map[string]any{
		"status":        status,
		"last_ok":       nilIfEmpty(lastOK),
		"last_error":    nilIfEmpty(lastErr),
		"last_error_at": nilIfEmpty(lastErrAt),
		"failures":      failures,
		"age_seconds":   age,
	}
}

func parseRFC3339(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

func jsonString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// healthInt reads a count that may arrive as a JSON float64 (the status file)
// or a Go int (in-process callers), so the exported view is robust at its
// boundary rather than assuming one representation.
func healthInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	}
	return 0
}
