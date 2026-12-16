// Package enrich ports webviz/enrich_worker.py (the leader-elected Wikipedia
// enricher) and categorize_software.py (catalog -> Wikipedia lookup chain,
// run_categorization, the `fleethound categorize` CLI). Owner: agent D.
package enrich

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/karmine05/fleet-hound/internal/app"
	"github.com/karmine05/fleet-hound/internal/catalog"
	"github.com/karmine05/fleet-hound/internal/config"
	"github.com/karmine05/fleet-hound/internal/graphdb"
	"github.com/karmine05/fleet-hound/internal/workerutil"
)

// Options are start_worker's keyword arguments.
type Options struct {
	IntervalSec int // 300
	BatchSize   int // 25
	Parallelism int // 4
	LockPath    string
	TriggerPath string
	StatusPath  string // <CONFIG_DIR>/enricher_status.json
	Enabled     bool
}

func (o *Options) defaults() {
	if o.IntervalSec == 0 {
		o.IntervalSec = 300
	}
	if o.BatchSize == 0 {
		o.BatchSize = 25
	}
	if o.LockPath == "" {
		o.LockPath = config.ConfigPath(".enricher.lock")
	}
	if o.TriggerPath == "" {
		o.TriggerPath = config.ConfigPath(".enricher.trigger")
	}
	if o.StatusPath == "" {
		o.StatusPath = config.ConfigPath("enricher_status.json")
	}
}

const (
	// Never-attempted items lead (categorization_attempts is absent/0 only for
	// them), then rarest first. The coalesce on sources matches the CLI's
	// candidate query: very old rows may carry no sources at all. No LIMIT —
	// the Go side applies IsSystemPackage and trims to the batch.
	cypherPickUncategorized = `
                MATCH (s:Software)
                WHERE s.category IS NULL
                  AND any(x IN coalesce(s.sources, []) WHERE x IN $eligible)
                  AND coalesce(s.kind, '') <> 'browser_extension' AND coalesce(s.kind, '') <> 'ide_extension'
                  AND (s.last_categorization_attempt_iso IS NULL
                       OR s.last_categorization_attempt_iso < $cutoff_iso)
                MATCH (s)-[:INSTALLED_ON]->(h:Host)
                WITH s, COUNT(DISTINCT h) AS host_count
                RETURN s.name AS name, coalesce(s.sources, []) AS sources,
                       host_count
                ORDER BY coalesce(s.categorization_attempts, 0) ASC, host_count ASC
                `
	cypherMarkMiss = `
                MATCH (s:Software {name: $name})
                SET s.last_categorization_attempt_iso = $now_iso,
                    s.categorization_attempts = coalesce(s.categorization_attempts, 0) + 1
                `
	cypherWriteEnriched = `
                MATCH (s:Software {name: $name})
                SET s.category = $category,
                    s.wikidata_description = coalesce($desc, s.wikidata_description),
                    s.last_categorized = datetime(),
                    s.enrich_gate_passed = true,
                    s.categorization_source = $source,
                    s.vendor = coalesce($vendor, s.vendor),
                    s.license = coalesce($license, s.license),
                    s.homepage = coalesce($homepage, s.homepage)
                `
	cypherQueueTotals = `
                MATCH (s:Software)
                WITH s, s.category IS NOT NULL AS has_cat,
                     (coalesce(s.kind, '') = 'browser_extension' OR coalesce(s.kind, '') = 'ide_extension') AS is_ext,
                     any(x IN coalesce(s.sources, []) WHERE x IN $eligible) AS eligible
                WITH count(s) AS total,
                     sum(CASE WHEN has_cat THEN 1 ELSE 0 END) AS categorized,
                     sum(CASE WHEN NOT has_cat AND is_ext THEN 1 ELSE 0 END) AS extensions,
                     sum(CASE WHEN NOT has_cat AND NOT is_ext AND NOT eligible THEN 1 ELSE 0 END) AS out_of_scope,
                     sum(CASE WHEN NOT has_cat AND NOT is_ext AND eligible THEN 1 ELSE 0 END) AS candidates
                RETURN total, categorized, extensions, out_of_scope, candidates`
	cypherQueueRows = `
                MATCH (s:Software)
                WHERE s.category IS NULL
                  AND coalesce(s.kind, '') <> 'browser_extension' AND coalesce(s.kind, '') <> 'ide_extension'
                  AND any(x IN coalesce(s.sources, []) WHERE x IN $eligible)
                RETURN s.name AS name, coalesce(s.sources, []) AS sources,
                       s.last_categorization_attempt_iso AS attempt`
)

func nowISO() string { return app.PyISO(time.Now()) }

func cutoffISO() string {
	return app.PyISO(time.Now().Add(-time.Duration(FailureCooldownDays()) * 24 * time.Hour))
}

// nilIfEmpty maps Go "" back to python None for Cypher parameters.
func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nonNil keeps an empty category list as [] (python `list(c) if c else []`).
func nonNil(c []string) []string {
	if c == nil {
		return []string{}
	}
	return c
}

// pickUncategorized returns up to batchSize names worth an attempt. The
// IsSystemPackage filter is the categorize CLI's (selectCandidates) — the
// worker used to skip it and burned attempts, and the 7-day failure cooldown,
// on hundreds of system packages Wikipedia will never know. cutoff selects
// the cooldown window: the normal 7-day failure cooldown, or the short
// forceRecheckWindow for a manual "Run now" pass. exclude skips names already
// attempted in the current forced pass (transient failures are not stamped,
// so without it the same names would be retried inside one press).
// Never-attempted items lead.
func pickUncategorized(ctx context.Context, db *graphdb.DB, batchSize int, cutoff string, exclude map[string]bool) []item {
	rows, err := db.Query(ctx, cypherPickUncategorized, map[string]any{
		"eligible": catalog.ShadowITSourceList(),
		// Misses are stamped with an attempt time; without this cooldown the
		// same rarest-N misses are re-picked forever.
		"cutoff_iso": cutoff,
	})
	if err != nil {
		if graphdb.IsRetryable(err) {
			slog.Warn("enricher: pick_uncategorized transient error", "err", err)
		} else {
			slog.Error("enricher: pick_uncategorized failed", "err", err)
		}
		return nil
	}
	var items []item
	seen := map[string]bool{}
	for _, r := range rows {
		if len(items) >= batchSize {
			break
		}
		name, ok := r["name"].(string)
		if !ok || name == "" || seen[name] || exclude[name] {
			continue
		}
		seen[name] = true
		srcs := catalog.SourcesFrom(r["sources"])
		if catalog.IsSystemPackage(name, nil, srcs) {
			continue
		}
		items = append(items, item{name: name, sources: srcs})
	}
	return items
}

func markMiss(ctx context.Context, db *graphdb.DB, name string) {
	if _, err := db.Exec(ctx, cypherMarkMiss, map[string]any{"name": name, "now_iso": nowISO()}); err != nil {
		slog.Warn("enricher: mark_miss failed", "name", name, "err", err)
	}
}

func writeEnriched(ctx context.Context, db *graphdb.DB, name string, cats []string, desc string, meta enrichMeta) bool {
	_, err := db.Exec(ctx, cypherWriteEnriched, map[string]any{
		"name": name, "category": nonNil(cats), "desc": nilIfEmpty(desc),
		"source":   meta.source,
		"vendor":   nilIfEmpty(meta.vendor),
		"license":  nilIfEmpty(meta.license),
		"homepage": nilIfEmpty(meta.homepage),
	})
	if err != nil {
		if graphdb.IsRetryable(err) {
			slog.Warn("enricher: write enriched transient error", "name", name, "err", err)
		} else {
			slog.Error("enricher: write enriched failed", "name", name, "err", err)
		}
		return false
	}
	return true
}

// lookupItem is the full chain: curated catalog → source-keyed resolvers →
// Wikipedia REST. Resolvers precede Wikipedia because they match on a precise
// key (publisher.name, formula token) and mis-resolve far less often than
// Wikipedia title heuristics; a resolver miss falls through, preserving
// today's behaviour.
//
// Fleet names carry installer noise ("greenshot 1.3.315", "veracrypt setup.exe",
// "adobe acrobat dc (64-bit)") that exact-key resolvers and Wikipedia titles
// never match verbatim, so the chain retries with the noise stripped. The
// literal name always goes first: stripping is a fallback, never a rewrite.
func lookupItem(ctx context.Context, it item, client *http.Client) (result, []string, string, enrichMeta) {
	// The AI seed list (aiseed.go) is a curated in-repo source: its categories
	// are ADDITIVE to whatever the chain returns, and when the chain knows
	// nothing at all, a seed hit still categorizes the item — known AI tools
	// must never sit in the uncategorized pool just because Wikipedia has no
	// article (docs/enrichment-scope.md S9).
	seedCats, isAI := classifyAISeed(it.name)
	for _, name := range nameVariants(it.name) {
		if cats, desc, ok := catalog.Lookup(name); ok {
			return resultHit, mergeCats(cats, seedCats), desc, enrichMeta{source: "catalog"}
		}
		if r, ok := resolveBySource(ctx, withName(it, name), client); ok {
			return resultHit, mergeCats(r.cats, seedCats), r.desc, r.meta
		}
	}
	var lastRes result
	for _, name := range nameVariants(it.name) {
		res, cats, desc := wikiSummary(ctx, name, client)
		if res == resultHit {
			return resultHit, mergeCats(cats, seedCats), desc, enrichMeta{source: "wikipedia"}
		}
		if res == resultTransient {
			// Backoff applies: don't spend a second lookup on a rate-limited
			// or 5xx'd Wikipedia; retry the whole chain next cycle.
			return res, cats, desc, enrichMeta{source: "wikipedia"}
		}
		lastRes = res
	}
	if isAI {
		return resultHit, seedCats, "", enrichMeta{source: "ai_seed_list"}
	}
	return lastRes, nil, "", enrichMeta{source: "wikipedia"}
}

// withName returns a copy of it whose resolver lookups use name instead.
func withName(it item, name string) item {
	it.name = name
	return it
}

var (
	noiseArchRE = regexp.MustCompile(`(?i)\s*\((64-bit|32-bit|x86|x64|universal)\)\s*$`)
	noiseVerRE  = regexp.MustCompile(`(?i)\s+(?:version\s+)?v?\d+(?:\.\d+)+(?:[-+.][\w.]+)*\s*$`)
	noiseInstRE = regexp.MustCompile(`(?i)\s+(setup|installer|uninstall)\s*$`)
	noiseExtRE  = regexp.MustCompile(`(?i)\.(exe|dll|msi|msu|cpl|app)\s*$`)
)

// stripNameNoise trims trailing installer/version noise so exact-key resolvers
// get a chance: "greenshot 1.3.315" -> "greenshot", "veracrypt setup.exe" ->
// "veracrypt", "python 3.13.15 (64-bit)" -> "python". Conservative on purpose:
// only trailing arch parentheticals, version tails, installer words and binary
// extensions; mid-name numbers ("visual c++ 2015-2022 redistributable") and
// single trailing digits are left alone.
func stripNameNoise(name string) string {
	s := strings.TrimSpace(name)
	for i := 0; i < 4; i++ {
		t := s
		t = noiseExtRE.ReplaceAllString(t, "")
		t = noiseInstRE.ReplaceAllString(t, "")
		t = noiseVerRE.ReplaceAllString(t, "")
		t = noiseArchRE.ReplaceAllString(t, "")
		t = strings.TrimSpace(t)
		if t == s {
			return t
		}
		s = t
	}
	return s
}

// nameVariants returns the lookup keys to try, most literal first.
func nameVariants(name string) []string {
	v := []string{name}
	if s := stripNameNoise(name); s != "" && s != name {
		v = append(v, s)
	}
	return v
}

// statusFile is the on-disk shape; field order matches the python dict.
type statusFile struct {
	Enabled               bool  `json:"enabled"`
	Running               bool  `json:"running"`
	ForcedActive          bool  `json:"forced_active"`
	LastTickISO           any   `json:"last_tick_iso"`
	ItemsCategorizedTotal int64 `json:"items_categorized_total"`
	LastError             any   `json:"last_error"`
	Sources               any   `json:"sources,omitempty"` // V3 per-source health snapshot
}

// sharedStatus is _SharedStatus: in-process state mirrored to the status file
// for cross-process reads.
type sharedStatus struct {
	path string
	mu   sync.Mutex
	st   statusFile
}

func newSharedStatus(path string, enabled bool) *sharedStatus {
	prior := workerutil.ReadJSONMap(path)
	// V3: seed the source-health tracker from the previous status file so a
	// redeploy does not make a dead source look fresh (health survives restart).
	srcRestore(prior["sources"])
	// Deliberately not flushed here: only the leader writes, so non-leaders
	// never trample the leader's running=true.
	return &sharedStatus{path: path, st: statusFile{
		Enabled:               enabled,
		LastTickISO:           prior["last_tick_iso"],
		ItemsCategorizedTotal: pyInt(prior["items_categorized_total"]),
		LastError:             prior["last_error"],
	}}
}

func (s *sharedStatus) flushLocked() {
	// V3: every flush carries the current per-source health snapshot, so the
	// status endpoint always reports how each enrichment source is doing.
	s.st.Sources = srcSnapshot()
	if err := workerutil.AtomicWriteJSON(s.path, s.st, ".enricher."); err != nil {
		slog.Warn("enricher: status flush failed", "err", err)
	}
}

func (s *sharedStatus) update(fn func(*statusFile)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.st)
	s.flushLocked()
}

func (s *sharedStatus) addEnriched(n int) {
	if n <= 0 {
		return
	}
	s.update(func(st *statusFile) { st.ItemsCategorizedTotal += int64(n) })
}

func (s *sharedStatus) tick(lastErr any) {
	s.update(func(st *statusFile) { st.LastTickISO, st.LastError = nowISO(), lastErr })
}

type hit struct {
	name string
	cats []string
	desc string
	meta enrichMeta
	miss bool // python (name, None, None)
}

// fetchBatch is _fetch_batch: resolves items with bounded parallelism, each
// lookup followed by a 0.2s per-goroutine pause toward the Wikipedia API.
// Transient failures are dropped (retried next tick without a cooldown).
func fetchBatch(ctx context.Context, client *http.Client, items []item, parallelism int) []hit {
	sem := make(chan struct{}, max(1, parallelism))
	out := make(chan hit, len(items))
	var wg sync.WaitGroup
	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(it item) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					slog.Warn("enricher: lookup error", "name", it.name, "err", r)
				}
			}()
			res, cats, desc, meta := lookupItem(ctx, it, client)
			sleepCtx(ctx, 200*time.Millisecond)
			hasData := len(cats) > 0 || desc != "" ||
				meta.vendor != "" || meta.license != "" || meta.homepage != ""
			if res == resultHit && hasData {
				out <- hit{name: it.name, cats: cats, desc: desc, meta: meta}
				return
			}
			if res == resultHit || res == resultMiss { // HIT with nothing to write counts as a miss
				out <- hit{name: it.name, miss: true}
			}
		}(it)
	}
	wg.Wait()
	close(out)
	var hits []hit
	for h := range out {
		hits = append(hits, h)
	}
	return hits
}

// processItems resolves one batch and writes results. Returns counts plus how
// many names came back: picked-returned are transient failures (retried on a
// later tick without a cooldown stamp).
func processItems(ctx context.Context, db *graphdb.DB, client *http.Client, o Options, items []item) (enriched, misses, returned int) {
	hits := fetchBatch(ctx, client, items, o.Parallelism)
	for _, h := range hits {
		if ctx.Err() != nil {
			break
		}
		if h.miss {
			markMiss(ctx, db, h.name)
			misses++
			continue
		}
		if writeEnriched(ctx, db, h.name, h.cats, h.desc, h.meta) {
			enriched++
		}
	}
	return enriched, misses, len(hits)
}

func runTick(ctx context.Context, db *graphdb.DB, status *sharedStatus, client *http.Client, o Options) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("enricher: tick failed", "err", r)
			status.tick(fmt.Sprint(r))
		}
	}()
	if _, err := db.Driver(ctx); err != nil {
		status.tick("memgraph driver unavailable")
		return
	}
	items := pickUncategorized(ctx, db, o.BatchSize, cutoffISO(), nil)
	if len(items) > 0 {
		slog.Info(fmt.Sprintf("enricher: tick picked %d uncategorized items", len(items)))
	}
	enriched, _, _ := processItems(ctx, db, client, o, items)
	status.addEnriched(enriched)
	status.tick(nil)
}

// forceRecheckWindow bounds a manual "Run now" recheck: misses stamped within
// the window (i.e. processed by this very pass) are not re-picked, older ones
// are. forceMaxItems caps one press so a single click cannot pin Wikipedia for
// half an hour.
// ponytail: per-press cap; repeated presses (30s trigger cooldown) continue
// the drain where it left off.
const (
	forceRecheckWindow = 90 * time.Second
	forceMaxItems      = 250
)

// runForcedTick is what the "Run now" button promises: process now instead of
// waiting for the next interval tick, and recheck cooled-down misses (the
// normal pick would return nothing once the pool is exhausted).
func runForcedTick(ctx context.Context, db *graphdb.DB, status *sharedStatus, client *http.Client, o Options) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("enricher: forced pass failed", "err", r)
			status.tick(fmt.Sprint(r))
		}
	}()
	status.update(func(st *statusFile) { st.ForcedActive = true })
	defer status.update(func(st *statusFile) { st.ForcedActive = false })
	deadline := time.Now().Add(3 * time.Minute)
	processed := 0
	attempted := map[string]bool{}
	for processed < forceMaxItems && ctx.Err() == nil && time.Now().Before(deadline) {
		items := pickUncategorized(ctx, db, min(o.BatchSize, forceMaxItems-processed),
			app.PyISO(time.Now().Add(-forceRecheckWindow)), attempted)
		if len(items) == 0 {
			break
		}
		for _, it := range items {
			attempted[it.name] = true
		}
		enriched, misses, returned := processItems(ctx, db, client, o, items)
		processed += len(items)
		status.addEnriched(enriched)
		status.tick(nil)
		slog.Info(fmt.Sprintf("enricher: forced pass batch=%d enriched=%d misses=%d transient=%d total=%d",
			len(items), enriched, misses, len(items)-returned, processed))
		if returned == 0 {
			// Every lookup was transient — Wikipedia unreachable; stop rather
			// than spin until the deadline.
			slog.Warn("enricher: forced pass stopping, all lookups transient")
			break
		}
	}
}

func loop(ctx context.Context, db *graphdb.DB, status *sharedStatus, o Options) {
	defer func() {
		status.update(func(st *statusFile) { st.Running = false })
		slog.Info("enricher: loop exited")
	}()
	lastTrigger := workerutil.TriggerMtime(o.TriggerPath)
	seenTrigger := lastTrigger // a trigger that predates startup is not ours to run
	client := newHTTPClient()
	// One-shot per leader start: drop enrichments written before the
	// software-relevance gate (idempotent, cheap once clean).
	if _, err := db.Driver(ctx); err == nil {
		if purged, err := PurgeNonSoftwareDescriptions(ctx, db, false); err != nil {
			slog.Warn("enricher: description purge skipped", "err", err)
		} else if len(purged) > 0 {
			slog.Info(fmt.Sprintf("enricher: cleared %d non-software Wikipedia descriptions", len(purged)))
		}
	}
	for ctx.Err() == nil {
		started := time.Now()
		if lastTrigger != seenTrigger {
			// The trigger file advanced (the "Run now" button): a forced pass
			// that rechecks cooled-down misses, not the cooldown-respecting
			// tick that would pick nothing.
			seenTrigger = lastTrigger
			runForcedTick(ctx, db, status, client, o)
		} else {
			runTick(ctx, db, status, client, o)
		}
		// Sleep until next tick OR until the trigger file mtime advances.
		wait := math.Max(1, float64(o.IntervalSec)-time.Since(started).Seconds())
		lastTrigger = workerutil.SleepUntil(ctx, time.Now().Add(time.Duration(wait*float64(time.Second))),
			o.TriggerPath, lastTrigger)
	}
}

// Start replaces start_worker(driver_provider, ...): when enabled and this
// process wins the flock on LockPath, writes running=true to StatusPath and
// runs the loop in a goroutine until ctx is cancelled or Stop. Disabled or
// not leader returns a nil *Handle and nil error (python returned a status
// object that never ran). db.Driver is the python driver_provider.
func Start(ctx context.Context, db *graphdb.DB, o Options) (*workerutil.Handle, error) {
	o.defaults()
	status := newSharedStatus(o.StatusPath, o.Enabled)
	if !o.Enabled {
		slog.Info("enricher: disabled via ENRICHER_ENABLED=false")
		return nil, nil
	}
	lock := workerutil.TryAcquireLock(o.LockPath, "enricher")
	if lock == nil {
		slog.Info(fmt.Sprintf("enricher: another worker holds %s; this worker will not run the loop", o.LockPath))
		return nil, nil
	}
	// Leader only: safe to publish state to disk.
	status.update(func(st *statusFile) { st.Running = true })
	h := workerutil.Go(ctx, lock, func(ctx context.Context) { loop(ctx, db, status, o) })
	slog.Info(fmt.Sprintf("enricher: started (interval=%ds, batch=%d, parallelism=%d, lock=%s, trigger=%s, status=%s)",
		o.IntervalSec, o.BatchSize, o.Parallelism, o.LockPath, o.TriggerPath, o.StatusPath))
	return h, nil
}

// pyTruthy is python bool(v) for JSON-decoded values.
func pyTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// pyInt is python int(v) for a JSON number (truncating floats); 0 otherwise.
func pyInt(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
	}
	return 0
}

// ReadStatus replaces read_status(path): {"enabled","running",
// "last_tick_iso","items_categorized_total","last_error","sources"} with
// defaults when the file is missing.
func ReadStatus(statusPath string) map[string]any {
	d := workerutil.ReadJSONMap(statusPath)
	return map[string]any{
		"enabled":                 pyTruthy(d["enabled"]),
		"running":                 pyTruthy(d["running"]),
		"forced_active":           pyTruthy(d["forced_active"]),
		"last_tick_iso":           d["last_tick_iso"],
		"items_categorized_total": pyInt(d["items_categorized_total"]),
		"last_error":              d["last_error"],
		"sources":                 d["sources"],
	}
}

// FireTrigger replaces fire_trigger(path, cooldown_sec=30).
func FireTrigger(triggerPath string, cooldownSec float64) (bool, float64) {
	return workerutil.FireTrigger(triggerPath, cooldownSec, "enricher")
}

// QueueBreakdown is the honest breakdown behind the enricher pill. The old single
// "queue_remaining" number flattened everything — live progress, real app
// candidates, system packages, package-manager feeds and browser extensions —
// into one misleading total. Candidates apply the same IsSystemPackage filter
// as the worker's pick and the categorize CLI, so the badge can never
// disagree with what the worker would actually process.
type QueueBreakdown struct {
	Total          int `json:"software_total"`
	Categorized    int `json:"categorized_live"`
	Extensions     int `json:"queue_extensions"`
	OutOfScope     int `json:"queue_out_of_scope"`
	SystemPackages int `json:"queue_system_packages"`
	Candidates     int `json:"queue_candidates"`
	Cooling        int `json:"queue_cooldown"`
	Ready          int `json:"queue_ready"`
}

// QueueStats replaces queue_remaining: one aggregate plus the candidate rows,
// classified in Go. 0-values when the DB is unavailable (same contract as the
// function it replaces).
func QueueStats(ctx context.Context, db *graphdb.DB) (QueueBreakdown, error) {
	var st QueueBreakdown
	if db == nil {
		return st, nil
	}
	params := map[string]any{"eligible": catalog.ShadowITSourceList()}
	rec, err := db.Single(ctx, cypherQueueTotals, params)
	if err != nil {
		return st, fmt.Errorf("queue totals: %w", err)
	}
	if rec != nil {
		st.Total, st.Categorized = queueInt(rec["total"]), queueInt(rec["categorized"])
		st.Extensions, st.OutOfScope = queueInt(rec["extensions"]), queueInt(rec["out_of_scope"])
	}
	rows, err := db.Query(ctx, cypherQueueRows, params)
	if err != nil {
		return st, fmt.Errorf("queue rows: %w", err)
	}
	st.SystemPackages, st.Candidates, st.Cooling, st.Ready = classifyQueueRows(rows, cutoffISO())
	return st, nil
}

// classifyQueueRows is the pure half of QueueStats: dedupe by name, split
// system packages out, then split the rest into cooling (attempt stamped
// within the failure-cooldown window) and ready.
func classifyQueueRows(rows []map[string]any, cutoff string) (system, candidates, cooling, ready int) {
	seen := map[string]bool{}
	for _, r := range rows {
		name, ok := r["name"].(string)
		if !ok || name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if catalog.IsSystemPackage(name, nil, catalog.SourcesFrom(r["sources"])) {
			system++
			continue
		}
		candidates++
		if attempt, ok := r["attempt"].(string); ok && attempt >= cutoff {
			cooling++
		} else {
			ready++
		}
	}
	return system, candidates, cooling, ready
}

func queueInt(v any) int {
	n, _ := graphdb.AsInt64(v)
	return int(n)
}
