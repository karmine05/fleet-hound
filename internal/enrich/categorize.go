package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/karmine05/fleet-hound/internal/catalog"
	"github.com/karmine05/fleet-hound/internal/config"
	"github.com/karmine05/fleet-hound/internal/graphdb"
)

const (
	cypherPurgeSelect = "MATCH (s:Software) WHERE s.wikidata_description IS NOT NULL " +
		"  AND s.enrich_gate_passed IS NULL " +
		"RETURN s.name AS name, s.wikidata_description AS description"
	cypherPurgeClear = "UNWIND $names AS n MATCH (s:Software {name: n}) " +
		"SET s.category = NULL, s.wikidata_description = NULL, " +
		"    s.last_categorized = NULL, s.last_categorization_attempt_iso = $now"
	cypherCandidates = `
                        MATCH (s:Software)-[:INSTALLED_ON]->(h:Host {platform: $platform})
                        WHERE s.category IS NULL
                          AND any(src IN coalesce(s.sources, []) WHERE src IN $shadow_it_sources)
                          AND coalesce(s.kind, '') <> 'browser_extension' AND coalesce(s.kind, '') <> 'ide_extension'
                          AND (s.last_categorization_attempt_iso IS NULL
                               OR s.last_categorization_attempt_iso < $cutoff_iso)
                        WITH s.name AS name,
                             coalesce(s.sources, []) AS sources,
                             coalesce(s.category, []) AS db_categories,
                             count(DISTINCT h) AS host_count
                        WHERE host_count <= $threshold
                        RETURN name, sources, db_categories, host_count
                        ORDER BY host_count ASC
                        `
	cypherMiss = `
                            MATCH (s:Software {name: $name})
                            SET s.last_categorization_attempt_iso = $now_iso,
                                s.categorization_attempts = coalesce(s.categorization_attempts, 0) + 1
                        `
)

// PurgeNonSoftwareDescriptions is purge_non_software_descriptions: clears
// Wikipedia enrichments written before the software-hint gate that fail it
// (catalog names and gate-passed entries are kept), stamping an attempt time
// so the cooldown applies. Idempotent; returns the cleared names.
func PurgeNonSoftwareDescriptions(ctx context.Context, db *graphdb.DB, dryRun bool) ([]string, error) {
	rows, err := db.Query(ctx, cypherPurgeSelect, nil)
	if err != nil {
		return nil, fmt.Errorf("purge select: %w", err)
	}
	names := []string{}
	for _, r := range rows {
		name, _ := r["name"].(string)
		desc, _ := r["description"].(string)
		if _, _, ok := catalog.Lookup(name); ok {
			continue
		}
		if !softwareHintRE.MatchString(desc) {
			names = append(names, name)
		}
	}
	if len(names) > 0 && !dryRun {
		if _, err := db.Exec(ctx, cypherPurgeClear, map[string]any{"names": names, "now": nowISO()}); err != nil {
			return nil, fmt.Errorf("purge clear: %w", err)
		}
	}
	return names, nil
}

// runWithRetry is run_query_with_retry: 3 attempts, 0.5s*2^i between
// retryable failures. Returns (false, nil) when retries are exhausted (python
// logged and returned False) and a non-nil error for failures python raised.
func runWithRetry(ctx context.Context, db *graphdb.DB, cypher string, params map[string]any) (bool, error) {
	err := graphdb.Retry(ctx, 3, 500*time.Millisecond, false, graphdb.IsRetryable,
		func(ctx context.Context) error { _, err := db.Exec(ctx, cypher, params); return err })
	if err == nil {
		return true, nil
	}
	if graphdb.IsRetryable(err) {
		slog.Warn(fmt.Sprintf("query failed after %d attempts: %v", 3, err))
		return false, nil
	}
	return false, fmt.Errorf("categorize write: %w", err)
}

// memgraphAuth is _memgraph_auth: env first (config.MemgraphAuth, which also
// honours *_FILE), then the .env file, field by field.
func memgraphAuth() (string, string) {
	if u, p, ok := config.MemgraphAuth(); ok {
		return u, p
	}
	env := dotEnv()
	user := config.ResolveSecret("MEMGRAPH_USER", "")
	if user == "" {
		user = pyStrip(env["MEMGRAPH_USER"])
	}
	pwd := config.ResolveSecret("MEMGRAPH_PASSWORD", "")
	if pwd == "" {
		if f := pyStrip(env["MEMGRAPH_PASSWORD_FILE"]); f != "" {
			if b, err := os.ReadFile(f); err == nil { // #nosec G304 -- path from operator env/config, not request input
				pwd = pyStrip(string(b))
			}
		}
	}
	if pwd == "" {
		pwd = pyStrip(env["MEMGRAPH_PASSWORD"])
	}
	if user != "" && pwd != "" {
		return user, pwd
	}
	return "", ""
}

type candidate struct {
	name    string
	sources []string
	dbCats  []string
	hostCnt int64
}

// selectCandidates is run_categorization's per-platform Shadow IT outlier
// scoping: per-platform host-count threshold, Shadow IT source filter,
// failure cooldown, then IsSystemPackage, rarest first, capped at limit.
func selectCandidates(ctx context.Context, db *graphdb.DB, limit int) ([]item, error) {
	pct := catalog.GetOutlierPct()
	thresholds, err := catalog.ComputePerPlatformThresholds(ctx, db, pct)
	if err != nil {
		return nil, fmt.Errorf("per-platform thresholds: %w", err)
	}
	limitLabel := "ALL"
	if limit != 0 {
		limitLabel = fmt.Sprintf("%d max", limit)
	}
	slog.Info(fmt.Sprintf("fetching shadow-IT candidates outlier_pct=%d%% min=2 shadow_it_sources(apps+extensions) limit=%s",
		int(pct*100), limitLabel))
	if len(thresholds) == 0 {
		slog.Info("no platforms detected; skipping")
		return nil, nil
	}
	platforms := make([]string, 0, len(thresholds))
	for p := range thresholds {
		platforms = append(platforms, p)
	}
	sort.Strings(platforms)
	parts := make([]string, len(platforms))
	for i, p := range platforms {
		parts[i] = fmt.Sprintf("%s=%d", p, thresholds[p])
	}
	slog.Info("per-platform thresholds " + strings.Join(parts, ", "))

	cutoff := cutoffISO()
	byName := map[string]*candidate{}
	var order []*candidate // python dict insertion order
	for _, p := range platforms {
		rows, err := db.Query(ctx, cypherCandidates, map[string]any{
			"platform": p, "threshold": int64(thresholds[p]),
			"shadow_it_sources": catalog.ShadowITSourceList(), "cutoff_iso": cutoff,
		})
		if err != nil {
			return nil, fmt.Errorf("candidates for platform %s: %w", p, err)
		}
		for _, r := range rows {
			name, ok := r["name"].(string)
			if !ok {
				continue // python would crash later on a null name
			}
			hc, _ := graphdb.AsInt64(r["host_count"])
			// Lowest host_count across platforms wins, so rarest items lead.
			if cur := byName[name]; cur == nil {
				c := &candidate{name: name, sources: catalog.SourcesFrom(r["sources"]),
					dbCats: catalog.SourcesFrom(r["db_categories"]), hostCnt: hc}
				byName[name] = c
				order = append(order, c)
			} else if hc < cur.hostCnt {
				*cur = candidate{name: name, sources: catalog.SourcesFrom(r["sources"]),
					dbCats: catalog.SourcesFrom(r["db_categories"]), hostCnt: hc}
			}
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return order[i].hostCnt < order[j].hostCnt })
	var list []item
	skipped := 0
	for _, c := range order {
		if catalog.IsSystemPackage(c.name, c.dbCats, c.sources) {
			skipped++
			continue
		}
		list = append(list, item{name: c.name, sources: c.sources})
		if limit != 0 && len(list) >= limit {
			break
		}
	}
	slog.Info(fmt.Sprintf("candidates outliers=%d after_system_filter=%d system_skipped=%d",
		len(byName), len(list), skipped))
	return list, nil
}

// RunCategorization replaces categorize_software.run_categorization(
// memgraph_uri, limit, target_names). limit 0 = python None (no limit);
// targetNames nil = None. Python caught its own errors and returned None;
// Go returns an error only for failures python would have raised.
func RunCategorization(ctx context.Context, memgraphURI string, limit int, targetNames []string) error {
	slog.Info("connecting to memgraph", "uri", memgraphURI)
	user, pwd := memgraphAuth()
	db := graphdb.New(memgraphURI, user, pwd, graphdb.WithInitRetry(1, 0))
	defer func() {
		// Cleanup must run even when the caller's ctx is already cancelled.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		db.Close(cctx)
	}()
	if _, err := db.Driver(ctx); err != nil {
		slog.Error("could not connect to memgraph", "err", err)
		return fmt.Errorf("connect to memgraph: %w", err)
	}

	var list []item
	if len(targetNames) > 0 {
		preview := strings.Join(targetNames[:min(5, len(targetNames))], ", ")
		if len(targetNames) > 5 {
			preview += "..."
		}
		slog.Info("fetching specific software items=" + preview)
		for _, n := range targetNames {
			list = append(list, item{name: n})
		}
	} else {
		var err error
		if list, err = selectCandidates(ctx, db, limit); err != nil {
			return err
		}
	}
	if len(list) == 0 {
		slog.Info("no software to process")
		return nil
	}
	return enrichNames(ctx, db, newHTTPClient(), list)
}

// enrichNames is run_categorization's sequential processing loop.
func enrichNames(ctx context.Context, db *graphdb.DB, client *http.Client, list []item) error {
	total := len(list)
	slog.Info(fmt.Sprintf("processing items=%d catalog_size=%d (unknowns fall through to wikipedia REST)",
		total, catalog.CatalogSize()))
	var processed, updated, cachedMisses, transientSkips, resolverHits, consecutiveFailures int
	logEvery := max(1, total/10)
	slog.Info(fmt.Sprintf("enrichment starting total=%d", total))
	for _, it := range list {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("categorize cancelled: %w", err)
		}
		res, cats, desc, meta := lookupItem(ctx, it, client)
		now := nowISO()
		switch res {
		case resultHit:
			success, err := runWithRetry(ctx, db, cypherWriteEnriched, map[string]any{
				"name": it.name, "category": nonNil(cats), "desc": nilIfEmpty(desc),
				"source":   meta.source,
				"vendor":   nilIfEmpty(meta.vendor),
				"license":  nilIfEmpty(meta.license),
				"homepage": nilIfEmpty(meta.homepage),
			})
			if err != nil {
				return err
			}
			if success {
				updated++
				if meta.source != "catalog" && meta.source != "wikipedia" {
					resolverHits++
				}
			}
			consecutiveFailures = 0
		case resultMiss:
			// Stamp the attempt so the failure cooldown skips this name.
			if _, err := runWithRetry(ctx, db, cypherMiss, map[string]any{"name": it.name, "now_iso": now}); err != nil {
				return err
			}
			cachedMisses++
			consecutiveFailures = 0 // a miss is not a failure to back off on
		default:
			transientSkips++
			consecutiveFailures++
		}
		processed++
		if processed%logEvery == 0 || processed == total {
			slog.Info(fmt.Sprintf("enriching progress=%d/%d updated=%d resolvers=%d",
				processed, total, updated, resolverHits))
		}
		pause := 200 * time.Millisecond
		if consecutiveFailures >= adaptiveBackoffTrigger {
			pause = adaptiveBackoffSleep
		}
		sleepCtx(ctx, pause)
	}
	slog.Info(fmt.Sprintf("enrichment finished hits=%d resolvers=%d miss_cached=%d cooldown_days=%d transient=%d",
		updated, resolverHits, cachedMisses, FailureCooldownDays(), transientSkips))
	return nil
}

// CategorizeMain is `fleethound categorize [--memgraph-uri U] [--limit N]
// [--names a,b]` (categorize_software.py __main__). Returns the exit code.
func CategorizeMain(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("categorize", flag.ContinueOnError)
	uri := fs.String("memgraph-uri", DefaultMemgraphURI(), "Memgraph Bolt URI (default: from MEMGRAPH_URI or .env)")
	limit := fs.Int("limit", 500, "Maximum items to process (default: 500, use 0 for ALL)")
	names := fs.String("names", "", "Comma-separated list of specific software names to enrich")
	backfill := fs.Bool("backfill-categories", false,
		"Re-derive categories from persisted descriptions and apply the AI seed list to already-categorized software (additive; never removes a category)")
	backfillVendors := fs.Bool("backfill-vendors", false,
		"Resolve a vendor for AI-classified software that lacks one via the source resolver chain (additive; never overwrites)")
	scoreRisk := fs.Bool("score-risk", false,
		"Score every real-app Software node (capability x trust x exposure x rarity) and persist risk_score/risk_band/risk_signals_json; skips OS plumbing")
	verifyDrift := fs.Bool("verify-drift", false,
		"V2 drift canary: re-sample enriched nodes, re-query their identity source, and report identity mismatches WITHOUT rewriting; exits 1 when any mismatch is found (schedule weekly and after every deploy)")
	driftSample := fs.Int("drift-sample", 40,
		"Number of nodes to re-sample for --verify-drift (default 40; 0 = all identity-bearing nodes)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *backfill {
		if err := BackfillCategories(ctx, *uri); err != nil {
			slog.Error("category backfill failed", "err", err)
			return 1
		}
		return 0
	}
	if *backfillVendors {
		if err := BackfillVendors(ctx, *uri); err != nil {
			slog.Error("vendor backfill failed", "err", err)
			return 1
		}
		return 0
	}
	if *scoreRisk {
		if err := ScoreRiskBackfill(ctx, *uri); err != nil {
			slog.Error("risk scoring failed", "err", err)
			return 1
		}
		return 0
	}
	if *verifyDrift {
		if err := VerifyDrift(ctx, *uri, *driftSample); err != nil {
			slog.Error("drift canary", "err", err)
			return 1
		}
		return 0
	}
	var list []string
	if *names != "" {
		for _, n := range strings.Split(*names, ",") {
			list = append(list, pyStrip(n))
		}
	}
	if err := RunCategorization(ctx, *uri, *limit, list); err != nil {
		slog.Error("categorization failed", "err", err)
		return 1
	}
	return 0
}

// BackfillCategories applies the new risk-semantics vocabulary (I2,
// docs/enrichment-scope.md) to software that was categorized before it
// existed: re-derives categories from each persisted wikidata_description and
// applies the AI seed list by name. Strictly additive — mergeDerived never
// removes an existing category and never folds the ["Application"] fallback
// into a specific taxonomy. Idempotent: a second run adds nothing and writes
// nothing.
func BackfillCategories(ctx context.Context, memgraphURI string) error {
	slog.Info("category backfill: connecting to memgraph", "uri", memgraphURI)
	user, pwd := memgraphAuth()
	db := graphdb.New(memgraphURI, user, pwd, graphdb.WithInitRetry(1, 0))
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		db.Close(cctx)
	}()
	if _, err := db.Driver(ctx); err != nil {
		slog.Error("could not connect to memgraph", "err", err)
		return fmt.Errorf("connect to memgraph: %w", err)
	}
	rows, err := db.Query(ctx, `
		MATCH (s:Software)
		WHERE s.category IS NOT NULL AND size(s.category) > 0
		RETURN s.name AS name, s.category AS category,
		       coalesce(s.wikidata_description, '') AS descr
	`, nil)
	if err != nil {
		return fmt.Errorf("backfill read: %w", err)
	}
	updated := 0
	for _, r := range rows {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("backfill cancelled: %w", err)
		}
		name := graphdb.AsString(r["name"])
		if name == "" {
			continue
		}
		existing := catalog.SourcesFrom(r["category"])
		descr := graphdb.AsString(r["descr"])
		merged := mergeDerived(existing, InferCategoriesFromDescription(descr, ""))
		if seedCats, ok := classifyAISeed(name); ok {
			merged = mergeCats(merged, seedCats)
		}
		if len(merged) == len(existing) {
			continue // nothing added: idempotent no-write
		}
		if _, err := runWithRetry(ctx, db, `
			MATCH (s:Software {name: $name})
			SET s.category = $category
		`, map[string]any{"name": name, "category": nonNil(merged)}); err != nil {
			return err
		}
		updated++
	}
	slog.Info(fmt.Sprintf("category backfill finished scanned=%d updated=%d", len(rows), updated))
	return nil
}

// ScoreRiskBackfill ports the extintel risk shape onto every real-app Software
// node (I4, docs/enrichment-scope.md §4): gathers host_count / user_count /
// platform spread from the graph, scores capability × trust × exposure ×
// rarity, and persists risk_score / risk_band / risk_signals_json — the exact
// property shape the extension worker already writes, so the existing
// ?risk_bands= filter, graph risk colouring and blast-radius surfaces light up
// with real data. OS plumbing is skipped (catalog.IsSystemPackage): risk on a
// driver binary is noise. Idempotent in effect — the scorer is deterministic,
// so re-running writes the same values and keeps risk current as the fleet
// changes.
func ScoreRiskBackfill(ctx context.Context, memgraphURI string) error {
	slog.Info("risk scoring: connecting to memgraph", "uri", memgraphURI)
	user, pwd := memgraphAuth()
	db := graphdb.New(memgraphURI, user, pwd, graphdb.WithInitRetry(1, 0))
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		db.Close(cctx)
	}()
	if _, err := db.Driver(ctx); err != nil {
		slog.Error("could not connect to memgraph", "err", err)
		return fmt.Errorf("connect to memgraph: %w", err)
	}

	// Fleet size — the rarity denominator.
	fleetHosts := int64(0)
	if rows, err := db.Query(ctx, "MATCH (h:Host) RETURN COUNT(h) AS n", nil); err == nil && len(rows) > 0 {
		fleetHosts, _ = graphdb.AsInt64(rows[0]["n"])
	}

	// Software metadata + host aggregates.
	metaRows, err := db.Query(ctx, `
		MATCH (s:Software)
		RETURN s.name AS name, s.category AS category, s.vendor AS vendor, s.sources AS sources
	`, nil)
	if err != nil {
		return fmt.Errorf("risk metadata read: %w", err)
	}
	type hostAgg struct {
		hc    int64
		plats []string
	}
	aggByName := map[string]hostAgg{}
	hostRows, err := db.Query(ctx, `
		MATCH (s:Software)-[:INSTALLED_ON]->(h:Host)
		RETURN s.name AS name, COUNT(DISTINCT h) AS hc, COLLECT(DISTINCT h.platform) AS plats
	`, nil)
	if err != nil {
		return fmt.Errorf("risk host-aggregate read: %w", err)
	}
	for _, r := range hostRows {
		hc, _ := graphdb.AsInt64(r["hc"])
		aggByName[graphdb.AsString(r["name"])] = hostAgg{hc: hc, plats: catalog.SourcesFrom(r["plats"])}
	}

	// Real apps only: OS plumbing, templates and pkg-feed noise get no risk.
	type target struct {
		name   string
		cats   []string
		vendor string
	}
	var targets []target
	for _, r := range metaRows {
		name := graphdb.AsString(r["name"])
		if name == "" {
			continue
		}
		cats := catalog.SourcesFrom(r["category"])
		if catalog.IsSystemPackage(name, cats, catalog.SourcesFrom(r["sources"])) {
			continue
		}
		targets = append(targets, target{name: name, cats: cats, vendor: graphdb.AsString(r["vendor"])})
	}

	// User counts, scoped to the real apps (the USES join stays small).
	userAgg := map[string]int64{}
	if len(targets) > 0 {
		names := make([]string, len(targets))
		for i, t := range targets {
			names[i] = t.name
		}
		userRows, err := db.Query(ctx, `
			MATCH (s:Software)-[:INSTALLED_ON]->(h:Host)<-[:USES]-(u:User)
			WHERE s.name IN $names
			RETURN s.name AS name, COUNT(DISTINCT u) AS uc
		`, map[string]any{"names": names})
		if err != nil {
			return fmt.Errorf("risk user-aggregate read: %w", err)
		}
		for _, r := range userRows {
			uc, _ := graphdb.AsInt64(r["uc"])
			userAgg[graphdb.AsString(r["name"])] = uc
		}
	}

	updated := 0
	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("risk scoring cancelled: %w", err)
		}
		agg := aggByName[t.name]
		res := ScoreSoftware(softwareRiskInput{
			categories: t.cats, vendor: t.vendor,
			hostCount: agg.hc, userCount: userAgg[t.name],
			platforms: agg.plats, fleetHosts: fleetHosts,
		})
		sigJSON, err := json.Marshal(res.signals)
		if err != nil {
			return fmt.Errorf("risk signals marshal %q: %w", t.name, err)
		}
		if _, err := runWithRetry(ctx, db, `
			MATCH (s:Software {name: $name})
			SET s.risk_score = $score, s.risk_band = $band, s.risk_signals_json = $signals
		`, map[string]any{"name": t.name, "score": res.score, "band": res.band, "signals": string(sigJSON)}); err != nil {
			return err
		}
		updated++
	}
	slog.Info(fmt.Sprintf("risk scoring finished fleet_hosts=%d software=%d real_apps=%d scored=%d",
		fleetHosts, len(metaRows), len(targets), updated))
	return nil
}

// VerifyDrift is the V2 drift canary (docs/enrichment-scope.md §5 V2): it
// re-samples enriched nodes, re-queries the live identity source that produced
// each one, and reports where the source now disagrees with the persisted
// identity. It NEVER rewrites anything — a mismatch pages the operator through
// the non-zero exit code for a human decision, because a vendor that rebranded
// and a mis-identified node look identical from here, and silently rewriting
// would destroy the very evidence the canary exists to surface.
//
// Schedule it weekly and after every deploy (the exit code is the alert hook).
func VerifyDrift(ctx context.Context, memgraphURI string, sample int) error {
	slog.Info("drift canary: connecting to memgraph", "uri", memgraphURI)
	user, pwd := memgraphAuth()
	db := graphdb.New(memgraphURI, user, pwd, graphdb.WithInitRetry(1, 0))
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		db.Close(cctx)
	}()
	if _, err := db.Driver(ctx); err != nil {
		slog.Error("could not connect to memgraph", "err", err)
		return fmt.Errorf("connect to memgraph: %w", err)
	}

	rows, err := db.Query(ctx, `
		MATCH (s:Software)
		WHERE s.categorization_source IN ['vscode_marketplace', 'homebrew_formula', 'homebrew_cask', 'winget']
		  AND (coalesce(s.vendor, '') <> '' OR coalesce(s.homepage, '') <> '')
		RETURN s.name AS name, s.categorization_source AS source,
		       coalesce(s.vendor, '') AS vendor, coalesce(s.homepage, '') AS homepage
	`, nil)
	if err != nil {
		return fmt.Errorf("drift canary read: %w", err)
	}

	type candidate struct{ name, source, vendor, homepage string }
	pool := make([]candidate, 0, len(rows))
	for _, r := range rows {
		name := graphdb.AsString(r["name"])
		if name == "" {
			continue
		}
		pool = append(pool, candidate{
			name: name, source: graphdb.AsString(r["source"]),
			vendor: graphdb.AsString(r["vendor"]), homepage: graphdb.AsString(r["homepage"]),
		})
	}

	// Random sample so a weekly run rotates coverage instead of re-checking the
	// same first N every time. The candidate set is small (identity-bearing
	// nodes), so a Go-side shuffle avoids depending on a Cypher rand().
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	rng.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	if sample > 0 && sample < len(pool) {
		pool = pool[:sample]
	}

	client := newHTTPClient()
	deadline := time.Now().Add(5 * time.Minute)
	var mismatches, unverifiable, checked int
	for _, c := range pool {
		if err := ctx.Err(); err != nil {
			slog.Warn("drift canary: cancelled", "checked", checked)
			break
		}
		if time.Now().After(deadline) {
			// A down source would otherwise burn the 10s client timeout per
			// node; stop and report what was checked rather than run for ever.
			slog.Warn("drift canary: deadline reached, stopping early",
				"checked", checked, "of", len(pool))
			break
		}
		checked++
		res, ok := requeryIdentity(ctx, c.source, c.name, client)
		if !ok {
			// The source no longer resolves this node (package removed) or is
			// unreachable: the identity can no longer be confirmed. That is a
			// staleness/health signal, not proven drift — reported, never a
			// fail on its own (source health is V3's job).
			unverifiable++
			slog.Info("drift canary: unverifiable", "name", c.name, "source", c.source)
			sleepCtx(ctx, 120*time.Millisecond)
			continue
		}
		vendorLive := strings.TrimSpace(res.meta.vendor)
		homeLive := strings.TrimSpace(res.meta.homepage)
		vendorDrift := c.vendor != "" && vendorLive != "" && !strings.EqualFold(c.vendor, vendorLive)
		homeDrift := c.homepage != "" && homeLive != "" && c.homepage != homeLive
		if vendorDrift || homeDrift {
			mismatches++
			slog.Warn("drift canary: identity mismatch",
				"name", c.name, "source", c.source,
				"vendor_persisted", c.vendor, "vendor_live", vendorLive,
				"homepage_persisted", c.homepage, "homepage_live", homeLive)
		}
		sleepCtx(ctx, 120*time.Millisecond)
	}

	slog.Info(fmt.Sprintf("drift canary finished sampled=%d mismatches=%d unverifiable=%d pool=%d",
		checked, mismatches, unverifiable, len(rows)))
	if mismatches > 0 {
		return fmt.Errorf("%d identity mismatch(es) — review before the next enrichment cycle", mismatches)
	}
	return nil
}

// requeryIdentity re-runs the resolver that originally enriched a node so the
// canary compares like with like, trying the same name variants the enricher
// tries (a node may have been resolved via a noise-stripped variant).
func requeryIdentity(ctx context.Context, source, name string, client *http.Client) (resolved, bool) {
	for _, n := range nameVariants(name) {
		var res resolved
		var ok bool
		switch source {
		case "vscode_marketplace":
			res, ok = resolveVSCode(ctx, n, client)
		case "homebrew_formula":
			res, ok = resolveHomebrewFormula(ctx, n, client)
		case "homebrew_cask":
			res, ok = resolveCask(ctx, n, client)
		case "winget":
			res, ok = resolveWinget(ctx, n, client)
		default:
			return resolved{}, false
		}
		if ok {
			return res, true
		}
	}
	return resolved{}, false
}
