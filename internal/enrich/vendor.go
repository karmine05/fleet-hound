package enrich

// Vendor backfill (docs/enrichment-scope.md §4, increment I4): the risk
// scorer's trust dimension reads a node's vendor, but the seed-list AI tools
// were classified BY NAME with no external source, so they carry no publisher.
// Without a vendor, a trusted AI tool (Docker's MCP server, Ollama, Unsloth)
// would be scored "unknown vendor" — a mis-identity the platform forbids. This
// pass runs the source resolver chain (winget / cask / homebrew / vscode) over
// the AI-classified nodes that lack a vendor and writes the publisher back,
// additively. Scoped to AI nodes on purpose: that is the scope's gap, the
// platform's priority, and the only set small enough to resolve without a
// per-node network flood. Non-AI real apps keep an honest "unknown vendor"
// until a future increment broadens this.

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/karmine05/fleet-hound/internal/catalog"
	"github.com/karmine05/fleet-hound/internal/graphdb"
)

// aiClasses is the AI category set that marks a backfill target — the same
// vocabulary keywordToCategory and the AI seed list write.
var aiClasses = map[string]bool{
	"ai tool": true, "ai assistant": true, "ai coding agent": true,
	"ai agent": true, "llm": true, "machine learning": true, "generative ai": true,
}

func hasAIClass(cats []string) bool {
	for _, c := range cats {
		if aiClasses[strings.ToLower(strings.TrimSpace(c))] {
			return true
		}
	}
	return false
}

// BackfillVendors resolves a vendor for AI-classified software that lacks one.
// Additive and idempotent: the write is guarded on vendor still being empty,
// so a second run resolves nothing new and overwrites nothing.
func BackfillVendors(ctx context.Context, memgraphURI string) error {
	slog.Info("vendor backfill: connecting to memgraph", "uri", memgraphURI)
	user, pwd := memgraphAuth()
	db := graphdb.New(memgraphURI, user, pwd, graphdb.WithInitRetry(1, 0))
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		db.Close(cctx)
	}()
	if _, err := db.Driver(ctx); err != nil {
		slog.Error("could not connect to memgraph", "err", err)
		return nil
	}

	rows, err := db.Query(ctx, `
		MATCH (s:Software)
		WHERE s.category IS NOT NULL AND size(coalesce(s.category, [])) > 0
		  AND (s.vendor IS NULL OR s.vendor = '')
		RETURN s.name AS name, s.category AS category, s.sources AS sources
	`, nil)
	if err != nil {
		return fmt.Errorf("vendor backfill read: %w", err)
	}

	client := newHTTPClient()
	attempted, resolvedCount := 0, 0
	for _, r := range rows {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("vendor backfill cancelled: %w", err)
		}
		name := graphdb.AsString(r["name"])
		cats := catalog.SourcesFrom(r["category"])
		if !hasAIClass(cats) {
			continue
		}
		srcs := catalog.SourcesFrom(r["sources"])
		if catalog.IsSystemPackage(name, cats, srcs) {
			continue
		}
		attempted++
		res, ok := resolveBySource(ctx, item{name: name, sources: srcs}, client)
		if !ok || strings.TrimSpace(res.meta.vendor) == "" {
			slog.Info("vendor backfill: no resolver hit", "name", name, "sources", srcs)
			continue
		}
		vendor := strings.TrimSpace(res.meta.vendor)
		if _, err := runWithRetry(ctx, db, `
			MATCH (s:Software {name: $name})
			WHERE s.vendor IS NULL OR s.vendor = ''
			SET s.vendor = $vendor
		`, map[string]any{"name": name, "vendor": vendor}); err != nil {
			return err
		}
		resolvedCount++
		slog.Info("vendor backfill: resolved", "name", name, "vendor", vendor, "via", res.meta.source)
	}
	slog.Info(fmt.Sprintf("vendor backfill finished ai_targets=%d resolved=%d", attempted, resolvedCount))
	return nil
}
