package graphapi

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"

	"github.com/karmine05/fleet-hound/internal/graphdb"
	"github.com/karmine05/fleet-hound/internal/httpx"
)

// maxRelationshipIDs bounds the pairwise fan-out: 8 ids = 28 BFS queries,
// the most the pin tray meaningfully feeds (newest pins first). The UI
// slices older pins off rather than erroring.
const maxRelationshipIDs = 8

// relationshipQueryParallelism caps concurrent BFS queries per request so a
// 28-pair fan-out cannot swamp the Memgraph connection pool.
const relationshipQueryParallelism = 4

// relationshipPair is one pinned-node pair's shortest path. Nodes/Links carry
// the same shapes /api/path returns, so the UI can render a single pair
// without recomputing anything. Via lists the intermediate node ids for the
// compact "a → b → c" chain display.
type relationshipPair struct {
	From       string   `json:"from"`
	To         string   `json:"to"`
	Found      bool     `json:"found"`
	Hops       int      `json:"hops"`
	Via        []string `json:"via"`
	OrderedIDs []string `json:"ordered_ids"`
	Nodes      []any    `json:"nodes"`
	Links      []any    `json:"links"`
}

// relationships answers "how are these pinned nodes related?" in one call:
// GET /api/relationships/paths?ids=host_5,user_beast,software_slack&max_hops=4
//
// (Namespaced under /api/relationships because the legacy entities route
// already owns the bare path as a raw edge-list dump.)
//
// Every unordered pair gets a bounded BFS shortest path (the same queries
// /api/path runs, extracted into shortestPathQuery). The response carries the
// per-pair results plus the deduplicated union subgraph, so the UI can either
// highlight one chain in the current view or render the whole relationship
// network.
func (h *handlers) relationships(w http.ResponseWriter, r *http.Request) {
	if !h.dbReady(w, r) {
		return
	}
	q := r.URL.Query()
	maxHops := httpx.ArgInt(r, "max_hops", 4)
	if maxHops < 1 || maxHops > 6 {
		httpx.Error(w, http.StatusBadRequest, "max_hops must be between 1 and 6")
		return
	}

	type endpoint struct {
		typedID, kind string
		name          any
	}
	seen := map[string]struct{}{}
	var eps []endpoint
	for _, raw := range strings.Split(q.Get("ids"), ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, dup := seen[raw]; dup {
			continue
		}
		if len(eps) >= maxRelationshipIDs {
			httpx.ErrorMsg(w, http.StatusBadRequest, "Too many ids",
				fmt.Sprintf("at most %d distinct ids per request; pin fewer nodes or split the investigation", maxRelationshipIDs))
			return
		}
		kind, nameRaw, ok := resolveTypedID(raw)
		if !ok {
			httpx.ErrorMsg(w, http.StatusBadRequest, "Invalid typed id",
				fmt.Sprintf("%q: expected <type>_<name> where type is host, user or software", raw))
			return
		}
		name, ok := coerceTypedIDName(kind, nameRaw)
		if !ok {
			httpx.ErrorMsg(w, http.StatusBadRequest, "Invalid typed id", "host ids must be host_<fleet_host_id>")
			return
		}
		seen[raw] = struct{}{}
		eps = append(eps, endpoint{raw, kind, name})
	}
	if len(eps) < 2 {
		httpx.Error(w, http.StatusBadRequest, "ids is required: pass at least two distinct comma-separated typed ids")
		return
	}

	// All unordered pairs, computed with bounded concurrency; the first DB
	// error cancels the rest (the request fails as a whole, like /api/path).
	type pairIdx struct{ a, b int }
	var pairs []pairIdx
	for i := 0; i < len(eps); i++ {
		for j := i + 1; j < len(eps); j++ {
			pairs = append(pairs, pairIdx{i, j})
		}
	}
	results := make([]relationshipPair, len(pairs))
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		dbErr error
		sem   = make(chan struct{}, relationshipQueryParallelism)
	)
	for idx, p := range pairs {
		wg.Add(1)
		go func(idx int, p pairIdx) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			a, b := eps[p.a], eps[p.b]
			nodes, links, ordered, found, _, err := shortestPathQuery(ctx, h.d.DB, h.log(),
				a.kind, a.name, b.kind, b.name, maxHops)
			if err != nil {
				mu.Lock()
				if dbErr == nil {
					dbErr = err
				}
				mu.Unlock()
				cancel()
				return
			}
			rp := relationshipPair{From: a.typedID, To: b.typedID, Found: found,
				Via: []string{}, OrderedIDs: []string{}, Nodes: []any{}, Links: []any{}}
			if found {
				rp.Hops = len(ordered) - 1
				rp.OrderedIDs = ordered
				rp.Nodes = nodes
				rp.Links = links
				if len(ordered) > 2 {
					rp.Via = append(rp.Via, ordered[1:len(ordered)-1]...)
				}
			}
			results[idx] = rp
		}(idx, p)
	}
	wg.Wait()

	if dbErr != nil {
		switch {
		case graphdb.IsTransient(dbErr) || graphdb.IsClientError(dbErr):
			h.log().Warn("relationships query failed", "err", dbErr)
			httpx.Error(w, http.StatusServiceUnavailable, "Database transient error")
		default:
			h.log().Error("relationships query unexpected error", "err", dbErr)
			httpx.InternalError(w)
		}
		return
	}

	// Summary + deduplicated union subgraph.
	summary, unionNodes, unionLinks := relationshipSummary(results)
	ids := make([]string, 0, len(eps))
	for _, e := range eps {
		ids = append(ids, e.typedID)
	}
	h.log().Info("relationships computed", "ids", len(eps), "pairs", len(pairs),
		"pairs_connected", summary["pairs_connected"], "max_hops", maxHops)

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ids":      ids,
		"max_hops": maxHops,
		"summary":  summary,
		"pairs":    results,
		"nodes":    unionNodes,
		"links":    unionLinks,
	})
}

// relationshipSummary folds the per-pair results into the response summary
// and the deduplicated union subgraph (nodes by id, links by
// source::target::type). Pure: tested without a database.
func relationshipSummary(results []relationshipPair) (summary map[string]any, unionNodes, unionLinks []any) {
	connected, hopSum, maxPathHops := 0, 0, 0
	unresolved := []string{}
	nodesByID := map[string]struct{}{}
	unionNodes = []any{}
	linkKeys := map[string]struct{}{}
	unionLinks = []any{}
	for _, rp := range results {
		if rp.Found {
			connected++
			hopSum += rp.Hops
			if rp.Hops > maxPathHops {
				maxPathHops = rp.Hops
			}
		} else {
			unresolved = append(unresolved, rp.From+" ↔ "+rp.To)
		}
		for _, nv := range rp.Nodes {
			n := nv.(map[string]any)
			id, _ := n["id"].(string)
			if _, dup := nodesByID[id]; !dup {
				nodesByID[id] = struct{}{}
				unionNodes = append(unionNodes, n)
			}
		}
		for _, lv := range rp.Links {
			l := lv.(map[string]any)
			key := fmt.Sprint(l["source"], "::", l["target"], "::", l["type"])
			if _, dup := linkKeys[key]; !dup {
				linkKeys[key] = struct{}{}
				unionLinks = append(unionLinks, l)
			}
		}
	}
	avgHops := 0.0
	if connected > 0 {
		avgHops = math.Round(float64(hopSum)/float64(connected)*10) / 10
	}
	return map[string]any{
		"pairs_total":     len(results),
		"pairs_connected": connected,
		"avg_hops":        avgHops,
		"max_path_hops":   maxPathHops,
		"unresolved":      unresolved,
	}, unionNodes, unionLinks
}
