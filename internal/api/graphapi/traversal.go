package graphapi

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j/dbtype"

	"github.com/karmine05/fleet-hound/internal/graphdb"
	"github.com/karmine05/fleet-hound/internal/hostfilter"
	"github.com/karmine05/fleet-hound/internal/httpx"
	"github.com/karmine05/fleet-hound/internal/snapshot"
)

// CorrelateNodeCap is CORRELATE_NODE_CAP: max nodes in a /api/correlate ego network.
const CorrelateNodeCap = 500

var (
	kindLabel = map[string]string{"host": "Host", "user": "User", "software": "Software", "category": "Category", "vendor": "Vendor"}
	// Host nodes key on fleet_host_id (stable, unique) to match /api/graph/full ids.
	// Category/Vendor key on slug — the same key their hub ids (category_<slug>/
	// vendor_<slug>) carry, so a hub node is a valid correlate seed.
	kindKey = map[string]string{"host": "fleet_host_id", "user": "username", "software": "name", "category": "slug", "vendor": "slug"}
)

// resolveTypedID is _resolve_typed_id: ^(host|user|software)_(.+)$ with
// python `.` semantics (the name may not contain a newline).
func resolveTypedID(typedID string) (kind, name string, ok bool) {
	if typedID == "" || utf8.RuneCountInString(typedID) > 400 {
		return "", "", false
	}
	kind, name, found := strings.Cut(typedID, "_")
	if !found || kindLabel[kind] == "" || name == "" || strings.Contains(name, "\n") {
		return "", "", false
	}
	return kind, name, true
}

// coerceTypedIDName is _coerce_typed_id_name: host ids are ints.
func coerceTypedIDName(kind, name string) (any, bool) {
	if kind != "host" {
		return name, true
	}
	v, err := strconv.ParseInt(strings.TrimSpace(name), 10, 64)
	if err != nil {
		return nil, false
	}
	return v, true
}

func asNode(v any) (dbtype.Node, bool) {
	switch t := v.(type) {
	case dbtype.Node:
		return t, true
	case *dbtype.Node:
		if t != nil {
			return *t, true
		}
	}
	return dbtype.Node{}, false
}

// serializeGraphNode is _serialize_graph_node: a driver Node -> the
// /api/graph/full node shape, or nil.
func serializeGraphNode(v any) map[string]any {
	n, ok := asNode(v)
	if !ok {
		return nil
	}
	props, _ := graphdb.Value(n).(map[string]any)
	switch {
	case slices.Contains(n.Labels, "Host"):
		fid := props["fleet_host_id"]
		if fid == nil {
			return nil
		}
		node := map[string]any{
			"id":            "host_" + pyFmt(fid),
			"name":          props["hostname"],
			"display_name":  props["hostname"],
			"fleet_host_id": fid,
			"type":          "host",
			"details":       hostDetails(props),
		}
		// Surface OS/platform as explicit fields (they were only folded into
		// the details string) so the inspector can show host context.
		if truthy(props["platform"]) {
			node["platform"] = props["platform"]
		}
		if truthy(props["os_version"]) {
			node["os_version"] = props["os_version"]
		}
		return withTeam(node, props)
	case slices.Contains(n.Labels, "User"):
		if !truthy(props["username"]) {
			return nil
		}
		return userNode(props)
	case slices.Contains(n.Labels, "Software"):
		name := props["name"]
		if !truthy(name) {
			return nil
		}
		node := map[string]any{
			"id":      "software_" + pyFmt(name),
			"name":    name,
			"type":    "software",
			"details": "Latest: " + orStr(props["last_version"], "unknown"),
		}
		if truthy(props["category"]) {
			node["category"] = props["category"]
		}
		if truthy(props["wikidata_description"]) {
			node["description"] = props["wikidata_description"]
		}
		addSoftwareFacts(node, props)
		return node
	}
	return nil
}

func linkTypeForRel(t string) string {
	switch t {
	case "USES":
		return "uses"
	case "INSTALLED_ON":
		return "installed"
	}
	return strings.ToLower(t)
}

// canonicalLinkEndpoints orients an edge the way /api/graph/full emits it:
// (User)-[:USES]->(Host) and (Software)-[:INSTALLED_ON]->(Host). Traversal and
// shared-neighbor queries walk edges undirected; the link payload should not
// flip direction just because the traversal started on the Host.
func canonicalLinkEndpoints(first, second, relType string) (string, string) {
	switch relType {
	case "USES":
		if strings.HasPrefix(first, "user_") {
			return first, second
		}
		if strings.HasPrefix(second, "user_") {
			return second, first
		}
	case "INSTALLED_ON":
		if strings.HasPrefix(first, "software_") {
			return first, second
		}
		if strings.HasPrefix(second, "software_") {
			return second, first
		}
	}
	return first, second
}

// path replaces get_path (/api/path).
func (h *handlers) path(w http.ResponseWriter, r *http.Request) {
	if !h.dbReady(w, r) {
		return
	}
	q := r.URL.Query()
	fromID, toID := strings.TrimSpace(q.Get("from")), strings.TrimSpace(q.Get("to"))
	maxHops := httpx.ArgInt(r, "max_hops", 4)
	if maxHops < 1 || maxHops > 6 {
		httpx.Error(w, http.StatusBadRequest, "max_hops must be between 1 and 6")
		return
	}
	aKind, aRaw, okA := resolveTypedID(fromID)
	bKind, bRaw, okB := resolveTypedID(toID)
	if !okA || !okB {
		httpx.Error(w, http.StatusBadRequest, "Invalid typed id; expected <type>_<name>")
		return
	}
	aName, okA := coerceTypedIDName(aKind, aRaw)
	bName, okB := coerceTypedIDName(bKind, bRaw)
	if !okA || !okB {
		httpx.Error(w, http.StatusBadRequest, "Invalid typed id; host ids must be host_<fleet_host_id>")
		return
	}

	if fromID == toID {
		recs, err := h.d.DB.Run(r.Context(), fmt.Sprintf("MATCH (n:%s {%s: $name}) RETURN n LIMIT 1", kindLabel[aKind], kindKey[aKind]),
			map[string]any{"name": aName})
		if err != nil {
			h.log().Error("path identity lookup failed", "err", err)
			httpx.InternalError(w)
			return
		}
		if len(recs) == 0 {
			httpx.Error(w, http.StatusNotFound, "Node not found")
			return
		}
		n, _ := recs[0].Get("n")
		obj := serializeGraphNode(n)
		if obj == nil {
			httpx.Error(w, http.StatusNotFound, "Node not found")
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"nodes": []any{obj}, "links": []any{}, "ordered_ids": []any{obj["id"]},
		})
		return
	}

	nodes, links, ordered, found, strategy, err := shortestPathQuery(r.Context(), h.d.DB, h.log(),
		aKind, aName, bKind, bName, maxHops)
	if err != nil {
		switch {
		case graphdb.IsTransient(err) || graphdb.IsClientError(err):
			if strategy == "varlen" {
				h.log().Warn("path varlen failed", "err", err)
			} else {
				h.log().Warn("path BFS transient", "err", err)
			}
			httpx.Error(w, http.StatusServiceUnavailable, "Database transient error")
		default:
			if strategy == "varlen" {
				h.log().Error("path varlen unexpected error", "err", err)
				httpx.Error(w, http.StatusInternalServerError, "Path query failed")
			} else {
				h.log().Error("path query unexpected error", "err", err)
				httpx.InternalError(w)
			}
		}
		return
	}
	if !found {
		h.log().Info("path: no path", "from", fromID, "to", toID, "max_hops", maxHops, "strategy", strategy)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "links": []any{}, "ordered_ids": []any{}})
		return
	}
	h.log().Info("path found", "from", fromID, "to", toID, "strategy", strategy)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "links": links, "ordered_ids": ordered})
}

// shortestPathQuery is the shared core of /api/path and
// /api/relationships/paths:
// the BFS-then-variable-length shortest-path queries between two typed nodes
// and the parse of the first record into serialized nodes, links and ordered
// ids. found is false when no path exists within maxHops; strategy reports
// which query answered ("bfs" or "varlen"). The error is raw — callers map
// transient/client errors to 503 and everything else to 500, logging with the
// strategy-aware messages /api/path has always used.
func shortestPathQuery(ctx context.Context, db *graphdb.DB, log *slog.Logger,
	aKind string, aName any, bKind string, bName any, maxHops int,
) (nodes, links []any, ordered []string, found bool, strategy string, err error) {
	head := fmt.Sprintf("MATCH (a:%s {%s: $aname}), (b:%s {%s: $bname}) ",
		kindLabel[aKind], kindKey[aKind], kindLabel[bKind], kindKey[bKind])
	cypherBFS := head + fmt.Sprintf("MATCH p = (a)-[:USES|INSTALLED_ON *BFS 1..%d]-(b) ", maxHops) +
		"RETURN nodes(p) AS ns, relationships(p) AS rs LIMIT 1"
	cypherVarlen := head + fmt.Sprintf("MATCH p = (a)-[:USES|INSTALLED_ON *1..%d]-(b) ", maxHops) +
		"RETURN nodes(p) AS ns, relationships(p) AS rs " +
		"ORDER BY length(p) ASC LIMIT 1"
	params := map[string]any{"aname": aName, "bname": bName}

	strategy = "bfs"
	recs, err := db.Run(ctx, cypherBFS, params)
	if err != nil {
		if graphdb.IsTransient(err) {
			return nil, nil, nil, false, strategy, err
		}
		if !graphdb.IsClientError(err) {
			return nil, nil, nil, false, strategy, err
		}
		log.Info("path BFS syntax not supported, falling back to variable-length", "err", err)
		strategy = "varlen"
		recs, err = db.Run(ctx, cypherVarlen, params)
		if err != nil {
			return nil, nil, nil, false, strategy, err
		}
	}

	if len(recs) == 0 {
		return nil, nil, nil, false, strategy, nil
	}
	found = true

	nsRaw, _ := recs[0].Get("ns")
	rsRaw, _ := recs[0].Get("rs")
	ns, _ := nsRaw.([]any)
	rs, _ := rsRaw.([]any)

	nodes = []any{}
	ordered = []string{}
	seen := map[string]struct{}{}
	for _, n := range ns {
		obj := serializeGraphNode(n)
		if obj == nil {
			continue
		}
		id := obj["id"].(string)
		ordered = append(ordered, id)
		if _, dup := seen[id]; !dup {
			nodes = append(nodes, obj)
			seen[id] = struct{}{}
		}
	}
	links = []any{}
	for i, rv := range rs {
		if i >= len(ordered)-1 {
			break
		}
		typ := "USES"
		if rel, ok := rv.(dbtype.Relationship); ok {
			typ = rel.Type
		}
		src, tgt := canonicalLinkEndpoints(ordered[i], ordered[i+1], typ)
		links = append(links, map[string]any{
			"source": src, "target": tgt, "type": linkTypeForRel(typ),
		})
	}
	return nodes, links, ordered, true, strategy, nil
}

type corrRec struct {
	n, m any
	r    *dbtype.Relationship
}

// correlate replaces get_correlate (/api/correlate).
func (h *handlers) correlate(w http.ResponseWriter, r *http.Request) {
	if !h.dbReady(w, r) {
		return
	}
	typedID := strings.TrimSpace(r.URL.Query().Get("id"))
	depth := httpx.ArgInt(r, "depth", 2)
	if depth < 1 || depth > 3 {
		httpx.Error(w, http.StatusBadRequest, "depth must be between 1 and 3")
		return
	}
	kind, raw, ok := resolveTypedID(typedID)
	if !ok {
		httpx.Error(w, http.StatusBadRequest, "Invalid typed id; expected <type>_<name>")
		return
	}
	name, ok := coerceTypedIDName(kind, raw)
	if !ok {
		httpx.Error(w, http.StatusBadRequest, "Invalid typed id; host ids must be host_<fleet_host_id>")
		return
	}

	// ?peers=category|vendor answers "what else is like this" for a software
	// seed: other Software in the same Category node, or published by the
	// same Vendor node (the same taxonomy the scope filters use). The
	// grouping nodes ship as visible hubs (seed -> hub -> peer).
	// ?peers=members answers "show me everything in this hub" for a Category
	// or Vendor seed: the hub node plus every Software member.
	peersBy := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("peers")))
	if peersBy != "" {
		switch {
		case kind == "software" && (peersBy == "category" || peersBy == "vendor"):
			h.softwarePeers(w, r, name, peersBy)
		case kind == "host" && peersBy == "team":
			h.hostTeamPeers(w, r, name)
		case (kind == "category" || kind == "vendor") && peersBy == "members":
			h.taxonomyMembers(w, r, kind, graphdb.AsString(name))
		default:
			httpx.Error(w, http.StatusBadRequest,
				"peers must be category or vendor (software id), team (host id), or members (category/vendor id)")
			return
		}
		return
	}

	recs, truncated, found, err := h.correlateExpand(r, kind, name, depth)
	if err != nil {
		if hostfilter.IsValidationError(err) {
			httpx.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		if graphdb.IsTransient(err) {
			h.log().Warn("correlate transient", "err", err)
			httpx.Error(w, http.StatusServiceUnavailable, "Database transient error")
			return
		}
		h.log().Error("correlate failed", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "Correlate query failed")
		return
	}
	if !found {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "links": []any{}, "truncated": false})
		return
	}

	// ?types=host,software narrows the ego network to the node types the
	// caller's pivot preset cares about. Emitting only the focus types
	// renders disconnected soup — every link loses its bridge endpoint —
	// so the emitted set is: the seed, every focus-type node, and the
	// bridges that connect the focus set back to the seed (a node adjacent
	// to a focus node AND to the seed or another bridge). Links still drop
	// when an endpoint falls outside the set.
	allowed := map[string]bool{}
	if typesRaw := strings.TrimSpace(r.URL.Query().Get("types")); typesRaw != "" {
		for _, t := range strings.Split(typesRaw, ",") {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				allowed[t] = true
			}
		}
	}

	// Pass 1: serialize every reachable endpoint once, keyed by element id.
	objsByID := map[string]map[string]any{}
	adj := map[string]map[string]bool{}
	for _, rec := range recs {
		for _, gn := range []any{rec.n, rec.m} {
			obj := serializeGraphNode(gn)
			if obj == nil {
				continue
			}
			n, ok := asNode(gn)
			if !ok {
				continue
			}
			if _, dup := objsByID[n.ElementId]; !dup {
				objsByID[n.ElementId] = obj
			}
		}
		if rec.r == nil {
			continue
		}
		a, aOK := asNode(rec.n)
		b, bOK := asNode(rec.m)
		if !aOK || !bOK {
			continue
		}
		if adj[a.ElementId] == nil {
			adj[a.ElementId] = map[string]bool{}
		}
		if adj[b.ElementId] == nil {
			adj[b.ElementId] = map[string]bool{}
		}
		adj[a.ElementId][b.ElementId] = true
		adj[b.ElementId][a.ElementId] = true
	}

	// Pass 2: emission set. Without ?types= everything stays (the pre-bridge
	// behaviour, byte-for-byte); with it, focus + seed + bridges only.
	emit := map[string]bool{}
	if len(allowed) == 0 {
		for id := range objsByID {
			emit[id] = true
		}
	} else {
		focus := map[string]bool{}
		for id, obj := range objsByID {
			t, _ := obj["type"].(string)
			if allowed[t] {
				focus[id] = true
				emit[id] = true
			}
		}
		seedID := ""
		if len(recs) > 0 {
			if n, ok := asNode(recs[0].n); ok {
				seedID = n.ElementId
				emit[seedID] = true // the seed anchors the exploration
			}
		}
		// Bridges: grow from the seed outward; a candidate joins only when
		// it touches a focus node and the seed side. Round cap keeps a
		// pathological graph from spinning (real pivot shapes need <=2).
		for round := 0; round < 8; round++ {
			changed := false
			for id, nbs := range adj {
				if emit[id] || focus[id] {
					continue
				}
				touchesFocus := false
				for f := range nbs {
					if focus[f] {
						touchesFocus = true
						break
					}
				}
				if !touchesFocus {
					continue
				}
				touchesSeedSide := id == seedID
				for x := range nbs {
					if x == seedID || (emit[x] && !focus[x]) {
						touchesSeedSide = true
						break
					}
				}
				if touchesSeedSide {
					emit[id] = true
					changed = true
				}
			}
			if !changed {
				break
			}
		}
	}

	var order []string
	nodesByID := map[string]map[string]any{}
	put := func(obj map[string]any) {
		id := obj["id"].(string)
		if _, ok := nodesByID[id]; !ok {
			order = append(order, id)
		}
		nodesByID[id] = obj
	}
	byElement := map[string]map[string]any{}
	for _, rec := range recs {
		for _, gn := range []any{rec.n, rec.m} {
			n, ok := asNode(gn)
			if !ok || !emit[n.ElementId] {
				continue
			}
			if obj := objsByID[n.ElementId]; obj != nil {
				put(obj) // put dedupes by id
				byElement[n.ElementId] = obj
			}
		}
	}
	linkKeys := map[string]struct{}{}
	links := []any{}
	for _, rec := range recs {
		if rec.r == nil {
			continue
		}
		rel := rec.r
		// a and b are returned with r, so endpoints resolve through byElement;
		// a hollow endpoint (python serialized to None) is skipped.
		start, end := byElement[rel.StartElementId], byElement[rel.EndElementId]
		if start == nil || end == nil {
			continue
		}
		put(start)
		put(end)
		src, tgt := start, end
		switch rel.Type {
		case "USES":
			if start["type"] != "user" {
				src, tgt = end, start
			}
		case "INSTALLED_ON":
			if start["type"] != "software" {
				src, tgt = end, start
			}
		}
		key := rel.Type + "::" + src["id"].(string) + "::" + tgt["id"].(string)
		if _, dup := linkKeys[key]; dup {
			continue
		}
		linkKeys[key] = struct{}{}
		links = append(links, map[string]any{"source": src["id"], "target": tgt["id"], "type": linkTypeForRel(rel.Type)})
	}
	nodes := make([]any, 0, len(order))
	for _, id := range order {
		nodes = append(nodes, nodesByID[id])
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "links": links, "truncated": truncated})
}

// maxPeersPerQuery caps the peer cloud a ?peers= request may return; the
// graph view is readable to a few hundred nodes and a category like
// "security" matches a lot of the fleet.
const maxPeersPerQuery = 200

// softwarePeers returns the seed plus the software nodes that share a
// Category node (peersBy=category, ranked by overlap size) or a Vendor node
// (peersBy=vendor), each tied to the seed by a neutral link whose type is
// the grouping key and whose "shared" list carries the matched slugs.
// Query-heavy, verified by hand: see commit history.
func (h *handlers) softwarePeers(w http.ResponseWriter, r *http.Request, name any, peersBy string) {
	ctx, db := r.Context(), h.d.DB
	seedRecs, err := db.Run(ctx,
		"MATCH (s:Software {name: $name}) RETURN s AS n LIMIT 1",
		map[string]any{"name": name})
	if err != nil {
		if graphdb.IsTransient(err) {
			h.log().Warn("correlate peers transient", "err", err)
			httpx.Error(w, http.StatusServiceUnavailable, "Database transient error")
			return
		}
		h.log().Error("correlate peers failed", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "Correlate query failed")
		return
	}
	if len(seedRecs) == 0 {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "links": []any{}, "truncated": false})
		return
	}
	seedRaw, _ := seedRecs[0].Get("n")
	seedObj := serializeGraphNode(seedRaw)
	if seedObj == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "links": []any{}, "truncated": false})
		return
	}
	seedID, _ := seedObj["id"].(string)

	// Category peers: one row per peer with the matched category slugs,
	// ranked by how much they overlap the seed. Vendor peers: same vendor.
	// LIMIT cap+1 so truncation is reportable without a second query.
	cypher := `
		MATCH (s:Software {name: $name})
		`
	if peersBy == "category" {
		cypher += `
		MATCH (s:Software {name: $name})-[:IN_CATEGORY]->(c:Category)
		WITH c, s
		MATCH (o:Software)-[:IN_CATEGORY]->(c)
		WHERE o <> s
		WITH o, collect(DISTINCT c.slug) AS shared
		RETURN o AS peer, shared
		ORDER BY size(shared) DESC, o.name ASC`
	} else {
		cypher += `
		MATCH (s:Software {name: $name})-[:PUBLISHED_BY]->(v:Vendor)
		WITH v, s
		MATCH (o:Software)-[:PUBLISHED_BY]->(v)
		WHERE o <> s
		WITH o, collect(DISTINCT v.slug) AS shared
		RETURN o AS peer, shared
		ORDER BY o.name ASC`
	}
	cypher += fmt.Sprintf("\n		LIMIT %d", maxPeersPerQuery+1)

	rows, err := db.Run(ctx, cypher, map[string]any{"name": name})
	if err != nil {
		if graphdb.IsTransient(err) {
			h.log().Warn("correlate peers transient", "err", err)
			httpx.Error(w, http.StatusServiceUnavailable, "Database transient error")
			return
		}
		h.log().Error("correlate peers query failed", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "Correlate query failed")
		return
	}
	truncated := len(rows) > maxPeersPerQuery
	if truncated {
		rows = rows[:maxPeersPerQuery]
	}

	nodes := []any{seedObj}
	links := []any{}
	seen := map[string]bool{seedID: true}

	// The seed's taxonomy hubs — the Category/Vendor nodes it belongs to —
	// become the connective tissue of the ego network: seed -> hub -> peer.
	// The grouping nodes used to be dropped and every peer hung off the seed
	// with a neutral link, so the graph drew a star instead of the shared-
	// taxonomy structure it is really made of. Hubs are serialized inline
	// (serializeGraphNode only knows Host/User/Software, and widening it would
	// change every consumer's output).
	hubQuery := "MATCH (s:Software {name: $name})-[:PUBLISHED_BY]->(v:Vendor) RETURN v.slug AS slug"
	if peersBy == "category" {
		hubQuery = "MATCH (s:Software {name: $name})-[:IN_CATEGORY]->(c:Category) " +
			"RETURN c.slug AS slug, c.name AS name, c.bucket AS bucket, c.parent AS parent"
	}
	hubRows, err := db.Run(ctx, hubQuery, map[string]any{"name": name})
	if err != nil {
		h.log().Error("correlate peers hub query failed", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "Correlate query failed")
		return
	}
	hubIDBySlug := map[string]string{}
	for _, hr := range hubRows {
		slugRaw, _ := hr.Get("slug")
		slug := graphdb.AsString(slugRaw)
		if slug == "" {
			continue
		}
		hubID := peersBy + "_" + slug
		hubIDBySlug[slug] = hubID
		if seen[hubID] {
			continue
		}
		seen[hubID] = true
		nameRaw, _ := hr.Get("name")
		hubName := graphdb.AsString(nameRaw)
		if hubName == "" {
			hubName = slug
		}
		hubNode := map[string]any{
			"id":      hubID,
			"name":    hubName,
			"type":    peersBy,
			"details": hubName + " · " + peersBy + " hub",
		}
		if peersBy == "category" {
			if bRaw, ok := hr.Get("bucket"); ok {
				if b := graphdb.AsString(bRaw); b != "" {
					hubNode["bucket"] = b
				}
			}
			if pRaw, ok := hr.Get("parent"); ok {
				if p := graphdb.AsString(pRaw); p != "" {
					hubNode["parent"] = p
				}
			}
		}
		nodes = append(nodes, hubNode)
		links = append(links, map[string]any{"source": seedID, "target": hubID, "type": peersBy})
	}

	for _, row := range rows {
		raw, _ := row.Get("peer")
		obj := serializeGraphNode(raw)
		if obj == nil {
			continue
		}
		id, _ := obj["id"].(string)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		nodes = append(nodes, obj)
		sharedRaw, _ := row.Get("shared")
		// Peer -> each hub it shares with the seed. If a shared slug somehow
		// has no hub node, fall back to a seed link so the peer never floats.
		linked := false
		for _, slug := range peersSharedSlugs(sharedRaw) {
			if hubID, ok := hubIDBySlug[slug]; ok {
				links = append(links, map[string]any{
					"source": hubID, "target": id, "type": peersBy, "shared": []any{slug},
				})
				linked = true
			}
		}
		if !linked {
			links = append(links, map[string]any{
				"source": seedID, "target": id, "type": peersBy, "shared": sharedRaw,
			})
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "links": links, "truncated": truncated})
}

// peersSharedSlugs normalizes a peers query's collect(DISTINCT slug) value
// (driver []any, or a bare string on very old rows) into a string slice.
func peersSharedSlugs(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, it := range t {
			if s, ok := it.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if t != "" {
			return []string{t}
		}
	}
	return nil
}

// taxonomyMembers answers "show me everything in this hub" for a Category or
// Vendor seed: the hub node plus every Software member, hub -> member links.
// This is the launchpad half of the taxonomy hubs — the peers=category/vendor
// clouds draw the hub, this walks out from it. The hub is serialized inline
// (serializeGraphNode only knows Host/User/Software); members are capped like
// the other peer clouds.
func (h *handlers) taxonomyMembers(w http.ResponseWriter, r *http.Request, kind, slug string) {
	ctx, db := r.Context(), h.d.DB
	label := kindLabel[kind] // "Category" or "Vendor"
	edge := "IN_CATEGORY"
	if kind == "vendor" {
		edge = "PUBLISHED_BY"
	}
	hubRecs, err := db.Run(ctx, fmt.Sprintf("MATCH (n:%s {slug: $slug}) RETURN n LIMIT 1", label),
		map[string]any{"slug": slug})
	if err != nil {
		h.log().Error("taxonomy members hub query failed", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "Correlate query failed")
		return
	}
	hubID := kind + "_" + slug
	if len(hubRecs) == 0 {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "links": []any{}, "truncated": false})
		return
	}
	hubRaw, _ := hubRecs[0].Get("n")
	hubN, _ := asNode(hubRaw)
	props, _ := graphdb.Value(hubN).(map[string]any)
	hubName := slug
	details := slug + " · " + kind + " hub"
	hubNode := map[string]any{"id": hubID, "name": hubName, "type": kind, "details": details}
	if kind == "category" {
		if nm := graphdb.AsString(props["name"]); nm != "" {
			hubName = nm
			hubNode["name"] = nm
			hubNode["details"] = nm + " · category hub"
		}
		if b := graphdb.AsString(props["bucket"]); b != "" {
			hubNode["bucket"] = b
		}
		if p := graphdb.AsString(props["parent"]); p != "" {
			hubNode["parent"] = p
		}
	}

	memberRecs, err := db.Run(ctx, fmt.Sprintf(
		"MATCH (s:Software)-[:%s]->(n:%s {slug: $slug}) RETURN s AS member LIMIT %d",
		edge, label, maxPeersPerQuery+1), map[string]any{"slug": slug})
	if err != nil {
		h.log().Error("taxonomy members query failed", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "Correlate query failed")
		return
	}
	truncated := len(memberRecs) > maxPeersPerQuery
	if truncated {
		memberRecs = memberRecs[:maxPeersPerQuery]
	}
	nodes := []any{hubNode}
	links := []any{}
	seen := map[string]bool{hubID: true}
	for _, mr := range memberRecs {
		raw, _ := mr.Get("member")
		obj := serializeGraphNode(raw)
		if obj == nil {
			continue
		}
		id, _ := obj["id"].(string)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		nodes = append(nodes, obj)
		links = append(links, map[string]any{"source": hubID, "target": id, "type": kind})
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "links": links, "truncated": truncated})
}

// hostTeamPeers answers "same team" for a host seed: every other Host
// with the same team_id, tied to the seed by a neutral link carrying the
// team name in "shared". Team membership is a property today (the plan's
// Team node is not landed), so this is a property-peer query like
// softwarePeers, not a traversal.
func (h *handlers) hostTeamPeers(w http.ResponseWriter, r *http.Request, name any) {
	ctx, db := r.Context(), h.d.DB
	seedRecs, err := db.Run(ctx,
		"MATCH (s:Host {fleet_host_id: $fid}) RETURN s AS n LIMIT 1",
		map[string]any{"fid": name})
	if err != nil {
		if graphdb.IsTransient(err) {
			h.log().Warn("correlate peers transient", "err", err)
			httpx.Error(w, http.StatusServiceUnavailable, "Database transient error")
			return
		}
		h.log().Error("correlate peers failed", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "Correlate query failed")
		return
	}
	if len(seedRecs) == 0 {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "links": []any{}, "truncated": false})
		return
	}
	seedRaw, _ := seedRecs[0].Get("n")
	seedObj := serializeGraphNode(seedRaw)
	if seedObj == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "links": []any{}, "truncated": false})
		return
	}
	seedID, _ := seedObj["id"].(string)

	rows, err := db.Run(ctx, `
		MATCH (s:Host {fleet_host_id: $fid})
		WHERE s.team_id IS NOT NULL
		MATCH (o:Host)
		WHERE o.team_id = s.team_id AND o <> s
		RETURN o AS peer, coalesce(s.team_name, toString(s.team_id)) AS team
		ORDER BY o.hostname ASC
		LIMIT `+fmt.Sprintf("%d", maxPeersPerQuery+1),
		map[string]any{"fid": name})
	if err != nil {
		if graphdb.IsTransient(err) {
			h.log().Warn("correlate peers transient", "err", err)
			httpx.Error(w, http.StatusServiceUnavailable, "Database transient error")
			return
		}
		h.log().Error("correlate peers query failed", "err", err)
		httpx.Error(w, http.StatusInternalServerError, "Correlate query failed")
		return
	}
	truncated := len(rows) > maxPeersPerQuery
	if truncated {
		rows = rows[:maxPeersPerQuery]
	}

	nodes := []any{seedObj}
	links := []any{}
	seen := map[string]bool{seedID: true}
	for _, row := range rows {
		raw, _ := row.Get("peer")
		obj := serializeGraphNode(raw)
		if obj == nil {
			continue
		}
		id, _ := obj["id"].(string)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		nodes = append(nodes, obj)
		team, _ := row.Get("team")
		links = append(links, map[string]any{
			"source": seedID, "target": id, "type": "team", "shared": []any{team},
		})
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "links": links, "truncated": truncated})
}

// correlateExpand is the bounded hop-by-hop expansion of get_correlate: one
// LIMITed query per hop, the ego network capped at CorrelateNodeCap nodes.
func (h *handlers) correlateExpand(r *http.Request, kind string, name any, depth int) (recs []corrRec, truncated, found bool, err error) {
	ctx, db := r.Context(), h.d.DB
	// B1 scope on the ego network: ?team/?platform/?labels restrict which
	// Host nodes the walk may pass through. The seed itself is an explicit
	// request and always stays; out-of-scope hosts simply do not expand
	// (software/users are never host-scoped, so they always pass).
	scopeFrag, scopeParams, err := hostfilter.ApplyHostFilters(r.URL.Query(), "b", false)
	if err != nil {
		return nil, false, false, err
	}
	bHostScope := ""
	if scopeFrag != "" {
		bHostScope = " AND (NOT b:Host OR " + strings.TrimPrefix(scopeFrag, " AND ") + ")"
	}
	seedRecs, err := db.Run(ctx, fmt.Sprintf("MATCH (n:%s {%s: $name}) RETURN n, id(n) AS nid LIMIT 1", kindLabel[kind], kindKey[kind]),
		map[string]any{"name": name})
	if err != nil || len(seedRecs) == 0 {
		return nil, false, false, err
	}
	seedN, _ := seedRecs[0].Get("n")
	seedID, _ := seedRecs[0].Get("nid")
	recs = append(recs, corrRec{n: seedN})
	seen := map[any]struct{}{seedID: {}}
	seenList := []any{seedID}
	frontier := []any{seedID}
	for range depth {
		budget := CorrelateNodeCap - len(seen)
		if budget <= 0 || len(frontier) == 0 {
			truncated = truncated || len(frontier) > 0
			break
		}
		rows, err := db.Run(ctx, "MATCH (a)-[r:USES|INSTALLED_ON]-(b) "+
			"WHERE id(a) IN $frontier AND NOT id(b) IN $seen"+bHostScope+
			" RETURN a, r, b, id(b) AS bid LIMIT $limit",
			corrExpandParams(frontier, seenList, budget, scopeParams))
		if err != nil {
			return nil, false, true, err
		}
		if len(rows) > budget {
			truncated = true
			rows = rows[:budget]
		}
		frontier = nil
		for _, row := range rows {
			a, _ := row.Get("a")
			b, _ := row.Get("b")
			rv, _ := row.Get("r")
			var rel *dbtype.Relationship
			switch rr := rv.(type) {
			case dbtype.Relationship:
				rel = &rr
			case *dbtype.Relationship:
				rel = rr
			}
			recs = append(recs, corrRec{n: a, m: b, r: rel})
			bid, _ := row.Get("bid")
			if _, dup := seen[bid]; !dup {
				seen[bid] = struct{}{}
				seenList = append(seenList, bid)
				frontier = append(frontier, bid)
			}
		}
	}
	return recs, truncated, true, nil
}

// corrExpandParams builds the BFS query params for one correlateExpand
// round: the walk state plus the (immutable) host-scope params from
// ApplyHostFilters.
func corrExpandParams(frontier, seen []any, budget int, scopeParams map[string]any) map[string]any {
	params := map[string]any{
		"frontier": frontier,
		"seen":     seen,
		"limit":    int64(budget + 1),
	}
	for k, v := range scopeParams {
		params[k] = v
	}
	return params
}

// adoptionTimeline answers A3's adoption sparkline: how many hosts carried
// one software title across the snapshot history. Snapshots are sampled
// evenly (oldest and newest included); each sampled file is scanned once
// for INSTALLED_ON edges touching the title, counting distinct hosts.
// Read-only and on demand — no pre-aggregation, no new state.
func (h *handlers) adoptionTimeline(w http.ResponseWriter, r *http.Request) error {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" || name == "all" {
		httpx.Error(w, http.StatusBadRequest, "name is required")
		return nil
	}
	points := httpx.Clamp(int(httpx.ArgInt(r, "points", 24)), 4, 64)
	items, err := snapshot.ListSnapshots(h.d.Cfg.SnapshotDir)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"name": name, "points": []any{}, "sampled": 0, "snapshots_total": 0,
		})
		return nil
	}
	// items are newest-first; sample evenly including both ends. When more
	// points are asked for than snapshots exist, every snapshot is used.
	n := len(items)
	idxs := make([]int, 0, points)
	for i := 0; i < points; i++ {
		idx := int(float64(i) * float64(n-1) / float64(points-1))
		if idx >= n {
			idx = n - 1
		}
		if len(idxs) == 0 || idx != idxs[len(idxs)-1] {
			idxs = append(idxs, idx)
		}
	}
	prefix := "software_" + name
	pts := make([]map[string]any, 0, len(idxs))
	for _, idx := range idxs {
		path, _ := items[idx]["path"].(string)
		hosts, serr := countSnapshotHosts(path, prefix)
		if serr != nil {
			return serr
		}
		pts = append(pts, map[string]any{"ts": items[idx]["ts"], "hosts": hosts})
	}
	slices.Reverse(pts) // chronological for the sparkline
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"name": name, "points": pts, "sampled": len(pts), "snapshots_total": n,
	})
	return nil
}

// countSnapshotHosts scans one snapshot for INSTALLED_ON edges from the
// software id and returns the number of distinct hosts carrying it.
func countSnapshotHosts(path, softwareID string) (int, error) {
	f, err := os.Open(path) // #nosec G304 -- path comes from a glob of SnapshotDir
	if err != nil {
		return 0, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, err
	}
	defer gz.Close()
	dec := json.NewDecoder(gz)
	seen := map[string]struct{}{}
	for {
		var row struct {
			Type  string `json:"type"`
			Label string `json:"label"`
			From  string `json:"from"`
			To    string `json:"to"`
		}
		if derr := dec.Decode(&row); derr != nil {
			if derr == io.EOF {
				break
			}
			return 0, derr
		}
		if row.Type == "edge" && row.Label == "INSTALLED_ON" && row.From == softwareID {
			seen[row.To] = struct{}{}
		}
	}
	return len(seen), nil
}

// snapshots replaces list_snapshots_route (/api/snapshots).
func (h *handlers) snapshots(w http.ResponseWriter, r *http.Request) error {
	items, err := snapshot.ListSnapshots(h.d.Cfg.SnapshotDir)
	if err != nil {
		return fmt.Errorf("list snapshots: %w", err)
	}
	if limitRaw := strings.TrimSpace(r.URL.Query().Get("limit")); limitRaw != "" {
		limit, err := pyInt(limitRaw)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "limit must be an integer")
			return nil
		}
		if limit < 1 {
			httpx.Error(w, http.StatusBadRequest, "limit must be positive")
			return nil
		}
		items = items[:min(limit, 500, len(items))]
	}
	out := make([]any, 0, len(items))
	for _, it := range items {
		out = append(out, map[string]any{
			"ts": it["ts"], "slug": it["slug"], "hosts": it["hosts"],
			"users": it["users"], "software": it["software"], "edges": it["edges"],
		})
	}
	httpx.WriteJSON(w, http.StatusOK, out)
	return nil
}

// sanitizeSnapshotToken is re.sub(r"[^A-Za-z0-9._\-]", "", token)[:100].
func sanitizeSnapshotToken(token string) string {
	var b strings.Builder
	for i := 0; i < len(token) && b.Len() < 100; i++ {
		c := token[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// resolveSnapshotPath is _resolve_snapshot_path: ts or slug -> on-disk path.
func (h *handlers) resolveSnapshotPath(token string) string {
	safe := sanitizeSnapshotToken(token)
	if safe == "" {
		return ""
	}
	dir := h.d.Cfg.SnapshotDir
	if c := filepath.Join(dir, safe+".jsonl.gz"); isFile(c) {
		return c
	}
	items, err := snapshot.ListSnapshots(dir)
	if err != nil {
		return ""
	}
	for _, it := range items {
		if it["ts"] == token || it["slug"] == token {
			if p, _ := it["path"].(string); p != "" && isFile(p) {
				return p
			}
		}
	}
	return ""
}

// diff replaces get_diff (/api/diff).
func (h *handlers) diff(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a, b := strings.TrimSpace(q.Get("from")), strings.TrimSpace(q.Get("to"))
	if a == "" || b == "" {
		httpx.Error(w, http.StatusBadRequest, "from and to are required")
		return
	}
	aPath, bPath := h.resolveSnapshotPath(a), h.resolveSnapshotPath(b)
	if aPath == "" || bPath == "" {
		httpx.Error(w, http.StatusNotFound, "snapshot not found")
		return
	}
	res, err := snapshot.DiffSnapshots(aPath, bPath)
	if err != nil {
		h.log().Error("diff failed", "err", err)
		httpx.ErrorMsg(w, http.StatusInternalServerError, "Diff failed", httpx.DebugMsg(h.d.Debug(), err))
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
