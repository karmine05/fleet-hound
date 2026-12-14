package hostfilter

import (
	"context"
	"net/url"
	"sort"
	"strings"

	"github.com/karmine05/fleet-hound/internal/graphdb"
)

// Software-side scope (B1): ?category / ?kinds / ?family / ?vendor /
// ?source narrow a view to the software those params select. The resolver
// is shared by /api/graph/full, /api/shadow-it and /api/search so the
// scope means the same thing on every surface.

// SoftwareQuerier is the minimal database surface ResolveSoftwareScope
// needs; *graphdb.DB satisfies it.
type SoftwareQuerier interface {
	Query(ctx context.Context, cypher string, params map[string]any) ([]map[string]any, error)
}

// ResolveSoftwareScope returns the software names selected by the
// software-side scope params plus the distinct host ids carrying them.
// active is false when no scope param is set (the caller then skips the
// filter entirely). Memgraph's EXISTS() rejects WHERE inside a pattern,
// so each dimension is its own join query, intersected in Go.
func ResolveSoftwareScope(ctx context.Context, db SoftwareQuerier, q url.Values) (names []string, hosts []int64, active bool, err error) {
	sets := make([]map[string]struct{}, 0, 5)
	collect := func(cypher string, params map[string]any) error {
		recs, qerr := db.Query(ctx, cypher, params)
		if qerr != nil {
			return qerr
		}
		set := make(map[string]struct{}, len(recs))
		for _, rec := range recs {
			if n, ok := rec["name"].(string); ok {
				set[n] = struct{}{}
			}
		}
		sets = append(sets, set)
		return nil
	}
	if cat := strings.ToLower(strings.TrimSpace(q.Get("category"))); cat != "" && !strings.EqualFold(cat, "all") {
		if cerr := collect("MATCH (s:Software)-[:IN_CATEGORY]->(c:Category) "+
			"WHERE c.slug = $cat OR toLower(c.bucket) = $cat OR toLower(c.bucket) = $catSp "+
			"   OR toLower(c.name) CONTAINS toLower($cat) "+
			"RETURN DISTINCT s.name AS name",
			map[string]any{"cat": cat, "catSp": strings.ReplaceAll(cat, "-", " ")}); cerr != nil {
			return nil, nil, false, cerr
		}
	}
	if kindsRaw := strings.TrimSpace(q.Get("kinds")); kindsRaw != "" && !strings.EqualFold(kindsRaw, "all") {
		if cerr := collect("MATCH (s:Software) WHERE s.kind IN $kinds RETURN DISTINCT s.name AS name",
			map[string]any{"kinds": csvSplit(kindsRaw)}); cerr != nil {
			return nil, nil, false, cerr
		}
	}
	if fam := strings.ToLower(strings.TrimSpace(q.Get("family"))); fam != "" && !strings.EqualFold(fam, "all") {
		if cerr := collect("MATCH (s:Software)-[:PART_OF]->(:AppFamily {slug: $fam}) "+
			"RETURN DISTINCT s.name AS name", map[string]any{"fam": fam}); cerr != nil {
			return nil, nil, false, cerr
		}
	}
	if ven := strings.ToLower(strings.TrimSpace(q.Get("vendor"))); ven != "" && !strings.EqualFold(ven, "all") {
		if cerr := collect("MATCH (s:Software)-[:PUBLISHED_BY]->(:Vendor {slug: $ven}) "+
			"RETURN DISTINCT s.name AS name", map[string]any{"ven": ven}); cerr != nil {
			return nil, nil, false, cerr
		}
	}
	if srcRaw := strings.TrimSpace(q.Get("source")); srcRaw != "" && !strings.EqualFold(srcRaw, "all") {
		if cerr := collect("MATCH (s:Software) "+
			"WHERE any(_src IN coalesce(s.sources, []) WHERE _src IN $srcs) "+
			"RETURN DISTINCT s.name AS name", map[string]any{"srcs": csvSplit(srcRaw)}); cerr != nil {
			return nil, nil, false, cerr
		}
	}
	// ?risk_bands=critical,high[,unassessed] narrows to software whose stored
	// extintel risk_band is one of the named bands; "unassessed" matches
	// software with no band. (Distinct from shadow-it's detection-level
	// ?risk, which filters computed detections, not stored node properties.)
	if rbRaw := strings.TrimSpace(q.Get("risk_bands")); rbRaw != "" && !strings.EqualFold(rbRaw, "all") {
		bands := make([]string, 0, 4)
		hasUnassessed := false
		for _, b := range csvSplit(rbRaw) {
			if strings.EqualFold(b, "unassessed") {
				hasUnassessed = true
				continue
			}
			bands = append(bands, strings.ToLower(b))
		}
		if len(bands) > 0 || hasUnassessed {
			if cerr := collect("MATCH (s:Software) "+
				"WHERE s.risk_band IN $bands OR ($unassessed AND s.risk_band IS NULL) "+
				"RETURN DISTINCT s.name AS name",
				map[string]any{"bands": bands, "unassessed": hasUnassessed}); cerr != nil {
				return nil, nil, false, cerr
			}
		}
	}
	if len(sets) == 0 {
		return nil, nil, false, nil
	}
	names = make([]string, 0, len(sets[0]))
	for n := range sets[0] {
		names = append(names, n)
	}
	for _, set := range sets[1:] {
		kept := names[:0]
		for _, n := range names {
			if _, ok := set[n]; ok {
				kept = append(kept, n)
			}
		}
		names = kept
	}
	sort.Strings(names)
	if len(names) > 0 {
		recs, herr := db.Query(ctx,
			"MATCH (s:Software)-[:INSTALLED_ON]->(h:Host) WHERE s.name IN $names "+
				"RETURN DISTINCT h.fleet_host_id AS fid", map[string]any{"names": names})
		if herr != nil {
			return nil, nil, false, herr
		}
		hosts = make([]int64, 0, len(recs))
		for _, rec := range recs {
			if fid, ok := graphdb.AsInt64(rec["fid"]); ok {
				hosts = append(hosts, fid)
			}
		}
	}
	return names, hosts, true, nil
}

func csvSplit(raw string) []string {
	out := make([]string, 0, 4)
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
