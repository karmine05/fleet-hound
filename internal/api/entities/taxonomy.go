package entities

import (
	"net/http"
	"sort"

	"github.com/karmine05/fleet-hound/internal/app"
	"github.com/karmine05/fleet-hound/internal/hostfilter"
	"github.com/karmine05/fleet-hound/internal/httpx"
)

// Taxonomy endpoints: the repackaged software inventory as first-class graph
// citizens. Categories fold the enricher's free-text Wikipedia categories
// into a bucket tree; families and vendors roll software up into products and
// the organizations behind them. All three are read-only projections over the
// derived layer built by ingest.DeriveTaxonomy.

// getCategories returns the category tree with per-category and per-bucket
// coverage: ?team= and ?platform= scope the host counts like the rest of the
// inventory API.
func getCategories(d *app.Deps, w http.ResponseWriter, r *http.Request) error {
	if dbDown(d, w, r) {
		return nil
	}
	ctx, db := r.Context(), d.DB
	frag, params, ferr := hostfilter.ApplyHostFilters(r.URL.Query(), "h", false)
	if ferr != nil {
		httpx.ErrorMsg(w, http.StatusBadRequest, "Invalid filter", ferr.Error())
		return nil
	}
	cats, err := db.Query(ctx,
		"MATCH (c:Category) "+
			"OPTIONAL MATCH (c)<-[:IN_CATEGORY]-(s:Software) "+
			"WITH c, collect(DISTINCT s) AS sw "+
			"RETURN c.slug AS slug, c.name AS name, c.bucket AS bucket, c.parent AS parent, "+
			"       size(sw) AS software_count", nil)
	if err != nil {
		return err
	}
	hosts, err := db.Query(ctx,
		"MATCH (c:Category)<-[:IN_CATEGORY]-(:Software)-[:INSTALLED_ON]->(h:Host) "+
			"WHERE 1=1"+frag+
			" RETURN c.slug AS slug, count(DISTINCT h) AS host_count", params)
	if err != nil {
		return err
	}
	hostBySlug := map[string]int64{}
	for _, rec := range hosts {
		if slug, ok := rec["slug"].(string); ok {
			hostBySlug[slug] = intOf(rec["host_count"])
		}
	}
	// Bucket host coverage is distinct hosts across the whole bucket, not
	// the sum of its categories' counts — the same host carries software in
	// several categories and the sum used to read as more hosts than the
	// fleet has.
	bucketHosts, err := db.Query(ctx,
		"MATCH (c:Category)<-[:IN_CATEGORY]-(:Software)-[:INSTALLED_ON]->(h:Host) "+
			"WHERE 1=1"+frag+
			" RETURN c.bucket AS bucket, count(DISTINCT h) AS host_count", params)
	if err != nil {
		return err
	}
	bucketHostBy := map[string]int64{}
	for _, rec := range bucketHosts {
		if b, ok := rec["bucket"].(string); ok {
			bucketHostBy[b] = intOf(rec["host_count"])
		}
	}
	out := make([]map[string]any, 0, len(cats))
	for _, rec := range cats {
		slug, _ := rec["slug"].(string)
		row := map[string]any{
			"slug":           slug,
			"name":           orStr(rec["name"], slug),
			"bucket":         orStr(rec["bucket"], "Uncategorised"),
			"parent":         orStrNil(rec["parent"]),
			"software_count": intOf(rec["software_count"]),
			"host_count":     hostBySlug[slug],
		}
		out = append(out, row)
	}
	// Bucket software coverage must be distinct titles across the bucket, not
	// the sum of its categories' counts: software in two categories of one
	// bucket was double-counted, so the tile promised more packages than the
	// scoped graph (which unions by name) ever delivered — the same disease
	// as the flattened queue_remaining. Hosts already dedupe this way.
	bucketSw, err := db.Query(ctx,
		"MATCH (c:Category)<-[:IN_CATEGORY]-(s:Software) "+
			"RETURN c.bucket AS bucket, count(DISTINCT s.name) AS software_count", nil)
	if err != nil {
		return err
	}
	bucketSwBy := map[string]int64{}
	for _, rec := range bucketSw {
		if b, ok := rec["bucket"].(string); ok {
			bucketSwBy[b] = intOf(rec["software_count"])
		}
	}
	buckets := map[string]map[string]any{}
	for _, row := range out {
		bname, _ := row["bucket"].(string)
		b, ok := buckets[bname]
		if !ok {
			b = map[string]any{"name": bname, "software_count": int64(0), "host_count": int64(0), "categories": []any{}}
			buckets[bname] = b
		}
		b["software_count"] = b["software_count"].(int64) + row["software_count"].(int64)
		b["categories"] = append(b["categories"].([]any), row)
	}
	for name, b := range buckets {
		if hc, ok := bucketHostBy[name]; ok {
			b["host_count"] = hc
		}
		if sc, ok := bucketSwBy[name]; ok {
			b["software_count"] = sc
		}
	}
	// Stable ordering: map iteration is random, and the treemap used to
	// reshuffle its tiles on every reload.
	sort.SliceStable(out, func(i, j int) bool {
		bi, bj := orStr(out[i]["bucket"], ""), orStr(out[j]["bucket"], "")
		if bi != bj {
			return bi < bj
		}
		ni, nj := orStr(out[i]["name"], ""), orStr(out[j]["name"], "")
		if ni != nj {
			return ni < nj
		}
		return orStr(out[i]["slug"], "") < orStr(out[j]["slug"], "")
	})
	bucketList := make([]map[string]any, 0, len(buckets))
	for _, b := range buckets {
		sort.SliceStable(b["categories"].([]any), func(i, j int) bool {
			ci, _ := b["categories"].([]any)[i].(map[string]any)
			cj, _ := b["categories"].([]any)[j].(map[string]any)
			return orStr(ci["name"], "") < orStr(cj["name"], "")
		})
		bucketList = append(bucketList, b)
	}
	sort.SliceStable(bucketList, func(i, j int) bool {
		return orStr(bucketList[i]["name"], "") < orStr(bucketList[j]["name"], "")
	})
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"categories": out, "buckets": bucketList})
	return nil
}

// getFamilies returns app-family rollups: product slug, display name, the
// confidence of the rule that grouped it, member count, host coverage and a
// sample of members.
func getFamilies(d *app.Deps, w http.ResponseWriter, r *http.Request) error {
	if dbDown(d, w, r) {
		return nil
	}
	ctx, db := r.Context(), d.DB
	recs, err := db.Query(ctx,
		"MATCH (f:AppFamily) "+
			"OPTIONAL MATCH (f)<-[:PART_OF]-(s:Software) "+
			"WITH f, collect(DISTINCT s.name) AS memberNames "+
			"OPTIONAL MATCH (f)<-[:PART_OF]-(:Software)-[:INSTALLED_ON]->(h:Host) "+
			"RETURN f.slug AS slug, f.name AS name, f.confidence AS confidence, "+
			"       size(memberNames) AS software_count, memberNames[0..8] AS members, "+
			"       count(DISTINCT h) AS host_count "+
			"ORDER BY host_count DESC, software_count DESC", nil)
	if err != nil {
		return err
	}
	out := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		out = append(out, map[string]any{
			"slug":           rec["slug"],
			"name":           orStr(rec["name"], orStr(rec["slug"], "")),
			"confidence":     orStr(rec["confidence"], "stem"),
			"software_count": intOf(rec["software_count"]),
			"host_count":     intOf(rec["host_count"]),
			"members":        rec["members"],
		})
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"families": out})
	return nil
}

// getVendors returns vendor rollups with the same shape minus confidence.
func getVendors(d *app.Deps, w http.ResponseWriter, r *http.Request) error {
	if dbDown(d, w, r) {
		return nil
	}
	ctx, db := r.Context(), d.DB
	recs, err := db.Query(ctx,
		"MATCH (v:Vendor) "+
			"OPTIONAL MATCH (v)<-[:PUBLISHED_BY]-(s:Software) "+
			"WITH v, collect(DISTINCT s.name) AS memberNames "+
			"OPTIONAL MATCH (v)<-[:PUBLISHED_BY]-(:Software)-[:INSTALLED_ON]->(h:Host) "+
			"RETURN v.slug AS slug, size(memberNames) AS software_count, "+
			"       memberNames[0..8] AS members, "+
			"       count(DISTINCT h) AS host_count "+
			"ORDER BY host_count DESC, software_count DESC", nil)
	if err != nil {
		return err
	}
	out := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		out = append(out, map[string]any{
			"slug":           rec["slug"],
			"software_count": intOf(rec["software_count"]),
			"host_count":     intOf(rec["host_count"]),
			"members":        rec["members"],
		})
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"vendors": out})
	return nil
}

func orStr(v any, def string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return def
}

func intOf(v any) int64 {
	switch t := v.(type) {
	case int64:
		return t
	case int:
		return int64(t)
	case float64:
		return int64(t)
	}
	return 0
}

func orStrNil(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
