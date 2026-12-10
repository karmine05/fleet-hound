package ingest

import (
	"context"
	"fmt"
	"sort"

	"github.com/karmine05/fleet-hound/internal/catalog"
)

// DeriveTaxonomy folds property-only concepts (team, platform, category) and
// repackaged concepts (app family, vendor) into first-class graph nodes with
// edges, so traversals, colors and filters can use them. Every step is
// idempotent: before each MERGE pass, stale edges are deleted by comparing
// them against the software's or host's CURRENT values (set membership for
// multi-valued categories, inequality otherwise), so repeated runs converge
// without a full rewrite.
//
// Failures are non-fatal by contract: the caller logs and continues; the
// derived layer rebuilds on the next ETL cycle.
func (in *Ingestion) DeriveTaxonomy(ctx context.Context) error {
	s, err := in.open(ctx)
	if err != nil {
		return err
	}
	defer s.close(ctx)

	if err := deriveTeams(ctx, s); err != nil {
		return fmt.Errorf("derive teams: %w", err)
	}
	if err := derivePlatforms(ctx, s); err != nil {
		return fmt.Errorf("derive platforms: %w", err)
	}
	if err := deriveCategories(ctx, s); err != nil {
		return fmt.Errorf("derive categories: %w", err)
	}
	if err := deriveFamiliesAndVendors(ctx, s); err != nil {
		return fmt.Errorf("derive families/vendors: %w", err)
	}
	return nil
}

func deriveTeams(ctx context.Context, s *sess) error {
	if err := s.exec(ctx,
		// NULL team_id means the host has no team, so any IN_TEAM edge on it
		// is stale; requiring IS NOT NULL would leak those edges forever.
		"MATCH (h:Host)-[o:IN_TEAM]->(t:Team) "+
			"WHERE h.team_id IS NULL OR toString(h.team_id) <> t.fleet_id DELETE o", nil); err != nil {
		return err
	}
	err := s.exec(ctx,
		"MATCH (h:Host) WHERE h.team_id IS NOT NULL "+
			"WITH h, toString(h.team_id) AS tid, "+
			"     coalesce(h.team_name, 'Team ' + toString(h.team_id)) AS tname "+
			"MERGE (t:Team {fleet_id: tid}) SET t.name = tname "+
			"MERGE (h)-[:IN_TEAM]->(t)", nil)
	return err
}

func derivePlatforms(ctx context.Context, s *sess) error {
	if err := s.exec(ctx,
		"MATCH (h:Host)-[o:RUNS]->(p:Platform) "+
			"WHERE h.platform IS NULL OR h.platform <> p.name DELETE o", nil); err != nil {
		return err
	}
	err := s.exec(ctx,
		"MATCH (h:Host) WHERE h.platform IS NOT NULL AND h.platform <> '' "+
			"MERGE (p:Platform {name: h.platform}) "+
			"MERGE (h)-[:RUNS]->(p)", nil)
	return err
}

func deriveCategories(ctx context.Context, s *sess) error {
	recs, err := s.rows(ctx,
		"MATCH (s:Software) RETURN s.name AS name, s.category AS cat", nil)
	if err != nil {
		return err
	}
	// desired maps EVERY software node to the category slugs it should keep,
	// including nodes whose category was cleared (empty slug list), so their
	// stale edges get deleted too. The old slug-vs-slug comparison could never
	// fire: an edge's slug is always set equal to its target's MERGE key.
	type want struct {
		name  string
		slugs []string
	}
	byName := make(map[string]*want, len(recs))
	order := make([]string, 0, len(recs))
	pairs := make([]map[string]any, 0, len(recs))
	for _, r := range recs {
		name := orStrNil(r["name"])
		if name == "" {
			continue
		}
		w := byName[name]
		if w == nil {
			w = &want{name: name}
			byName[name] = w
			order = append(order, name)
		}
		for _, cat := range catList(r["cat"]) {
			slug := catalog.CategorySlug(cat)
			// Bucket comes from the category text alone, so every member of a
			// shared Category node computes the same value — no last-write-wins.
			bucket := catalog.CategoryBucketFor(cat)
			pairs = append(pairs, map[string]any{
				"name": name, "slug": slug, "cat": cat,
				"bucket": bucket, "parent": catalog.CategoryParent(bucket),
			})
			w.slugs = append(w.slugs, slug)
		}
	}
	desired := make([]map[string]any, 0, len(order))
	for _, name := range order {
		slugs := byName[name].slugs
		if slugs == nil {
			slugs = []string{}
		}
		desired = append(desired, map[string]any{"name": name, "slugs": slugs})
	}
	if err := s.exec(ctx,
		"UNWIND $desired AS d "+
			"MATCH (s:Software {name: d.name})-[o:IN_CATEGORY]->() "+
			"WHERE NOT (o.slug IN d.slugs) DELETE o",
		map[string]any{"desired": desired}); err != nil {
		return err
	}
	if len(pairs) == 0 {
		return nil
	}
	// Different category texts can normalize to one slug; sorting makes the
	// winning c.name deterministic across runs.
	sort.Slice(pairs, func(i, j int) bool {
		si, sj := pairs[i]["slug"].(string), pairs[j]["slug"].(string)
		if si != sj {
			return si < sj
		}
		return pairs[i]["cat"].(string) < pairs[j]["cat"].(string)
	})
	err = s.exec(ctx,
		"UNWIND $pairs AS p "+
			"MERGE (c:Category {slug: p.slug}) SET c.name = p.cat, c.bucket = p.bucket, c.parent = p.parent "+
			"WITH c, p MATCH (s:Software {name: p.name}) "+
			"MERGE (s)-[r:IN_CATEGORY]->(c) SET r.slug = p.slug",
		map[string]any{"pairs": pairs})
	return err
}

type famPair struct{ name, display, family, conf, vendor string }

func deriveFamiliesAndVendors(ctx context.Context, s *sess) error {
	recs, err := s.rows(ctx,
		"MATCH (s:Software) RETURN s.name AS name, "+
			"coalesce(s.display_name, s.name) AS display_name, "+
			"s.app_bundle_id AS bundle_id, s.app_team_id AS team_id, "+
			"head(s.sources) AS source, s.kind AS kind, s.browser AS browser, "+
			"s.extension_for AS extension_for, s.extension_key AS extension_key, "+
			"s.vendor AS vendor, s.publisher AS publisher", nil)
	if err != nil {
		return err
	}
	fams := make([]map[string]any, 0, len(recs))
	vends := make([]map[string]any, 0, len(recs))
	for _, r := range recs {
		name := orStrNil(r["name"])
		if name == "" {
			continue
		}
		in := catalog.FamilyInput{
			Name:         name,
			DisplayName:  orStrNil(r["display_name"]),
			BundleID:     orStrNil(r["bundle_id"]),
			TeamID:       orStrNil(r["team_id"]),
			Source:       orStrNil(r["source"]),
			Kind:         orStrNil(r["kind"]),
			Browser:      orStrNil(r["browser"]),
			ExtensionKey: orStrNil(r["extension_key"]),
			Vendor:       orStrNil(r["vendor"]),
			Publisher:    orStrNil(r["publisher"]),
		}
		if in.Browser == "" {
			in.Browser = orStrNil(r["extension_for"])
		}
		fam, conf := catalog.AppFamilyFor(in)
		fams = append(fams, map[string]any{"name": name, "display": in.DisplayName, "family": fam, "conf": conf})
		vend := catalog.VendorFor(in)
		vends = append(vends, map[string]any{"name": name, "vendor": vend})
	}
	// Delete edges that disagree with each software's CURRENT family/vendor,
	// matched per software (each appears exactly once here). The old
	// slug-vs-slug comparison could never fire: an edge's slug is always set
	// equal to its target's MERGE key.
	if err := s.exec(ctx,
		"UNWIND $fams AS p "+
			"MATCH (s:Software {name: p.name})-[o:PART_OF]->() WHERE o.slug <> p.family DELETE o",
		map[string]any{"fams": fams}); err != nil {
		return err
	}
	if err := s.exec(ctx,
		"UNWIND $vends AS p "+
			"MATCH (s:Software {name: p.name})-[o:PUBLISHED_BY]->() WHERE o.slug <> p.vendor DELETE o",
		map[string]any{"vends": vends}); err != nil {
		return err
	}
	if len(fams) == 0 {
		return nil
	}
	if err := s.exec(ctx,
		"UNWIND $fams AS p "+
			"MERGE (f:AppFamily {slug: p.family}) SET f.name = p.display, f.confidence = p.conf "+
			"WITH f, p MATCH (s:Software {name: p.name}) "+
			"MERGE (s)-[r:PART_OF]->(f) SET r.slug = p.family, r.confidence = p.conf",
		map[string]any{"fams": fams}); err != nil {
		return err
	}
	err = s.exec(ctx,
		"UNWIND $vends AS p "+
			"MERGE (v:Vendor {slug: p.vendor}) "+
			"WITH v, p MATCH (s:Software {name: p.name}) "+
			"MERGE (s)-[r:PUBLISHED_BY]->(v) SET r.slug = p.vendor",
		map[string]any{"vends": vends})
	return err
}

func orStrNil(v any) string {
	if v == nil {
		return ""
	}
	if str, ok := v.(string); ok {
		return str
	}
	return fmt.Sprint(v)
}

// catList normalizes the Software.category property into a string slice: the
// enricher stores a list, but very old rows may carry a bare string. Without
// this the driver's []any lands in fmt.Sprint and renders as "[Application]".
func catList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if str := orStrNil(e); str != "" {
				out = append(out, str)
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if e != "" {
				out = append(out, e)
			}
		}
		return out
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	}
	return nil
}
