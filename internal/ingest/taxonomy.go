package ingest

import (
	"context"
	"fmt"

	"github.com/karmine05/fleet-hound/internal/catalog"
)

// DeriveTaxonomy folds property-only concepts (team, platform, category) and
// repackaged concepts (app family, vendor) into first-class graph nodes with
// edges, so traversals, colors and filters can use them. Every step is
// idempotent: edges carry the slug they were built for and stale edges are
// deleted by property comparison before the next MERGE, so repeated runs
// converge without a full rewrite.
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
		"MATCH (h:Host)-[o:IN_TEAM]->(t:Team) "+
			"WHERE h.team_id IS NOT NULL AND toString(h.team_id) <> t.fleet_id DELETE o", nil); err != nil {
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
			"WHERE h.platform IS NOT NULL AND h.platform <> p.name DELETE o", nil); err != nil {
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
		"MATCH (s:Software) WHERE s.category IS NOT NULL AND s.category <> '' "+
			"RETURN s.name AS name, s.category AS cat", nil)
	if err != nil {
		return err
	}
	pairs := make([]map[string]any, 0, len(recs))
	for _, r := range recs {
		name, cat := orStrNil(r["name"]), orStrNil(r["cat"])
		if name == "" || cat == "" {
			continue
		}
		bucket := catalog.CategoryBucketFor(cat, name)
		pairs = append(pairs, map[string]any{
			"name": name, "slug": catalog.CategorySlug(cat), "cat": cat,
			"bucket": bucket, "parent": catalog.CategoryParent(bucket),
		})
	}
	if err := s.exec(ctx,
		"MATCH (s:Software)-[o:IN_CATEGORY]->(c:Category) WHERE o.slug <> c.slug DELETE o", nil); err != nil {
		return err
	}
	if len(pairs) == 0 {
		return nil
	}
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
	if err := s.exec(ctx,
		"MATCH (s:Software)-[o:PART_OF]->(f:AppFamily) WHERE o.slug <> f.slug DELETE o", nil); err != nil {
		return err
	}
	if err := s.exec(ctx,
		"MATCH (s:Software)-[o:PUBLISHED_BY]->(v:Vendor) WHERE o.slug <> v.slug DELETE o", nil); err != nil {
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
