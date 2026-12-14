package graphapi

import (
	"fmt"
	"sort"
)

// coInstallRow is one "likely co-installed" title in the blast-radius
// related-software spread. Overlap is the raw shared-host count; Jaccard
// normalises it by the union of the two host sets, so a rare tool that lives
// on exactly the seed's machines outranks a popular title that merely
// overlaps with everything.
type coInstallRow struct {
	Name    string  `json:"name"`
	Overlap int     `json:"overlap"`
	Jaccard float64 `json:"jaccard"`
	Hosts   int     `json:"hosts"`
}

// hostKey normalises a fleet_host_id (int64 or string, depending on how it was
// read) to a stable set key so the seed and candidate host sets compare.
func hostKey(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case int64:
		return fmt.Sprintf("%d", t)
	case int:
		return fmt.Sprintf("%d", t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

// computeCoInstall ranks candidate software by Jaccard similarity of their host
// sets against the seed's host set. Pure — no DB, no I/O — so the ranking is
// unit-testable in isolation from the (HIGH-risk) blast-radius handler.
//
// seedHosts is the seed's host-key set; candHosts maps candidate name -> its
// host-key set. Candidates with zero overlap are dropped; the seed itself is
// skipped. The result is sorted by Jaccard desc, then overlap desc, then name
// asc, and capped at limit.
//
// ponytail: the caller feeds this every scoped title's host set, an O(edges)
// fetch — fine at homelab scale (35 hosts / ~23k edges). Ceiling: enterprise
// fleets with millions of edges; upgrade path is to scope the fetch to the
// seed's host neighbourhood instead of the whole graph.
func computeCoInstall(seedName string, seedHosts map[string]struct{}, candHosts map[string]map[string]struct{}, limit int) []coInstallRow {
	if len(seedHosts) == 0 || limit <= 0 {
		return nil
	}
	rows := make([]coInstallRow, 0, len(candHosts))
	for name, hosts := range candHosts {
		if name == seedName || len(hosts) == 0 {
			continue
		}
		overlap := 0
		for h := range hosts {
			if _, ok := seedHosts[h]; ok {
				overlap++
			}
		}
		if overlap == 0 {
			continue
		}
		union := len(seedHosts) + len(hosts) - overlap
		j := 0.0
		if union > 0 {
			j = float64(overlap) / float64(union)
		}
		rows = append(rows, coInstallRow{Name: name, Overlap: overlap, Jaccard: j, Hosts: len(hosts)})
	}
	sort.Slice(rows, func(i, k int) bool {
		if rows[i].Jaccard != rows[k].Jaccard {
			return rows[i].Jaccard > rows[k].Jaccard
		}
		if rows[i].Overlap != rows[k].Overlap {
			return rows[i].Overlap > rows[k].Overlap
		}
		return rows[i].Name < rows[k].Name
	})
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}
