package etl

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/karmine05/fleet-hound/internal/config"
	"github.com/karmine05/fleet-hound/internal/graphdb"
	"github.com/karmine05/fleet-hound/internal/ingest"
)

// DeriveMain rebuilds the derived taxonomy layer (Team, Platform, Category,
// AppFamily, Vendor nodes and their edges) from the graph as it stands, with
// no Fleet pass. Useful after a schema change or to repopulate the derived
// layer following a volume restore. Idempotent: safe to run any time.
func DeriveMain(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("derive", flag.ContinueOnError)
	uriFlag := fs.String("memgraph-uri", "", "Bolt URI. Falls back to MEMGRAPH_URI")
	userFlag := fs.String("memgraph-user", "", "Bolt user. Falls back to MEMGRAPH_USER")
	passFlag := fs.String("memgraph-password", "", "Bolt password. Falls back to MEMGRAPH_PASSWORD")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg := config.LoadWebviz()
	memURI := firstString(*uriFlag, cfg.MemgraphURI, "bolt://127.0.0.1:7687")
	user, pass, _ := config.MemgraphAuth()
	user = firstString(*userFlag, user)
	pass = firstString(*passFlag, pass)

	db := graphdb.New(memURI, user, pass)
	defer db.Close(context.Background())
	if !db.Available(ctx) {
		fmt.Fprintln(os.Stderr, "derive: memgraph unreachable at", memURI)
		return 1
	}
	in := ingest.New(db)
	if err := in.DeriveTaxonomy(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "derive failed:", err)
		return 1
	}
	fmt.Println("derive: derived layer rebuilt (teams, platforms, categories, families, vendors)")
	return 0
}

func firstString(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
