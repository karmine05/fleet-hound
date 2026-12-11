package catalog

import (
	"strings"

	"github.com/karmine05/fleet-hound/internal/httpx"
)

// High-risk software taxonomy, shared by the Shadow IT API (detection 2's
// high-risk category detector and detection 6's rare-next-to-bad bad-set)
// and the OODA Decide phase, so findings never disagree across surfaces.

// highRiskCategory is one HIGH_RISK_PATTERNS entry; a slice keeps python's
// dict insertion order, which decides the first matching category.
type highRiskCategory struct {
	name     string
	patterns []string
}

// highRiskPatterns: curated brand/binary names that are end-user-installable
// and bypass IT review. All matches are word-boundary (httpx.WordMatch).
// Generic terms and sanctioned dual-use dev/security tools are deliberately
// excluded (see python source).
var highRiskPatterns = []highRiskCategory{
	{"Remote Access Tools", []string{
		"teamviewer", "anydesk", "chrome remote desktop", "logmein",
		"gotomypc", "remotepc", "splashtop", "realvnc", "tightvnc",
		"ultravnc", "screenconnect", "connectwise control", "parsec",
	}},
	{"File Sharing", []string{
		"dropbox", "wetransfer", "mega", "sync.com", "tresorit", "pcloud",
		"bittorrent", "utorrent", "qbittorrent", "transmission",
		"deluge", "vuze", "frostwire", "limewire",
	}},
	{"Communication Apps", []string{
		"telegram", "telegram desktop",
		"signal", "signal desktop",
		"whatsapp", "whatsapp desktop",
		"discord", "wechat", "viber", "kik messenger", "qq", "skype",
	}},
	{"Cryptocurrency Mining", []string{
		"nicehash", "cgminer", "ethminer", "xmrig", "phoenixminer",
		"claymore miner", "minergate", "bfgminer", "sgminer", "lolminer",
		"t-rex miner", "gminer", "teamredminer",
	}},
	{"Tor/Privacy Tools", []string{
		"tor browser", "tails", "proxifier", "psiphon", "tunnelbear",
		"nordvpn", "expressvpn", "protonvpn", "mullvad", "surfshark",
		"private internet access", "cyberghost", "ipvanish",
		"hotspot shield",
	}},
}

func anyWordMatch(patterns []string, text string) bool {
	for _, p := range patterns {
		if httpx.WordMatch(p, text) {
			return true
		}
	}
	return false
}

// MatchHighRiskCategory returns the matched category name for a software
// title, or "": Wikidata/DB category match first (highest signal), then
// word-boundary fallback on name or display title.
func MatchHighRiskCategory(name, display string, dbCategories []string) string {
	softwareLower := strings.ToLower(name)
	displayLower := strings.ToLower(display)
	for _, dbCat := range dbCategories {
		dbCatLower := strings.ToLower(dbCat)
		for _, c := range highRiskPatterns {
			if httpx.WordMatch(strings.ToLower(c.name), dbCatLower) || anyWordMatch(c.patterns, dbCatLower) {
				return c.name
			}
		}
	}
	for _, c := range highRiskPatterns {
		for _, p := range c.patterns {
			if httpx.WordMatch(p, softwareLower) || httpx.WordMatch(p, displayLower) {
				return c.name
			}
		}
	}
	return ""
}

// IntersectStrings returns the elements of a that also appear in b,
// order-preserving on a; empty when disjoint.
func IntersectStrings(a, b []string) []string {
	set := make(map[string]struct{}, len(b))
	for _, v := range b {
		set[v] = struct{}{}
	}
	out := []string{}
	for _, v := range a {
		if _, ok := set[v]; ok {
			out = append(out, v)
		}
	}
	return out
}
