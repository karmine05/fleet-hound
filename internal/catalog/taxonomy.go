package catalog

import (
	"regexp"
	"strings"
)

// Category normalization: the enricher stores a free-text Wikipedia category
// per Software node. These rules fold that text into a small, security-ops
// shaped bucket tree so the UI can color, treemap and filter the fleet by
// what software IS, without an operator-curated file in the loop.
//
// Rules are ordered; first match wins. Only the category text is searched:
// feeding software names in as a fallback signal misbucketed whole categories
// (a member named "netplan-generator" contains "tor" and dragged its
// category into VPN & Privacy), and deriveCategories only ever sees enriched
// software, so the name signal had no un-enriched nodes left to help.

// CategoryBucket is one leaf of the taxonomy tree.
type CategoryBucket struct {
	Name   string   `json:"name"`
	Parent string   `json:"parent,omitempty"`
	Order  int      `json:"-"`
	Hits   []string `json:"-"` // lowercased needles matched against the category text
}

// categoryTree is the single source of truth for buckets and parents.
var categoryTree = []CategoryBucket{
	{Name: "Remote Access", Parent: "Security & Risk", Hits: []string{"remote access", "remote desktop", "remote control", "vnc", "rdp", "teamviewer", "anydesk", "screen sharing"}},
	{Name: "VPN & Privacy", Parent: "Security & Risk", Hits: []string{"virtual private network", "vpn", "tor", "privacy", "anonym", "proxy", "ad blocker", "adblock"}},
	{Name: "Crypto", Parent: "Security & Risk", Hits: []string{"cryptocurrency", "crypto", "mining", "blockchain", "wallet", "exchange"}},
	{Name: "Security Tools", Parent: "Security & Risk", Hits: []string{"antivirus", "antimalware", "firewall", "password", "security", "endpoint protection", "mdm", "encryption"}},
	{Name: "Messaging", Parent: "Communication", Hits: []string{"instant messenger", "messaging", "chat", "text message", "voip", "phone"}},
	{Name: "Meeting", Parent: "Communication", Hits: []string{"video conferenc", "web conferenc", "meeting", "webinar", "screen shar"}},
	{Name: "File Sharing", Parent: "Communication", Hits: []string{"file sharing", "file sync", "peer-to-peer", "p2p", "torrent", "file transfer"}},
	{Name: "Social", Parent: "Communication", Hits: []string{"social network", "social media", "microblog", "forum"}},
	{Name: "IDE & Editors", Parent: "Developer Tools", Hits: []string{"integrated development", "code editor", "text editor", "ide", "debugger", "notebook"}},
	{Name: "Dev Ops", Parent: "Developer Tools", Hits: []string{"version control", "git", "continuous integration", "ci/cd", "container", "virtualization", "orchestration", "monitoring", "logging", "automation"}},
	{Name: "Languages & Runtimes", Parent: "Developer Tools", Hits: []string{"programming language", "runtime", "interpreter", "compiler", "sdk", "framework", "library", "package manager"}},
	{Name: "Browser Extensions", Parent: "Web", Hits: []string{"browser extension", "extension", "add-on", "addon", "plug-in", "plugin"}},
	{Name: "Browsers", Parent: "Web", Hits: []string{"web browser", "browser"}},
	{Name: "Office & Docs", Parent: "Productivity", Hits: []string{"office", "word processor", "spreadsheet", "presentation", "document", "pdf", "note", "project management", "productivity"}},
	{Name: "Audio & Video", Parent: "Media", Hits: []string{"video", "audio", "music", "streaming", "player", "podcast", "radio"}},
	{Name: "Images & Design", Parent: "Media", Hits: []string{"image", "photo", "graphic", "design", "video edit", "3d", "render", "animation", "drawing", "paint"}},
	{Name: "System Tools", Parent: "Utilities", Hits: []string{"file manager", "utility", "utilities", "cleanup", "uninstaller", "disk", "backup", "archive", "compression", "driver", "system software", "operating system", "kernel"}},
	{Name: "Games", Parent: "", Hits: []string{"game", "gaming", "video game"}},
}

var uncategorised = CategoryBucket{Name: "Uncategorised", Order: 999}

// categoryOrder assigns stable order to every bucket, and precompiles the
// word-boundary patterns for short needles.
var shortNeedleRe = map[string]*regexp.Regexp{}

func init() {
	for i := range categoryTree {
		categoryTree[i].Order = i
		for _, n := range categoryTree[i].Hits {
			if len(n) <= 4 {
				shortNeedleRe[n] = regexp.MustCompile(`\b` + regexp.QuoteMeta(n) + `\b`)
			}
		}
	}
}

// CategorySlug is the graph-safe key for a category string.
func CategorySlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
			continue
		}
		if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "uncategorised"
	}
	return out
}

var versionRe = regexp.MustCompile(`\d+(\.\d+)*`)

// CategoryBucketFor folds a free-text category into a bucket name from
// categoryTree, or "Uncategorised".
func CategoryBucketFor(category string) string {
	hay := strings.ToLower(category)
	hay = strings.ReplaceAll(hay, "_", " ")
	for _, b := range categoryTree {
		for _, needle := range b.Hits {
			if needleHit(hay, needle) {
				return b.Name
			}
		}
	}
	return uncategorised.Name
}

// needleHit matches needles of four characters or fewer only on word
// boundaries, so "tor" does not fire inside "generator" and "ide" not inside
// "video"; longer needles keep plain substring matching.
func needleHit(hay, needle string) bool {
	if re, ok := shortNeedleRe[needle]; ok {
		return re.MatchString(hay)
	}
	return strings.Contains(hay, needle)
}

// CategoryParent returns the parent bucket name for a bucket, or "".
func CategoryParent(bucket string) string {
	for _, b := range categoryTree {
		if b.Name == bucket {
			return b.Parent
		}
	}
	return ""
}

// CategoryTree is the ordered bucket list for API consumers.
func CategoryTree() []CategoryBucket {
	out := make([]CategoryBucket, len(categoryTree))
	copy(out, categoryTree)
	return out
}

// StripVersion removes version-ish tokens from a software name for family
// stems ("Slack 4.41.120" -> "slack").
func StripVersion(s string) string {
	return strings.TrimSpace(versionRe.ReplaceAllString(s, " "))
}
