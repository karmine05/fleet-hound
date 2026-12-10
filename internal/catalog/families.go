package catalog

import (
	"strings"
)

// App-family and vendor normalization: fold the flat Software inventory into
// products ("package apps") and the organizations behind them, so the fleet
// can be repackaged and rolled up. Every rule carries a confidence tag so
// the UI can show how much of the grouping is structural vs heuristic, and
// everything that matches nothing stays honestly its own family.

// FamilyInput is the slice of a Software node the rules need.
type FamilyInput struct {
	Name         string
	DisplayName  string
	BundleID     string // app_bundle_id
	TeamID       string // app_team_id (Apple signing team)
	Source       string // INSTALLED_ON source / software source kind
	Kind         string // software kind
	Browser      string // browser / extension_for
	ExtensionKey string // ext:<store>:<id> when this is an extension
	Vendor       string // vendor property
	Publisher    string // extension publisher
}

// extensionKinds are the software kinds that are browser/IDE extensions.
var extensionKinds = map[string]bool{
	"chrome": true, "firefox": true, "safari": true, "edge": true,
	"ie": true, "vscode": true, "atom": true, "jetbrains": true,
	"brave": true, "opera": true, "vivaldi": true,
}

// familyAliases merges known product-name variants onto one family key.
var familyAliases = map[string]string{
	"google-chrome":          "chrome",
	"google-chrome-canary":   "chrome",
	"google-chrome-dev":      "chrome",
	"google-chrome-beta":     "chrome",
	"chromium":               "chrome",
	"edgemac":                "edge",
	"microsoft-edge":         "edge",
	"firefox-esr":            "firefox",
	"google-backup-and-sync": "google-drive",
}

// helperTokens are trailing noise words of Electron/app helper processes.
var helperTokens = []string{
	"helper", "helpers", "updater", "update", "crash", "reporter",
	"crashreporter", "installer", "launcher", "agent", "daemon",
	"notifier", "notification", "background", "process", "app",
	"renderer", "gpu",
}

// editionTokens are release-channel words stripped from stems.
var editionTokens = []string{"canary", "beta", "dev", "nightly", "alpha", "rc"}

func slug(s string) string { return CategorySlug(s) }

// bundleStem takes the product segment of a reverse-DNS bundle id:
// com.google.Chrome -> chrome, com.tunnelblick.tunnelblick -> tunnelblick.
func bundleStem(bundle string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(bundle)), ".")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] != "" {
			return parts[i]
		}
	}
	return ""
}

// stemName normalizes a product name into a family stem: lowercase, no
// versions, no edition/channel words, no trailing helper noise. The string
// reports what was stripped ("" , "edition" or "helper") so the caller can
// tag the grouping confidence honestly.
func stemName(name string) (string, string) {
	s := strings.ToLower(strings.TrimSpace(name))
	s = StripVersion(s)
	s = strings.NewReplacer("-", " ", "_", " ", "/", " ", ".", " ", "(", " ", ")", " ", "[", " ", "]", " ").Replace(s)
	toks := strings.Fields(s)
	stripKind := ""
	out := toks[:0:0]
	for _, t := range toks {
		if t == "" {
			continue
		}
		if containsStr(editionTokens, t) {
			if stripKind == "" {
				stripKind = "edition"
			}
			continue
		}
		out = append(out, t)
	}
	// drop trailing helper words across token boundaries ("slack helper")
	for len(out) > 1 && containsStr(helperTokens, out[len(out)-1]) {
		out = out[:len(out)-1]
		stripKind = "helper"
	}
	stem := strings.Join(out, " ")
	if stem == "" {
		stem = strings.ToLower(strings.TrimSpace(name))
	}
	return stem, stripKind
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// AppFamilyFor returns the product family key and the confidence of the rule
// that produced it. Confidence order: bundle_id, namespace (extensions),
// brew_pair (package managers), helper_strip, stem, alias, name.
func AppFamilyFor(in FamilyInput) (family, confidence string) {
	if in.BundleID != "" {
		if st := bundleStem(in.BundleID); st != "" {
			return slug(st), "bundle_id"
		}
	}
	if in.ExtensionKey != "" || extensionKinds[strings.ToLower(in.Kind)] {
		br := strings.ToLower(strings.TrimSpace(in.Browser))
		if br == "" {
			br = strings.ToLower(strings.TrimSpace(in.ExtensionKey))
			if i := strings.Index(br, ":"); i >= 0 {
				br = br[i+1:]
				if i := strings.Index(br, ":"); i >= 0 {
					br = br[:i]
				}
			}
		}
		if br != "" {
			return slug(br), "namespace"
		}
	}
	stem, stripKind := stemName(firstNonEmpty(in.DisplayName, in.Name))
	src := strings.ToLower(in.Source)
	if strings.Contains(src, "homebrew") || strings.Contains(src, "chocolatey") || strings.Contains(src, "deb") || strings.Contains(src, "rpm") {
		return slug(aliasFamily(stem)), "brew_pair"
	}
	if stripKind == "helper" {
		return slug(aliasFamily(stem)), "helper_strip"
	}
	return slug(aliasFamily(stem)), "stem"
}

func aliasFamily(stem string) string {
	key := slug(stem)
	if canon, ok := familyAliases[key]; ok {
		return canon
	}
	return key
}

// VendorFor returns the organization behind a software node.
func VendorFor(in FamilyInput) string {
	if p := strings.TrimSpace(in.Publisher); p != "" {
		return slug(p)
	}
	if v := strings.TrimSpace(in.Vendor); v != "" {
		return slug(v)
	}
	if t := strings.TrimSpace(in.TeamID); t != "" {
		return "apple-team-" + slug(t)
	}
	if stem, _ := stemName(firstNonEmpty(in.DisplayName, in.Name)); stem != "" {
		for _, t := range strings.Fields(stem) {
			if !vendorStopWords[t] {
				return slug(t)
			}
		}
	}
	fam, _ := AppFamilyFor(in)
	toks := strings.Fields(strings.ReplaceAll(fam, "-", " "))
	if len(toks) > 1 {
		return slug(toks[0])
	}
	return "unknown"
}

// vendorStopWords are generic first tokens that never name an organization.
var vendorStopWords = map[string]bool{
	"update": true, "updates": true, "upgrade": true, "lib": true,
	"the": true, "a": true, "an": true, "for": true, "and": true,
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
