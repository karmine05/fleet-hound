package catalog

import (
	"sort"
	"strings"
)

// BuiltinAccounts are OS built-in and common service accounts. Their presence
// on a host is fleet hygiene noise, not an identity: they should never take up
// screen space in exploratory views, and their presence at scale is a finding
// (Shadow IT "Default Accounts" detection). Kept deliberately conservative —
// generic words that plausibly belong to humans ("admin", "operator", "user")
// are NOT included, and neither are cloud-image defaults like "ubuntu" or
// "ec2-user" that plausibly belong to a human on a mixed fleet; add only
// accounts an OS or mainstream service ships with that nobody logs in as.
var builtinAccounts = map[string]struct{}{
	// Windows built-ins.
	"administrator": {}, "guest": {}, "defaultaccount": {},
	"wdagutilityaccount": {}, "wsiaccount": {}, "defaultaccount0": {},
	// Unix/Linux/macOS built-ins and service accounts.
	"root": {}, "daemon": {}, "bin": {}, "sys": {}, "sync": {}, "games": {},
	"man": {}, "lp": {}, "mail": {}, "news": {}, "uucp": {}, "proxy": {},
	"www-data": {}, "backup": {}, "libs": {}, "listeners": {}, "nobody": {},
	"_www": {}, "_mysql": {}, "_mdnsresponder": {}, "sshd": {}, "postfix": {},
	"postgres": {}, "mysql": {}, "mongodb": {}, "redis": {}, "elasticsearch": {},
	"kafka": {}, "tomcat": {}, "jenkins": {}, "git": {},
	"fleet": {}, "osquery": {},
}

// builtinList is the sorted slice form for API payloads.
var builtinList = func() []string {
	out := make([]string, 0, len(builtinAccounts))
	for k := range builtinAccounts {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}()

// IsBuiltinAccount reports whether username is a built-in/service account.
// Comparison is case-insensitive and trims surrounding whitespace.
func IsBuiltinAccount(username string) bool {
	_, ok := builtinAccounts[strings.ToLower(strings.TrimSpace(username))]
	return ok
}

// BuiltinAccountList returns the canonical built-in account names (lowercased,
// sorted) so API consumers and the UI share one source of truth.
func BuiltinAccountList() []string { return builtinList }

// sensitiveBuckets are derived category buckets that warrant extra scrutiny
// when combined with rarity. Used to escalate Shadow IT outlier risk.
var sensitiveBuckets = map[string]struct{}{
	"Remote Access": {}, "VPN & Privacy": {}, "Crypto": {}, "File Sharing": {},
}

// IsSensitiveBucket reports whether a derived category bucket is security
// sensitive.
func IsSensitiveBucket(bucket string) bool {
	_, ok := sensitiveBuckets[bucket]
	return ok
}

// superuserAccounts get the highest risk when detected: a default superuser
// on any host deserves immediate review.
var superuserAccounts = map[string]struct{}{"root": {}, "administrator": {}}

// IsSuperuserAccount reports whether the built-in account is a superuser.
func IsSuperuserAccount(username string) bool {
	_, ok := superuserAccounts[strings.ToLower(strings.TrimSpace(username))]
	return ok
}
