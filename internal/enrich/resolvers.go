package enrich

// Source-keyed resolvers for the enrichment back-channels documented in
// docs/enrichment-backchannels.md: exact-key, no-auth endpoints that resolve
// what Wikipedia cannot (VS Code Marketplace 44/44, Homebrew formula 72/83,
// Homebrew Cask index for real macOS apps). Rich fields (vendor, license,
// homepage) are written unconditionally on a hit — they are display-only and
// cannot pollute Shadow IT — while category only passes the same software-hint
// gate Wikipedia uses.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/karmine05/fleet-hound/internal/catalog"
	"github.com/karmine05/fleet-hound/internal/config"
	"github.com/karmine05/fleet-hound/internal/workerutil"
)

// item carries the ecosystem end-to-end: resolvers key off s.sources, which
// name-only lookups used to discard.
type item struct {
	name    string
	sources []string
}

// enrichMeta is the provenance + rich-field payload of a resolver hit.
type enrichMeta struct {
	source   string
	vendor   string
	license  string
	homepage string
}

const (
	vscodeQueryURL      = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
	caskIndexURL        = "https://formulae.brew.sh/api/cask.json"
	caskIndexFile       = "cask_index.json"
	caskIndexTTL        = 24 * time.Hour
	caskMaxDownload     = 48 << 20 // 48 MB guard; the real index is ~20 MB
	caskDownloadTimeout = 120 * time.Second
)

// homebrewFormURL is a var (not const) so tests can point it at an httptest
// server; production value unchanged.
var homebrewFormURL = "https://formulae.brew.sh/api/formula/"

// resolved is a resolver hit: description, gated categories and meta.
type resolved struct {
	desc string
	cats []string
	meta enrichMeta
}

// gateCategories applies the trust gate Wikipedia uses: a description must
// look like software before it may seed a category.
func gateCategories(desc string) []string {
	if desc == "" || !softwareHintRE.MatchString(desc) {
		return nil
	}
	return InferCategoriesFromDescription(desc, desc)
}

// resolveBySource tries the exact-key resolver for each ecosystem the item's
// sources identify, in precision order. A miss falls through to the next
// resolver and ultimately to Wikipedia, preserving today's behaviour.
func resolveBySource(ctx context.Context, it item, client *http.Client) (resolved, bool) {
	if hasSource(it, "vscode_extensions") {
		if r, ok := resolveVSCode(ctx, it.name, client); ok {
			return r, true
		}
	}
	if hasSource(it, "homebrew_packages") {
		if r, ok := resolveHomebrewFormula(ctx, it.name, client); ok {
			return r, true
		}
	}
	if hasSource(it, "apps") {
		if r, ok := resolveCask(ctx, it.name, client); ok {
			return r, true
		}
	}
	if hasSource(it, "programs") {
		if r, ok := resolveWinget(ctx, it.name, client); ok {
			return r, true
		}
	}
	return resolved{}, false
}

func hasSource(it item, src string) bool {
	for _, s := range it.sources {
		if s == src {
			return true
		}
	}
	return false
}

// resolveVSCode matches the literal publisher.name key (100% of the fleet's
// vscode_extensions bucket). The round-trip check (extensionName == the part
// after the dot) keeps a publisher typo from resolving to a stranger.
func resolveVSCode(ctx context.Context, name string, client *http.Client) (resolved, bool) {
	body := map[string]any{
		"filters": []any{map[string]any{
			"criteria": []any{map[string]any{"filterType": 7, "value": name}},
		}},
		"flags": 914,
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return resolved{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, vscodeQueryURL, strings.NewReader(string(buf)))
	if err != nil {
		return resolved{}, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json;api-version=3.0-preview.1")
	resp, err := client.Do(req)
	if err != nil {
		srcMarkError("vscode_marketplace", err)
		return resolved{}, false
	}
	if resp.StatusCode != http.StatusOK {
		srcMarkError("vscode_marketplace", fmt.Sprintf("HTTP %d", resp.StatusCode))
		resp.Body.Close()
		return resolved{}, false
	}
	defer resp.Body.Close()
	var payload struct {
		Results []struct {
			Extensions []struct {
				ExtensionName    string `json:"extensionName"`
				DisplayName      string `json:"displayName"`
				ShortDescription string `json:"shortDescription"`
				Publisher        struct {
					PublisherName string `json:"publisherName"`
					Domain        string `json:"domain"`
				} `json:"publisher"`
			} `json:"extensions"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		srcMarkError("vscode_marketplace", "invalid JSON response")
		return resolved{}, false
	}
	// A parseable 200 proves the source is healthy, whatever this item
	// resolved to: an empty result set or a publisher mismatch is an item-level
	// miss, not a source failure (V3 health convention).
	srcMarkOK("vscode_marketplace")
	if len(payload.Results) == 0 || len(payload.Results[0].Extensions) == 0 {
		return resolved{}, false
	}
	ext := payload.Results[0].Extensions[0]
	wantExt := name
	if i := strings.LastIndex(name, "."); i >= 0 && i < len(name)-1 {
		wantExt = name[i+1:]
	}
	if ext.ExtensionName == "" || !strings.EqualFold(ext.ExtensionName, wantExt) {
		return resolved{}, false
	}
	return resolved{
		desc: ext.ShortDescription,
		cats: gateCategories(ext.ShortDescription),
		meta: enrichMeta{
			source:   "vscode_marketplace",
			vendor:   ext.Publisher.PublisherName,
			homepage: ext.Publisher.Domain,
		},
	}, true
}

// resolveHomebrewFormula hits the CDN-cached formula API — the only single
// no-auth source returning description + homepage + SPDX license together.
// Vendor taps 404; strip a @version suffix once and retry before giving up.
func resolveHomebrewFormula(ctx context.Context, name string, client *http.Client) (resolved, bool) {
	for _, token := range []string{name, strings.SplitN(name, "@", 2)[0]} {
		if token == "" {
			continue
		}
		r, ok := fetchHomebrewFormula(ctx, token, client)
		if ok {
			return r, true
		}
		if token == name && strings.SplitN(name, "@", 2)[0] == name {
			break // no @version to strip; do not repeat the same call
		}
	}
	return resolved{}, false
}

func fetchHomebrewFormula(ctx context.Context, token string, client *http.Client) (resolved, bool) {
	u := homebrewFormURL + url.PathEscape(token) + ".json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return resolved{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		srcMarkError("homebrew_formula", err)
		return resolved{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		// Definitive item miss: the CDN answered, the formula just is not in
		// core. That still proves reachability, so record it — a source that
		// only ever 404s (vendor-tap names) must read as healthy, never as
		// "not seen yet" on the panel.
		srcMarkOK("homebrew_formula")
		return resolved{}, false
	}
	if resp.StatusCode != http.StatusOK {
		srcMarkError("homebrew_formula", fmt.Sprintf("HTTP %d", resp.StatusCode))
		return resolved{}, false
	}
	var payload struct {
		Desc     string `json:"desc"`
		Homepage string `json:"homepage"`
		License  any    `json:"license"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		srcMarkError("homebrew_formula", "invalid JSON response")
		return resolved{}, false
	}
	srcMarkOK("homebrew_formula")
	if payload.Desc == "" && payload.Homepage == "" {
		return resolved{}, false
	}
	return resolved{
		desc: payload.Desc,
		cats: gateCategories(payload.Desc),
		meta: enrichMeta{
			source:   "homebrew_formula",
			homepage: payload.Homepage,
			license:  homebrewLicense(payload.License),
		},
	}, true
}

// homebrewLicense normalizes the formula license field (string today; tolerate
// an object with an id so a schema drift never crashes the lookup).
func homebrewLicense(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		for _, k := range []string{"id", "identifier", "spdx_id"} {
			if s, ok := t[k].(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// caskEntry is one cached cask from the full index.
type caskEntry struct {
	token    string
	desc     string
	homepage string
}

var (
	caskMu       sync.Mutex
	caskIndex    map[string]caskEntry
	caskLoadedAt time.Time
)

// caskIndexFor loads the full Homebrew Cask index (one ~20 MB cacheable
// download, mirrored to the config dir with a 24h TTL) and indexes it by
// normalized token and display name so "riverside studio" finds the
// "riverside-studio" cask. Errors disable the resolver for this run.
func caskIndexFor(ctx context.Context, client *http.Client) (map[string]caskEntry, error) {
	caskMu.Lock()
	defer caskMu.Unlock()
	if caskIndex != nil && time.Since(caskLoadedAt) < caskIndexTTL {
		return caskIndex, nil
	}
	path := config.ConfigPath(caskIndexFile)
	data, err := readCaskCache(path)
	if err != nil {
		data, err = downloadCaskIndex(ctx, client)
		if err != nil {
			srcMarkError("homebrew_cask", err)
			return nil, err
		}
		if werr := workerutil.AtomicWriteFile(path, data, ".cask."); werr != nil {
			// A cache we cannot write is only a slow path, not a failure.
			_ = werr
		}
	}
	var entries []struct {
		Token    string   `json:"token"`
		Name     []string `json:"name"`
		Desc     string   `json:"desc"`
		Homepage string   `json:"homepage"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		srcMarkError("homebrew_cask", fmt.Errorf("parse cask index: %w", err))
		return nil, fmt.Errorf("parse cask index: %w", err)
	}
	// The index is available — a fresh cache hit or a successful download both
	// prove this source is contributing, so a cached source is not stuck at
	// "unknown" between refreshes (V3). A failed refresh above is what marks it.
	srcMarkOK("homebrew_cask")
	idx := make(map[string]caskEntry, len(entries)*2)
	for _, e := range entries {
		if e.Token == "" || (e.Desc == "" && e.Homepage == "") {
			continue
		}
		ent := caskEntry{token: e.Token, desc: e.Desc, homepage: e.Homepage}
		for _, k := range append([]string{e.Token}, e.Name...) {
			if nk := normalizeCaskKey(k); nk != "" {
				if _, dup := idx[nk]; !dup {
					idx[nk] = ent
				}
			}
		}
	}
	caskIndex = idx
	caskLoadedAt = time.Now()
	return idx, nil
}

func readCaskCache(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil || time.Since(st.ModTime()) > caskIndexTTL {
		return nil, fmt.Errorf("cask cache missing or stale")
	}
	return os.ReadFile(path) // #nosec G304 -- path from operator config dir
}

func downloadCaskIndex(ctx context.Context, _ *http.Client) ([]byte, error) {
	// The shared client's 10s timeout cannot carry a 20 MB download.
	big := &http.Client{Timeout: caskDownloadTimeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, caskIndexURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := big.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cask index: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, caskMaxDownload))
}

// normalizeCaskKey lowercases and strips everything non-alphanumeric so
// "iTerm2", "IT 2" and "iterm2" all collapse to the same index key.
func normalizeCaskKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// caskGenericBlocklist are common words that false-match casks (the live
// probes caught console→"console", notes→"notes-better", batteries→"batteries",
// control center→"elgato-control-center"). Apple-shipped names are blocked by
// catalog.IsMacOSSystemName on top of this list.
var caskGenericBlocklist = map[string]bool{
	"console": true, "notes": true, "batteries": true, "tv": true,
	"calendar": true, "contacts": true, "home": true, "books": true,
	"games": true, "family": true, "maps": true, "music": true,
	"photos": true, "mail": true, "news": true, "tips": true,
	"weather": true, "dock": true, "controlcenter": true,
	"universalcontrol": true, "calculator": true, "terminal": true,
}

// resolveCask matches a macOS app name against the cached index. Gated:
// generic/Apple names never match, and the match must be on a normalized
// display-name key (no fuzzy search).
func resolveCask(ctx context.Context, name string, client *http.Client) (resolved, bool) {
	if catalog.IsMacOSSystemName(name) {
		return resolved{}, false
	}
	key := normalizeCaskKey(name)
	if key == "" || caskGenericBlocklist[key] {
		return resolved{}, false
	}
	idx, err := caskIndexFor(ctx, client)
	if err != nil {
		return resolved{}, false
	}
	e, ok := idx[key]
	if !ok || e.desc == "" {
		return resolved{}, false
	}
	return resolved{
		desc: e.desc,
		cats: gateCategories(e.desc),
		meta: enrichMeta{source: "homebrew_cask", homepage: e.homepage},
	}, true
}
