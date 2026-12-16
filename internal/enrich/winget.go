package enrich

// Winget resolver (docs/enrichment-scope.md S4/I3): the Windows half of G4.
// The svrooij/winget-pkgs-index snapshot (MIT, refreshed every 4h upstream)
// gives exact identity the fleet's Windows programs source never had: vendor
// from the PackageId prefix and capability tags. Same cached-index recipe as
// the cask resolver (24h TTL, atomic write, exact-key match, never fuzzy).
//
// Precision rule: matching is normalized-Name exact, and normalization keeps
// meaningful punctuation — the live probe caught alnum-only collapse matching
// "notepad++ (64-bit x64)" to "Notepad--" (ndd.Notepad--), the exact
// mis-identity class that made Chocolatey OUT. Only [-_./ ] runs collapse.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/karmine05/fleet-hound/internal/catalog"
	"github.com/karmine05/fleet-hound/internal/config"
	"github.com/karmine05/fleet-hound/internal/workerutil"
)

const (
	wingetIndexURL        = "https://raw.githubusercontent.com/svrooij/winget-pkgs-index/main/index.v2.json"
	wingetIndexFile       = "winget_index.json"
	wingetIndexTTL        = 24 * time.Hour
	wingetMaxDownload     = 16 << 20 // 16 MB guard; the real index is ~4 MB
	wingetDownloadTimeout = 120 * time.Second
)

// wingetEntry is one indexed package: identity for I4's trust dimension
// (vendor) and capability for the AI classes (tags).
type wingetEntry struct {
	name   string
	vendor string // PackageId prefix before the first "."
	tags   []string
}

var (
	wingetMu       sync.Mutex
	wingetIndex    map[string]wingetEntry
	wingetLoadedAt time.Time
)

type wingetRaw struct {
	Name      string   `json:"Name"`
	PackageID string   `json:"PackageId"`
	Tags      []string `json:"Tags"`
}

// wingetIndexFor loads the full winget index once per process (cached to the
// config dir with a 24h TTL, same recipe as the cask index). Errors disable
// the resolver for this run; the next cycle retries.
func wingetIndexFor(ctx context.Context, client *http.Client) (map[string]wingetEntry, error) {
	wingetMu.Lock()
	defer wingetMu.Unlock()
	if wingetIndex != nil && time.Since(wingetLoadedAt) < wingetIndexTTL {
		return wingetIndex, nil
	}
	path := config.ConfigPath(wingetIndexFile)
	data, err := readWingetCache(path)
	if err != nil {
		data, err = downloadWingetIndex(ctx, client)
		if err != nil {
			srcMarkError("winget", err)
			return nil, err
		}
		if werr := workerutil.AtomicWriteFile(path, data, ".winget."); werr != nil {
			// A cache we cannot write is only a slow path, not a failure.
			_ = werr
		}
	}
	idx, err := buildWingetIndex(data)
	if err != nil {
		srcMarkError("winget", err)
		return nil, err
	}
	// Index available (fresh cache hit or successful download): the source is
	// contributing, so it is not stuck at "unknown" between refreshes (V3).
	srcMarkOK("winget")
	wingetIndex = idx
	wingetLoadedAt = time.Now()
	return idx, nil
}

func readWingetCache(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil || time.Since(st.ModTime()) > wingetIndexTTL {
		return nil, fmt.Errorf("winget cache missing or stale")
	}
	return os.ReadFile(path) // #nosec G304 -- path from operator config dir
}

func downloadWingetIndex(ctx context.Context, _ *http.Client) ([]byte, error) {
	// The shared client's 10s timeout cannot carry a 4 MB download.
	big := &http.Client{Timeout: wingetDownloadTimeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wingetIndexURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := big.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("winget index: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, wingetMaxDownload))
}

// buildWingetIndex keys the index by normalized display Name and by the
// PackageId tail (Docker.DockerDesktop -> "dockerdesktop"), first entry wins,
// so duplicate degenerate keys stay deterministic.
func buildWingetIndex(data []byte) (map[string]wingetEntry, error) {
	var raw []wingetRaw
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse winget index: %w", err)
	}
	idx := make(map[string]wingetEntry, len(raw)*2)
	add := func(key string, e wingetEntry) {
		if key == "" {
			return
		}
		if _, dup := idx[key]; !dup {
			idx[key] = e
		}
	}
	for _, r := range raw {
		if r.Name == "" {
			continue
		}
		e := wingetEntry{name: r.Name, vendor: wingetVendor(r.PackageID), tags: r.Tags}
		add(normalizeWingetKey(r.Name), e)
		if i := strings.LastIndex(r.PackageID, "."); i >= 0 && i+1 < len(r.PackageID) {
			add(normalizeWingetKey(r.PackageID[i+1:]), e)
		}
	}
	return idx, nil
}

// wingetVendor is the PackageId prefix before the first dot
// (BurntSushi.ripgrep.MSVC -> BurntSushi); a dotless id has no vendor.
func wingetVendor(packageID string) string {
	if i := strings.Index(packageID, "."); i > 0 {
		return packageID[:i]
	}
	return ""
}

var (
	wingetTrailingParenRE = regexp.MustCompile(`\s*\([^)]*\)\s*$`)
	wingetTrailingVerRE   = regexp.MustCompile(`\s+v?\d+(\.\d+)*.*$`)
	wingetSepRunRE        = regexp.MustCompile(`[-_./ ]+`)
)

// normalizeWingetKey strips installer noise (trailing .exe, parenthesized
// arch/version tokens, trailing versions) and collapses separator runs to one
// space, but PRESERVES meaningful punctuation: "notepad++" must not collapse
// to "notepad" or it mis-matches "Notepad--".
func normalizeWingetKey(s string) string {
	n := strings.TrimSpace(s)
	n = strings.TrimSuffix(n, ".exe")
	n = wingetTrailingParenRE.ReplaceAllString(n, "")
	n = wingetTrailingVerRE.ReplaceAllString(n, "")
	n = wingetSepRunRE.ReplaceAllString(strings.ToLower(n), " ")
	return strings.TrimSpace(n)
}

// wingetTagCats maps vetted capability tags onto AI classes — the platform's
// sole priority (docs/enrichment-scope.md S4). Unvetted tags (vendor slogans,
// Chinese mirror labels, framework versions) contribute nothing: a wrong
// category is worse than a miss. Order = specificity.
var wingetTagCats = []struct {
	tags []string
	cats []string
}{
	{[]string{"llm", "large-language-model", "fine-tuning", "大模型", "大语言模型", "微调"}, []string{"AI Tool", "LLM"}},
	{[]string{"ai-agents", "agent", "mcp", "chatgpt-app"}, []string{"AI Tool", "AI Agent"}},
	{[]string{"copilot"}, []string{"AI Tool", "AI Coding Agent"}},
	{[]string{"deep-learning", "machine-learning", "深度学习", "机器学习"}, []string{"AI Tool", "Machine Learning"}},
	{[]string{"ai", "人工智能"}, []string{"AI Tool"}},
}

func wingetTagCategories(tags []string) []string {
	var cats []string
	for _, m := range wingetTagCats {
		for _, t := range tags {
			if contains(m.tags, strings.ToLower(strings.TrimSpace(t))) {
				for _, c := range m.cats {
					if !contains(cats, c) {
						cats = append(cats, c)
					}
				}
				break
			}
		}
	}
	return cats
}

// resolveWinget matches a Windows program name against the cached index.
// Gated like every resolver: OS plumbing never matches (the worker path does
// not pre-filter the way the CLI's selectCandidates does), and only an exact
// normalized-key match resolves. A hit always carries at least one category —
// AI classes from vetted tags, else the honest "Application" fallback — so a
// winget hit can never write an empty category and pollute the queue partition
// (categorized is counted as `category IS NOT NULL`).
func resolveWinget(ctx context.Context, name string, client *http.Client) (resolved, bool) {
	if catalog.IsSystemPackage(name, nil, []string{"programs"}) {
		return resolved{}, false
	}
	idx, err := wingetIndexFor(ctx, client)
	if err != nil {
		return resolved{}, false
	}
	e, ok := idx[normalizeWingetKey(name)]
	if !ok {
		return resolved{}, false
	}
	cats := wingetTagCategories(e.tags)
	if len(cats) == 0 {
		cats = []string{"Application"}
	}
	return resolved{
		desc: "",
		cats: cats,
		meta: enrichMeta{source: "winget", vendor: e.vendor},
	}, true
}
