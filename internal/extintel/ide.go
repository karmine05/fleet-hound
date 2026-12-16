package extintel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// IDE extension metadata adapters: VS Code Marketplace (anonymous gallery
// extensionquery, the same endpoint the enricher already uses) with an Open
// VSX fallback for extensions Cursor/Windsurf/VSCodium users install from the
// open registry. Both are exact-key lookups and never fail the worker cycle.

var (
	vscodeMarketplaceHosts = set("marketplace.visualstudio.com")
	openVSXHosts           = set("open-vsx.org")
)

const (
	vscodeQueryURL   = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
	openVSXAPIBase   = "https://open-vsx.org/api/"
	vscodeMaxBytes   = 4 << 20
	openVSXMaxBytes  = 2 << 20
	vscodeQueryFlags = 789 // versions(1) + category/tags(4) + version props(16) + statistics(256) + latest(512)
)

// vscodeMetaFromFlags parses the comma-separated extension flags string.
func vscodeFlagSet(v any) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Split(cleanStr(v), ",") {
		if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
			out[f] = true
		}
	}
	return out
}

// vscodePublisherDomain normalizes a verified publisher domain to a bare
// lowercase hostname ("https://microsoft.com/" -> "microsoft.com").
func vscodePublisherDomain(v any) string {
	s := strings.ToLower(strings.TrimSpace(cleanStr(v)))
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
}

// filterVSCodeTags drops marketplace internal tags (__ext_*, __web_extension,
// __sponsor_extension) and normalizes the rest to lowercased unique tokens.
func filterVSCodeTags(raw []string) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for _, t := range raw {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || strings.HasPrefix(t, "__") {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func filterVSCodeCategories(raw []string) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for _, c := range raw {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out
}

// fetchVSCodeMarketplace queries the public gallery by publisher.name. A
// parseable 200 with no matching extension is a definitive not_found; a
// transport/protocol failure stays unknown so a store outage never marks
// every extension as sideloaded.
func fetchVSCodeMarketplace(ctx context.Context, extensionID string, client *HTTPClient) map[string]any {
	meta := map[string]any{"store": "vscode"}
	publisher, name, ok := strings.Cut(strings.ToLower(extensionID), ".")
	if !ok || publisher == "" || name == "" {
		meta["status"] = "unknown"
		meta["error"] = "missing or invalid extension id"
		return meta
	}
	body := map[string]any{
		"filters": []any{map[string]any{
			"criteria":   []any{map[string]any{"filterType": 7, "value": publisher + "." + name}},
			"pageNumber": 1, "pageSize": 1, "sortBy": 0, "sortOrder": 0,
		}},
		"assetTypes": []any{},
		"flags":      vscodeQueryFlags,
	}
	raw, _ := json.Marshal(body)
	c := clientOr(client, 12)
	resp := c.do(ctx, http.MethodPost, vscodeQueryURL, raw, vscodeMarketplaceHosts, vscodeMaxBytes,
		map[string]string{
			"Content-Type": "application/json",
			"Accept":       "application/json;api-version=3.0-preview.1",
		})
	return parseVSCodeMarketplaceResponse(publisher, name, extensionID, resp)
}

// parseVSCodeMarketplaceResponse turns one gallery response into the shared
// metadata shape. Split from the HTTP call so the parser is deterministic and
// testable without the network.
func parseVSCodeMarketplaceResponse(publisher, name, extensionID string, resp Response) map[string]any {
	meta := map[string]any{"store": "vscode"}
	if resp.Err != "" {
		meta["status"] = "unknown"
		meta["error"] = resp.Err
		return meta
	}
	if markRateLimited(meta, resp.Status, resp.Headers) {
		return meta
	}
	if resp.Status != http.StatusOK {
		meta["status"] = "unknown"
		meta["error"] = fmt.Sprintf("vscode marketplace HTTP %d", resp.Status)
		return meta
	}
	doc, ok := jsonBody(resp.Body).(map[string]any)
	if !ok {
		meta["status"] = "unknown"
		meta["error"] = "invalid JSON response"
		return meta
	}
	var exts []map[string]any
	if results := objectsList(doc["results"]); len(results) > 0 {
		exts = objectsList(results[0]["extensions"])
	}
	if len(exts) == 0 {
		meta["status"] = "not_found"
		return meta
	}
	e := exts[0]
	pubMap, _ := toMap(e["publisher"])
	gotPub := strings.ToLower(cleanStr(pubMap["publisherName"]))
	gotName := strings.ToLower(cleanStr(e["extensionName"]))
	if gotPub != publisher || gotName != name {
		meta["status"] = "unknown"
		meta["error"] = "marketplace response did not match the requested extension"
		return meta
	}
	flags := vscodeFlagSet(e["flags"])
	switch {
	case flags["public"]:
		meta["status"] = "public"
	case flags["removed"] || flags["unpublished"]:
		meta["status"] = "removed"
	default:
		meta["status"] = "unlisted"
	}
	meta["validated"] = flags["validated"]
	meta["name"] = cleanStr(e["displayName"])
	meta["version"] = ""
	meta["description"] = cleanStr(e["shortDescription"])
	meta["updated_at"] = cleanStr(e["lastUpdated"])
	meta["publisher"] = cleanStr(pyOr(pubMap["displayName"], pubMap["publisherName"]))
	meta["publisher_id"] = cleanStr(pubMap["publisherId"])
	meta["publisher_domain"] = vscodePublisherDomain(pubMap["domain"])
	verified := pubMap["isDomainVerified"] == true || vscodeFlagSet(pubMap["flags"])["verified"]
	meta["developer_verified"] = verified
	meta["categories"] = filterVSCodeCategories(asStringList(e["categories"]))
	meta["tags"] = filterVSCodeTags(asStringList(e["tags"]))
	if stats := objectsList(e["statistics"]); len(stats) > 0 {
		for _, s := range stats {
			switch cleanStr(s["statisticName"]) {
			case "install":
				if n, ok := asInt(s["value"]); ok && n >= 0 {
					meta["users"] = n
				}
			case "averagerating":
				if f, ok := numOf(s["value"]); ok && f >= 0 && f <= 5 {
					meta["rating"] = pyRound1(f)
				}
			case "ratingcount":
				if n, ok := asInt(s["value"]); ok && n >= 0 {
					meta["rating_count"] = n
				}
			}
		}
	}
	if versions := objectsList(e["versions"]); len(versions) > 0 {
		v := versions[0]
		meta["version"] = cleanStr(v["version"])
		if lu := cleanStr(v["lastUpdated"]); lu != "" {
			meta["updated_at"] = lu
		}
		props := map[string]string{}
		for _, p := range objectsList(v["properties"]) {
			k := cleanStr(p["key"])
			if k != "" {
				props[k] = cleanStr(p["value"])
			}
		}
		if x, ok := props["Microsoft.VisualStudio.Code.ExecutesCode"]; ok {
			meta["executes_code"] = strings.EqualFold(x, "true")
		}
		if k := props["Microsoft.VisualStudio.Code.ExtensionKind"]; k != "" {
			meta["extension_kind"] = k
		}
		if strings.EqualFold(props["Microsoft.VisualStudio.Code.PreRelease"], "true") {
			meta["pre_release"] = true
		}
	}
	itemName := extensionID
	if pn, ok := pubMap["publisherName"].(string); ok && pn != "" {
		itemName = pn + "." + cleanStr(e["extensionName"])
	}
	meta["store_url"] = "https://marketplace.visualstudio.com/items?itemName=" + url.QueryEscape(itemName)
	return meta
}

// objectsList converts a JSON array of objects to []map[string]any.
func objectsList(v any) []map[string]any {
	list, _ := toList(v)
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		if m, ok := toMap(x); ok {
			out = append(out, m)
		}
	}
	return out
}

// fetchOpenVSX queries the Open VSX registry by namespace.name for
// VS Code-compatible editors that use the open registry (Cursor, Windsurf,
// VSCodium, ...). 404 is a definitive miss.
func fetchOpenVSX(ctx context.Context, extensionID string, client *HTTPClient) map[string]any {
	meta := map[string]any{"store": "vscode"}
	publisher, name, ok := strings.Cut(strings.ToLower(extensionID), ".")
	if !ok || publisher == "" || name == "" {
		meta["status"] = "unknown"
		meta["error"] = "missing or invalid extension id"
		return meta
	}
	u := openVSXAPIBase + url.PathEscape(publisher) + "/" + url.PathEscape(name)
	c := clientOr(client, 12)
	resp := c.Get(ctx, u, openVSXHosts, openVSXMaxBytes, map[string]string{"Accept": "application/json"})
	if resp.Err != "" {
		meta["status"] = "unknown"
		meta["error"] = resp.Err
		return meta
	}
	if markRateLimited(meta, resp.Status, resp.Headers) {
		return meta
	}
	if resp.Status == http.StatusNotFound {
		meta["status"] = "not_found"
		return meta
	}
	if resp.Status != http.StatusOK {
		meta["status"] = "unknown"
		meta["error"] = fmt.Sprintf("open-vsx HTTP %d", resp.Status)
		return meta
	}
	doc, ok := jsonBody(resp.Body).(map[string]any)
	if !ok {
		meta["status"] = "unknown"
		meta["error"] = "invalid open-vsx JSON response"
		return meta
	}
	gotNS := strings.ToLower(cleanStr(doc["namespace"]))
	gotName := strings.ToLower(cleanStr(doc["name"]))
	if gotNS != publisher || gotName != name {
		meta["status"] = "unknown"
		meta["error"] = "open-vsx response did not match the requested extension"
		return meta
	}
	meta["status"] = "public"
	meta["resolved_from"] = "openvsx"
	meta["name"] = cleanStr(doc["displayName"])
	meta["description"] = cleanStr(doc["description"])
	meta["version"] = cleanStr(doc["version"])
	meta["updated_at"] = cleanStr(doc["timestamp"])
	meta["publisher"] = cleanStr(pyOr(doc["namespaceDisplayName"], doc["namespace"]))
	meta["publisher_id"] = cleanStr(doc["namespace"])
	meta["developer_verified"] = doc["verified"] == true
	meta["deprecated"] = doc["deprecated"] == true
	meta["categories"] = filterVSCodeCategories(asStringList(doc["categories"]))
	meta["tags"] = filterVSCodeTags(asStringList(doc["tags"]))
	if n, ok := asInt(doc["downloadCount"]); ok && n >= 0 {
		meta["users"] = n
	}
	if f, ok := numOf(doc["averageRating"]); ok && f >= 0 && f <= 5 {
		meta["rating"] = pyRound1(f)
	}
	if n, ok := asInt(doc["reviewCount"]); ok && n >= 0 {
		meta["rating_count"] = n
	}
	if k := cleanStr(doc["extensionKind"]); k != "" {
		meta["extension_kind"] = k
	} else if kinds := asStringList(doc["extensionKind"]); len(kinds) > 0 {
		meta["extension_kind"] = strings.Join(kinds, ",")
	}
	if doc["preRelease"] == true {
		meta["pre_release"] = true
	}
	meta["store_url"] = "https://open-vsx.org/extension/" + url.PathEscape(cleanStr(doc["namespace"])) + "/" + url.PathEscape(cleanStr(doc["name"]))
	return meta
}

// FetchVSCodeMetadata replaces fetch_store_metadata for the vscode store:
// Microsoft Marketplace first, Open VSX only when the Marketplace definitively
// does not list the extension. Never fails.
func FetchVSCodeMetadata(ctx context.Context, extensionID string, client *HTTPClient) (out map[string]any) {
	defer func() {
		if r := recover(); r != nil {
			out = map[string]any{"store": "vscode", "status": "unknown", "error": fmt.Sprint(r)}
		}
	}()
	meta := fetchVSCodeMarketplace(ctx, extensionID, client)
	if meta["status"] == "not_found" {
		ov := fetchOpenVSX(ctx, extensionID, client)
		if ov["status"] == "public" {
			// Open VSX answered for an extension the Microsoft Marketplace
			// does not list (common for Cursor/Windsurf/VSCodium packages).
			return ov
		}
	}
	return meta
}

// vscodeInstallPathRe matches the extensions directory of every VS Code
// family editor the osquery vscode_extensions table scans (VS Code, Insiders,
// VSCodium, Cursor, Windsurf/Devin, Trae, Antigravity, code-server, Kiro),
// anchored at the user's home, so an unpacked extension in an arbitrary
// directory cannot borrow verified publisher trust.
var (
	vscodeHomeRoots     = `(?:/users/[^/]+|/home/[^/]+|/root|[a-z]:/users/[^/]+)`
	vscodeInstallPathRe = regexp.MustCompile(`^(?:` + vscodeHomeRoots + `/\.(?:vscode|vscode-insiders|vscode-oss|vscode-server|vscode-server-insiders|vscodium|vscodium-server|vscodium-insiders|vscodium-server-insiders|cursor|cursor-server|windsurf|windsurf-server|devin|trae|trae-server|trae-cn|antigravity|antigravity-ide|antigravity-server|kiro)/extensions/[^/]+/?|` + vscodeHomeRoots + `/\.local/share/code-server/extensions/[^/]+/?)$`)
)

// vscodeInstallVerified reports whether every reported install path for a
// VS Code-family extension lives in a known editor extensions directory.
// A missing path fails closed; arbitrary folders and .vsix sideloads do not
// count as store installs.
func vscodeInstallVerified(installs any) bool {
	list, _ := toList(installs)
	if len(list) == 0 {
		return false
	}
	for _, item := range list {
		var path any
		if m, ok := toMap(item); ok {
			path = m["path"]
		} else {
			path = item
		}
		p, _ := path.(string)
		p = strings.ReplaceAll(pyStrip(p), `\`, "/")
		if p == "" || !vscodeInstallPathRe.MatchString(strings.ToLower(p)) {
			return false
		}
	}
	return true
}
