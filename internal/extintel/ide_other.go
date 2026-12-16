package extintel

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var jetbrainsHosts = set("plugins.jetbrains.com")

const (
	jetbrainsAPIBase  = "https://plugins.jetbrains.com/api/"
	jetbrainsMaxBytes = 2 << 20
)

var htmlTagRe = regexp.MustCompile(`(?s)<[^>]*>`)

var (
	jetbrainsInstallPathRe = regexp.MustCompile(`^(?:/users/[^/]+/library/application support/jetbrains/[^/]+/plugins/[^/]+/?|/home/[^/]+/\.local/share/jetbrains/[^/]+/plugins/[^/]+/?|/root/\.local/share/jetbrains/[^/]+/plugins/[^/]+/?|[a-z]:/users/[^/]+/appdata/roaming/jetbrains/[^/]+/plugins/[^/]+/?)$`)
	atomInstallPathRe      = regexp.MustCompile(`^(?:/users/[^/]+|/home/[^/]+|/root|[a-z]:/users/[^/]+)/\.atom/packages/[^/]+/?$`)
)

// jetbrainsInstallVerified anchors JetBrains plugin paths to a user's known
// IDE plugin directory (folder or .jar file inside it).
func jetbrainsInstallVerified(installs any) bool {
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
		if p == "" || !jetbrainsInstallPathRe.MatchString(strings.ToLower(p)) {
			return false
		}
	}
	return true
}

func atomInstallVerified(installs any) bool {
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
		if p == "" || !atomInstallPathRe.MatchString(strings.ToLower(p)) {
			return false
		}
	}
	return true
}

func storeInstallVerifiedIDE(store string, installs any) bool {
	switch store {
	case "vscode":
		return vscodeInstallVerified(installs)
	case "jetbrains":
		return jetbrainsInstallVerified(installs)
	case "atom":
		return atomInstallVerified(installs)
	}
	return false
}

func stripHTML(s string) string {
	s = htmlTagRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	return strings.Join(strings.Fields(s), " ")
}

func jetbrainsNorm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func httpURLString(v any) string {
	s := cleanStr(v)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return ""
	}
	return s
}

func epochMillisToISO(v any) string {
	ms := int64(0)
	switch t := v.(type) {
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil && f > 0 {
			ms = int64(f)
		}
	case int64:
		ms = t
	case float64:
		ms = int64(t)
	}
	if ms <= 0 {
		return ""
	}
	return pyISOFromUnix(float64(ms) / 1000)
}

// fetchJetBrainsMetadata finds a JetBrains Marketplace plugin by its installed
// display name (and vendor when present), then fetches its detail and latest
// update. An exact normalized name match is required so a fuzzy search hit
// never lends its identity/trust to a different plugin.
func fetchJetBrainsMetadata(ctx context.Context, extensionID, name, vendor string, client *HTTPClient) map[string]any {
	meta := map[string]any{"store": "jetbrains"}
	installedName := strings.TrimSpace(name)
	searchTerm := installedName
	if searchTerm == "" {
		searchTerm = strings.TrimSpace(extensionID)
	}
	if searchTerm == "" {
		meta["status"] = "unknown"
		meta["error"] = "missing jetbrains plugin name"
		return meta
	}
	c := clientOr(client, 12)
	searchURL := jetbrainsAPIBase + "searchPlugins?search=" + url.QueryEscape(searchTerm) + "&max=10"
	resp := c.Get(ctx, searchURL, jetbrainsHosts, jetbrainsMaxBytes, map[string]string{"Accept": "application/json"})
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
		meta["error"] = fmt.Sprintf("jetbrains marketplace HTTP %d", resp.Status)
		return meta
	}
	doc, ok := jsonBody(resp.Body).(map[string]any)
	if !ok {
		meta["status"] = "unknown"
		meta["error"] = "invalid jetbrains marketplace JSON response"
		return meta
	}
	plugins := objectsList(doc["plugins"])
	if len(plugins) == 0 {
		meta["status"] = "not_found"
		return meta
	}
	wantName := jetbrainsNorm(installedName)
	wantVendor := jetbrainsNorm(vendor)
	wantByID := installedName == "" && strings.TrimSpace(extensionID) != ""
	idRaw := strings.TrimSpace(extensionID)
	idNorm := jetbrainsNorm(idRaw)
	var chosen map[string]any
	for _, p := range plugins {
		matched := false
		if wantByID {
			matched = jetbrainsPluginMatchesID(p, idRaw, idNorm)
		} else if wantName != "" {
			matched = jetbrainsNorm(cleanStr(p["name"])) == wantName
		}
		if !matched {
			continue
		}
		vm, _ := toMap(p["vendor"])
		if chosen == nil {
			chosen = p
		}
		if wantVendor != "" && vm != nil && jetbrainsNorm(cleanStr(pyOr(vm["publicName"], vm["name"]))) == wantVendor {
			chosen = p
			break
		}
	}
	if chosen == nil {
		meta["status"] = "not_found"
		return meta
	}
	pluginID, ok := asInt(chosen["id"])
	if !ok || pluginID <= 0 {
		meta["status"] = "not_found"
		return meta
	}
	idStr := strconv.FormatInt(pluginID, 10)

	meta["status"] = "public"
	meta["name"] = cleanStr(chosen["name"])
	meta["xml_id"] = cleanStr(chosen["xmlId"])
	meta["description"] = cleanStr(chosen["preview"])
	meta["publisher"] = ""
	meta["developer_verified"] = false
	if vm, ok := toMap(chosen["vendor"]); ok {
		meta["publisher"] = cleanStr(pyOr(vm["publicName"], vm["name"]))
		meta["developer_verified"] = vm["isVerified"] == true
	}
	if n, ok := asInt(chosen["downloads"]); ok && n >= 0 {
		meta["users"] = n
	}
	if f, ok := numOf(chosen["rating"]); ok && f >= 0 && f <= 5 {
		meta["rating"] = pyRound1(f)
	}
	if tags := asStringList(chosen["tags"]); len(tags) > 0 {
		clean := filterVSCodeTags(tags)
		meta["tags"] = clean
		meta["categories"] = filterVSCodeCategories(clean)
	}
	link := cleanStr(chosen["link"])
	if link == "" {
		link = "/plugin/" + idStr
	}
	meta["store_url"] = "https://plugins.jetbrains.com" + link

	// Detail enriches status/blocked/hidden, vendor verification, tags and
	// privacy policy; a detail failure keeps the search result but stays
	// unknown enough for the scorer to reflect the missing fields.
	detailURL := jetbrainsAPIBase + "plugins/" + idStr
	if dresp := c.Get(ctx, detailURL, jetbrainsHosts, jetbrainsMaxBytes, map[string]string{"Accept": "application/json"}); dresp.Err == "" && dresp.Status == http.StatusOK {
		if ddoc, ok := jsonBody(dresp.Body).(map[string]any); ok {
			if did, ok := asInt(ddoc["id"]); ok && did == pluginID {
				if ddoc["isBlocked"] == true {
					meta["status"] = "removed"
				} else if ddoc["isHidden"] == true {
					meta["status"] = "unlisted"
				}
				if n := cleanStr(ddoc["name"]); n != "" {
					meta["name"] = n
				}
				if x := cleanStr(ddoc["xmlId"]); x != "" {
					meta["xml_id"] = x
				}
				if desc := stripHTML(cleanStr(ddoc["description"])); desc != "" {
					meta["description"] = desc
				}
				if vm, ok := toMap(ddoc["vendor"]); ok {
					if p := cleanStr(pyOr(vm["publicName"], vm["name"])); p != "" {
						meta["publisher"] = p
					}
					if v, ok := vm["isVerified"].(bool); ok {
						meta["developer_verified"] = v
					}
					if vid, ok := asInt(vm["id"]); ok && vid > 0 {
						meta["publisher_id"] = strconv.FormatInt(vid, 10)
					}
				}
				if tags := objectsList(ddoc["tags"]); len(tags) > 0 {
					names := make([]string, 0, len(tags))
					for _, t := range tags {
						if n := cleanStr(t["name"]); n != "" {
							names = append(names, n)
						}
					}
					meta["tags"] = filterVSCodeTags(names)
					meta["categories"] = filterVSCodeCategories(filterVSCodeTags(names))
				}
				// vendor verification is handled above; downloads may be an int
				if n, ok := asInt(ddoc["downloads"]); ok && n >= 0 {
					meta["users"] = n
				}
				if um, ok := toMap(ddoc["urls"]); ok {
					if p := httpURLString(um["privacyPolicyUrl"]); p != "" {
						meta["privacy_policy_url"] = p
					}
					if h := httpURLString(um["docUrl"]); h != "" {
						meta["developer_website"] = h
					}
				}
				if l := cleanStr(ddoc["link"]); l != "" {
					meta["store_url"] = "https://plugins.jetbrains.com" + l
				}
			}
		}
	}
	// Latest stable update supplies the current version and last-updated date.
	updatesURL := jetbrainsAPIBase + "plugins/" + idStr + "/updates?size=1"
	if uresp := c.Get(ctx, updatesURL, jetbrainsHosts, jetbrainsMaxBytes, map[string]string{"Accept": "application/json"}); uresp.Err == "" && uresp.Status == http.StatusOK {
		if ulist, ok := jsonBody(uresp.Body).([]any); ok && len(ulist) > 0 {
			if u, ok := toMap(ulist[0]); ok {
				meta["version"] = cleanStr(u["version"])
				if iso := epochMillisToISO(u["cdate"]); iso != "" {
					meta["updated_at"] = iso
				}
			}
		}
	}
	return meta
}

// jetbrainsPluginMatchesID matches a search result to the installed
// extension id when no display name was recorded: exact xmlId, exact numeric
// plugin id, or the slug at the end of the store link ("/plugin/10080-name").
func jetbrainsPluginMatchesID(p map[string]any, raw, norm string) bool {
	if xmlID := cleanStr(p["xmlId"]); xmlID != "" && jetbrainsNorm(xmlID) == norm {
		return true
	}
	if n, ok := asInt(p["id"]); ok && n > 0 && strconv.FormatInt(n, 10) == raw {
		return true
	}
	link := strings.TrimRight(cleanStr(p["link"]), "/")
	if i := strings.LastIndex(link, "/"); i >= 0 {
		slug := link[i+1:]
		if j := strings.Index(slug, "-"); j > 0 {
			allDigits := true
			for _, r := range slug[:j] {
				if r < '0' || r > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				slug = slug[j+1:]
			}
		}
		if jetbrainsNorm(slug) == norm {
			return true
		}
	}
	return false
}

// FetchJetBrainsMetadata is the record-less entry point (tests/direct callers);
// extworker uses FetchStoreMetadataForRecord so the installed name/vendor are
// available for exact matching.
func FetchJetBrainsMetadata(ctx context.Context, extensionID string, client *HTTPClient) (out map[string]any) {
	return FetchJetBrainsMetadataFor(ctx, extensionID, "", "", client)
}

func FetchJetBrainsMetadataFor(ctx context.Context, extensionID, name, vendor string, client *HTTPClient) (out map[string]any) {
	defer func() {
		if r := recover(); r != nil {
			out = map[string]any{"store": "jetbrains", "status": "unknown", "error": fmt.Sprint(r)}
		}
	}()
	return fetchJetBrainsMetadata(ctx, extensionID, name, vendor, client)
}
