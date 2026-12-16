package extintel

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// ideTextBlob normalizes marketplace categories, tags, display name and
// description into a space-padded lowercased token blob for phrase checks.
func ideTextBlob(meta, record map[string]any) string {
	parts := []string{}
	parts = append(parts, asStringList(meta["categories"])...)
	parts = append(parts, asStringList(meta["tags"])...)
	parts = append(parts, cleanStr(meta["name"]), cleanStr(record["display_name"]), cleanStr(meta["description"]))
	raw := strings.ToLower(strings.Join(parts, " "))
	var b strings.Builder
	space := true
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			space = false
		} else if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func ideBlobHas(blob string, phrases ...string) bool {
	padded := " " + blob + " "
	for _, p := range phrases {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		// Normalize separators in the phrase the same way as the blob.
		norm := strings.NewReplacer("-", " ", "_", " ", ".", " ").Replace(p)
		if strings.Contains(padded, " "+norm+" ") {
			return true
		}
	}
	return false
}

// ideCapability scores what an IDE extension can do. Every VS Code-family
// extension runs code in the extension host with the user's privileges, so
// the baseline is already meaningful; marketplace categories/tags add risk
// classes (agentic AI, remote/container access, database/credential access).
func ideCapability(meta, record map[string]any) (int64, []map[string]any) {
	signals := []map[string]any{}
	score := int64(35)
	signals = append(signals, signal("capability:extension-host-code", 35,
		"runs extension-host code with the user's IDE privileges"))
	blob := ideTextBlob(meta, record)

	add := func(weight int64, code, detail string) {
		if weight <= 0 {
			return
		}
		score += weight
		signals = append(signals, signal(code, weight, detail))
	}
	switch {
	case ideBlobHas(blob, "ai", "machine learning", "chat", "chat-participant", "chatbot", "copilot",
		"codex", "claude", "chatgpt", "llm", "language model tools", "language-model-tools", "mcp",
		"agent", "agents", "autonomous", "ai assistant"):
		add(25, "ide-ai-capability", "AI/agent extension can read code, files or prompts and send them to a model")
	case ideBlobHas(blob, "data science", "notebooks", "visualization"):
		add(10, "ide-data-capability", "data science/notebook extension can execute notebook code and read local data")
	}
	if ideBlobHas(blob, "remote", "remote development", "ssh", "remote-ssh", "containers",
		"container", "container tools", "docker", "dev container", "devcontainer", "wsl", "tunnels") {
		add(20, "ide-remote-capability", "remote/container extension can run commands or move files across hosts")
	}
	if ideBlobHas(blob, "database", "databases", "sql", "mongodb", "postgres", "postgresql",
		"redis", "secrets", "credentials", "credential", "vault", "keychain") {
		add(10, "ide-data-access-capability", "database/credential extension can read or modify sensitive stores")
	}
	return min(100, score), signals
}

func ideStoreLabel(store string) string {
	switch store {
	case "vscode":
		return "VS Code Marketplace or Open VSX"
	case "jetbrains":
		return "JetBrains Marketplace"
	case "atom":
		return "Atom package registry"
	}
	return "extension registry"
}

func ideTrustScore(meta, record map[string]any, reputable bool) (int64, []map[string]any) {
	status := metaStatus(meta, record, "unknown")
	store := strings.ToLower(cleanStr(pyOr(meta["store"], record["store"])))
	label := ideStoreLabel(store)
	signals := []map[string]any{}
	var score int64
	add := func(points int64, code, detail string) {
		score += points
		signals = append(signals, signal(code, -points, detail))
	}
	switch status {
	case "public":
		add(25, "store-listed", "listed in the "+label)
	case "unlisted":
		add(5, "store-unlisted", "listed but not public in the "+label)
	case "unknown":
		add(8, "store-status-unknown", "registry metadata unavailable")
	}
	if reputable {
		add(20, "reputable-publisher", "publisher domain matches a known vendor")
	}
	if meta["developer_verified"] == true {
		add(10, "verified-developer", "registry verifies the publisher's domain")
	}
	if meta["validated"] == true {
		add(5, "marketplace-validated", "extension passed the marketplace validation scan")
	}
	if updated, ok := parseISOValue(meta["updated_at"]); ok {
		ageDays := int64(math.Floor(float64(nowFn().Sub(updated)) / float64(24*time.Hour)))
		var points int64
		switch {
		case ageDays <= 365:
			points = 10
		case ageDays <= 730:
			points = 4
		}
		if points > 0 {
			add(points, "store-updated", fmt.Sprintf("last registry update %d days ago", max(ageDays, 0)))
		}
	}
	if users, ok := asInt(meta["users"]); ok && users > 0 {
		points := min(12, int64(float64(4*pyLog10(float64(users)+1))))
		if points > 0 {
			add(points, "install-popularity", commaInt(users)+" marketplace installs")
		}
	}
	rating, rok := asFloat(meta["rating"])
	ratingCount := asIntOr0(meta["rating_count"])
	if rok && rating >= 4.0 && ratingCount >= 50 {
		add(5, "store-rating", fmt.Sprintf("rated %.1f from %s ratings", rating, commaInt(ratingCount)))
	}
	return min(100, score), signals
}

func ideThreatScore(meta, record map[string]any) (int64, []map[string]any) {
	signals := []map[string]any{}
	var threat int64
	raise := func(floor int64, code, detail string) {
		if floor > threat {
			threat = floor
		}
		signals = append(signals, signal(code, floor, detail))
	}
	status := metaStatus(meta, record, nil)
	store := strings.ToLower(cleanStr(pyOr(meta["store"], record["store"])))
	label := ideStoreLabel(store)
	switch status {
	case "removed":
		raise(45, "removed-from-store", "extension is no longer available in the "+label)
	case "not_found":
		raise(20, "not-in-store", "extension was not found in the "+label)
	case "unlisted":
		raise(10, "unlisted", "unlisted or self-distributed extension")
	}
	if meta["deprecated"] == true {
		raise(10, "deprecated-extension", "extension is marked deprecated by its registry")
	}
	rating, rok := asFloat(meta["rating"])
	ratingCount := asIntOr0(meta["rating_count"])
	if rok && rating < 2.5 && ratingCount >= 50 {
		raise(15, "poor-public-reputation", fmt.Sprintf("rated %.1f/5 by %s reviewers", rating, commaInt(ratingCount)))
	}
	maxCVSS, ok := asFloat(record["max_cvss"])
	if !ok {
		if vulns, isList := toList(record["vulnerabilities"]); isList {
			for _, v := range vulns {
				m, isMap := toMap(v)
				if !isMap {
					continue
				}
				if s, sok := asFloat(m["cvss_score"]); sok && (!ok || s > maxCVSS) {
					maxCVSS, ok = s, true
				}
			}
		}
	}
	if ok {
		detail := fmt.Sprintf("Fleet reports a CVSS %.1f vulnerability", maxCVSS)
		switch {
		case maxCVSS >= 9:
			raise(35, "critical-cve", detail)
		case maxCVSS >= 7:
			raise(25, "high-cve", detail)
		case maxCVSS > 0:
			raise(10, "known-cve", detail)
		}
	}
	return min(100, threat), signals
}

// AnalyzeIDEExtension scores one IDE extension identity. It returns the same
// explainable field shape as AnalyzeExtension (so the extension APIs and UI
// share one contract) plus IDE-specific marketplace metadata fields.
func AnalyzeIDEExtension(record map[string]any, opts AnalyzeOptions) map[string]any {
	if record == nil {
		record = map[string]any{}
	}
	meta, _ := toMap(record["store_meta"])
	if meta == nil {
		meta = map[string]any{}
	}
	store := strings.ToLower(cleanStr(pyOr(record["store"], meta["store"], "vscode")))
	extensionID := cleanStr(record["extension_id"])
	displayName := cleanStr(record["display_name"])
	if displayName == "" {
		displayName = cleanStr(meta["name"])
	}
	status := metaStatus(meta, record, "unknown")
	meta["store"] = store

	capScore, signals := ideCapability(meta, record)

	// Publisher reputation: verified publisher domain listed in
	// known_publishers.json, only while every reported install path is in a
	// real editor extensions directory (a local folder cannot claim the ID and
	// borrow its publisher's trust). The VS Code-family Marketplace exposes
	// domain verification; JetBrains vendor verification is surfaced as
	// developer_verified and contributes popularity-based trust in `vouched`.
	reputable := false
	var sideloadSignal map[string]any
	if store == "vscode" && status == "public" && meta["developer_verified"] == true &&
		vscodeDomainIsReputable(meta["publisher_domain"]) {
		if storeInstallVerifiedIDE(store, record["installs"]) {
			reputable = true
		} else {
			sideloadSignal = signal("not-store-install", 0,
				"publisher is known, but not every host install is in an editor extensions directory; publisher trust not applied")
		}
	}
	trust, trustSignals := ideTrustScore(meta, record, reputable)
	if sideloadSignal != nil {
		trustSignals = append(trustSignals, sideloadSignal)
	}
	threat, threatSignals := ideThreatScore(meta, record)
	signals = append(signals, trustSignals...)
	signals = append(signals, threatSignals...)

	hostCount := asIntOr0(record["host_count"])
	var versionCount int64
	if versions, ok := toList(record["versions"]); ok {
		versionCount = int64(len(versions))
	}
	exposure := exposureScore(hostCount, versionCount)

	users, usersOK := asInt(meta["users"])
	if !usersOK {
		users, usersOK = asInt(record["install_users"])
	}
	vouched := reputable ||
		(status == "public" && meta["developer_verified"] == true && usersOK && users >= 100_000 &&
			storeInstallVerifiedIDE(store, record["installs"]))
	nameForAnomaly := extensionID
	if nameForAnomaly == "" {
		nameForAnomaly = displayName
	}
	nameSignals, namePenalty := nameAnomalySignals(nameForAnomaly, displayName, vouched)
	signals = append(signals, nameSignals...)

	var rarityPenalty int64
	if usersOK && users < 1000 {
		switch {
		case reputable:
			signals = append(signals, signal("low-installs-reputable-publisher", 0,
				"only "+commaInt(users)+" installs, but the publisher is known"))
		case users < 100:
			rarityPenalty += 8
			signals = append(signals, signal("very-low-installs", 8, "only "+commaInt(users)+" marketplace installs"))
		default:
			rarityPenalty += 4
			signals = append(signals, signal("low-installs", 4, "only "+commaInt(users)+" marketplace installs"))
		}
	}
	if hostCount <= 1 {
		rarityPenalty += 4
		signals = append(signals, signal("single-host", 4, "installed on at most one host in this fleet"))
	} else if opts.HasFleetHostCount && opts.FleetHostCount >= 10 {
		ratio := float64(hostCount) / float64(max(opts.FleetHostCount, 1))
		if ratio < 0.03 {
			rarityPenalty += 3
			signals = append(signals, signal("rare-in-fleet", 3,
				fmt.Sprintf("installed on %d/%d hosts", hostCount, opts.FleetHostCount)))
		}
	}

	risk := pyRound(float64(0.35*float64(capScore)) +
		float64(0.25*float64(100-trust)) +
		float64(0.25*float64(threat)) +
		float64(0.15*float64(exposure)) +
		float64(namePenalty) +
		float64(rarityPenalty))
	// IDE extensions run arbitrary code, so an extension absent from both
	// registries (or removed) is never allowed to read as low risk just
	// because it is installed on one host.
	switch status {
	case "removed":
		risk = max(risk, 60)
	case "not_found":
		risk = max(risk, 50)
	case "unlisted":
		risk = max(risk, 40)
	}
	if meta["deprecated"] == true {
		risk = max(risk, 35)
	}
	risk = max(0, min(100, risk))
	sort.SliceStable(signals, func(i, j int) bool {
		ai, aj := pyIntLoose(signals[i]["weight"]), pyIntLoose(signals[j]["weight"])
		if ai < 0 {
			ai = -ai
		}
		if aj < 0 {
			aj = -aj
		}
		return ai > aj
	})

	publisher := cleanStr(pyOr(meta["publisher"], record["publisher"], record["vendor"]))
	storeName := cleanStr(meta["name"])
	updatedAt := cleanStr(meta["updated_at"])
	rating, ratingOK := asFloat(meta["rating"])
	ratingCount, rcOK := asInt(meta["rating_count"])
	var executesCode any = true
	if v, ok := meta["executes_code"].(bool); ok {
		executesCode = v
	}
	cats := asStringList(meta["categories"])
	tags := asStringList(meta["tags"])
	category := ""
	if len(cats) > 0 {
		category = cats[0]
	}
	var verified any
	if b, ok := meta["developer_verified"].(bool); ok {
		verified = b
	}
	return map[string]any{
		"risk_score":             risk,
		"risk_band":              riskBand(risk),
		"capability_score":       capScore,
		"trust_score":            trust,
		"threat_score":           threat,
		"exposure_score":         exposure,
		"risk_signals":           signals,
		"store_status":           status,
		"is_builtin":             false,
		"publisher_reputable":    reputable,
		"known_bad":              false,
		"install_users":          optInt(users, usersOK),
		"manifest_version":       nil,
		"permissions":            []string{},
		"host_permissions":       []string{},
		"content_script_matches": []string{},
		"latest_version":         optStr(cleanStr(meta["version"])),
		"store_name":             optStr(storeName),
		"store_url":              optStr(cleanStr(meta["store_url"])),
		"publisher":              optStr(publisher),
		"category":               optStr(category),
		"store_category":         optStr(category),
		"rating":                 optFloat(rating, ratingOK),
		"rating_count":           optInt(ratingCount, rcOK),
		"updated_at":             optStr(updatedAt),
		"featured":               nil,
		"established_publisher":  nil,
		"developer_verified":     verified,
		"developer_email":        nil,
		"developer_website":      nil,
		"trader":                 nil,
		"privacy_disclosure":     nil,
		"privacy_policy_url":     nil,
		"intel_error":            optStr(cleanStr(meta["error"])),
		"ide_categories":         cats,
		"ide_tags":               tags,
		"executes_code":          executesCode,
		"extension_kind":         optStr(cleanStr(meta["extension_kind"])),
		"publisher_id":           optStr(cleanStr(meta["publisher_id"])),
		"publisher_domain":       optStr(cleanStr(meta["publisher_domain"])),
	}
}
