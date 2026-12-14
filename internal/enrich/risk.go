package enrich

// Software risk scoring (docs/enrichment-scope.md §4, increment I4): ports the
// extintel capability × trust × exposure + rarity shape to regular installed
// software. The extension-only dimensions (threat feeds, blocklists, browser
// permissions, store installs) do not exist here, so the weights redistribute
// over the four inputs that do:
//
//	capability  — what the software CAN do (from its risk class / category)
//	trust       — is the publisher resolved by a trusted source (vendor)
//	exposure    — how much of the fleet it touches (hosts × users × platforms)
//	rarity      — how uncommon it is (demoted from "the finding" to one input)
//
// risk = round(0.40·cap + 0.30·(100−trust) + 0.15·exposure) + rarity, clamped
// 0–100. Band thresholds match extintel's riskBand exactly so the graph, the
// ?risk_bands= filter and the Shadow IT tab colour software and extensions on
// one scale. This is a NEW computation (no python predecessor), so plain math
// rounding is correct — there is no legacy value to match bit-for-bit.

import (
	"math"
	"sort"
	"strconv"
	"strings"
)

// riskResult is the persisted risk triple + human-readable reasons.
type riskResult struct {
	score   int64
	band    string
	signals []map[string]any
}

// softwareRiskInput is everything the scorer needs, gathered from the graph
// for one software node.
type softwareRiskInput struct {
	categories []string
	vendor     string
	hostCount  int64
	userCount  int64
	platforms  []string // distinct platform spread
	fleetHosts int64    // total hosts in the fleet, for the rarity ratio
}

// aiCategories is the AI capability vocabulary (scope §4). It is the single
// source for both the AI capability row below and IsAICategory, so the Shadow
// AI detector and the risk scorer can never disagree on what counts as an AI
// tool.
var aiCategories = []string{"AI Tool", "AI Assistant", "AI Coding Agent", "AI Agent", "LLM", "Machine Learning", "Generative AI"}

// capabilityByCategory maps the taxonomy onto risk classes (scope §4). The
// highest capability across a node's categories wins, so a sub-category
// (Password Manager, 80) always beats its parent (Security Tool, 35) without
// relying on order. Matches are exact, case-folded, against the controlled
// category vocabulary (keywordToCategory + the AI seed list + winget tags).
var capabilityByCategory = []struct {
	matches []string
	score   int64
	detail  string
}{
	{[]string{"Remote Access", "Remote Desktop", "SSH Client"}, 85, "remote-access class — can drive the host from elsewhere"},
	{[]string{"Wallet", "Crypto"}, 85, "crypto wallet — holds transferable assets"},
	{[]string{"Password Manager"}, 80, "password vault — holds credentials"},
	{[]string{"Tunneling"}, 80, "network tunneling — can exfiltrate data or bypass controls"},
	{aiCategories, 65, "AI tool — sends prompts, credentials or code to a third-party API or local model"},
	{[]string{"VPN", "Privacy Tool"}, 65, "VPN / privacy tool — reroutes traffic"},
	{[]string{"Cloud Storage"}, 60, "cloud storage — moves data off-host"},
	{[]string{"FTP Client"}, 60, "FTP client — moves data off-host"},
	{[]string{"BitTorrent"}, 55, "BitTorrent — peer-to-peer data transfer"},
	{[]string{"Disk Encryption"}, 50, "disk encryption — protects data at rest"},
	{[]string{"Communication", "Messaging", "Video Conferencing", "Team Chat", "Voice Chat"}, 40, "communication tool — transfers data"},
	{[]string{"Antivirus", "Security Tool"}, 35, "security tool"},
	// General-purpose low tier: dev tools, browsers, media, office, design and
	// utilities carry no exfiltration/remote-control/credential capability of
	// their own, so exposure never lifts them past "low" (scope §4: "media /
	// office / dev tools = low"). The default for unmapped categories is 25.
	{[]string{"Developer Tool", "Editor", "IDE", "Container Runtime", "Database Client", "Version Control", "API Client", "Runtime"}, 25, "developer tool"},
	{[]string{"Browser"}, 25, "browser"},
}

// SoftwareCapability returns the highest capability score across the node's
// categories and the detail of the class that set it. Unmapped categories
// (Application, Productivity, Media, Design, Utility) are general-purpose: 25.
// Exported so the Shadow IT detector can quantify an AI footprint (scope §4:
// "quantified per host") without duplicating the capability table.
func SoftwareCapability(cats []string) (int64, string) {
	best := int64(25)
	detail := "general-purpose application"
	for _, e := range capabilityByCategory {
		for _, c := range cats {
			cl := strings.ToLower(strings.TrimSpace(c))
			for _, m := range e.matches {
				if cl == strings.ToLower(m) {
					if e.score > best {
						best = e.score
						detail = e.detail
					}
				}
			}
		}
	}
	return best, detail
}

// IsAICategory reports whether a category names an AI class — the software
// that sends prompts, credentials or code to a third-party API or a local
// model. It reads aiCategories, the same slice the AI capability row uses, so
// the Shadow AI detector and the risk scorer can never disagree on what counts
// as an AI tool.
func IsAICategory(category string) bool {
	cl := strings.ToLower(strings.TrimSpace(category))
	for _, m := range aiCategories {
		if cl == strings.ToLower(m) {
			return true
		}
	}
	return false
}

// softwareRiskBand is extintel's riskBand (score.go) verbatim: the bands must
// mean the same thing for software and extensions because one colour scale and
// one ?risk_bands= filter serve both. Keep the two in sync.
func softwareRiskBand(score int64) string {
	switch {
	case score >= 75:
		return "critical"
	case score >= 50:
		return "high"
	case score >= 25:
		return "medium"
	}
	return "low"
}

// ScoreSoftware computes the risk triple for one software node. Pure and
// deterministic: the same input always yields the same score, band and
// signals, which is what makes the V2 drift canary (I5) meaningful.
func ScoreSoftware(in softwareRiskInput) riskResult {
	var signals []map[string]any
	add := func(code string, weight int64, detail string) {
		signals = append(signals, map[string]any{"code": code, "weight": weight, "detail": detail})
	}

	// Capability — what it can do.
	cap, capDetail := SoftwareCapability(in.categories)
	add("capability:"+strings.ToLower(strings.ReplaceAll(capDetail, " ", "-")), cap, capDetail)

	// Trust — is the publisher resolved? A vendor written by a trusted source
	// (winget PackageId prefix, cask, Wikipedia, catalog) counts; absence is
	// the "not_found" pressure extintel applies to an unresolved publisher.
	trust := int64(30)
	if strings.TrimSpace(in.vendor) != "" {
		trust = 75
	} else {
		add("unknown-vendor", 20, "publisher not resolved by a trusted source — unknown vendor")
	}

	// Exposure — log-scale host spread (extintel's exposureScore shape) plus
	// user breadth and platform spread. Capped at 100.
	exposure := int64(math.Min(60, math.Round(15*math.Log10(float64(max(in.hostCount, 0))+1))))
	if in.userCount >= 50 {
		exposure += 10
		add("broad-user-exposure", 10, "used by "+commaInt(in.userCount)+" users")
	} else if in.userCount >= 10 {
		exposure += 5
	}
	if len(in.platforms) >= 3 {
		exposure += 10
	} else if len(in.platforms) == 2 {
		exposure += 5
	}
	exposure = int64(math.Min(100, float64(exposure)))

	// Rarity — demoted from "the finding" (the old shadow_it stamp) to one
	// input: uncommon software is a review signal, never a verdict on its own.
	var rarity int64
	if in.hostCount <= 1 {
		rarity += 4
		add("single-host", 4, "installed on at most one host in this fleet")
	} else if in.fleetHosts >= 10 && float64(in.hostCount)/float64(in.fleetHosts) < 0.03 {
		rarity += 3
		add("rare-in-fleet", 3, "installed on "+commaInt(in.hostCount)+"/"+commaInt(in.fleetHosts)+" hosts")
	}

	score := int64(math.Round(0.40*float64(cap) + 0.30*float64(100-trust) + 0.15*float64(exposure)))
	score += rarity
	score = max(0, min(100, score))

	// Highest-weight reasons first, stable so output is deterministic.
	sort.SliceStable(signals, func(i, j int) bool {
		wi, _ := signals[i]["weight"].(int64)
		wj, _ := signals[j]["weight"].(int64)
		return wi > wj
	})
	return riskResult{score: score, band: softwareRiskBand(score), signals: signals}
}

func commaInt(n int64) string {
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		return s
	}
	var out []byte
	pre := len(s) % 3
	if pre > 0 {
		out = append(out, s[:pre]...)
	}
	for i := pre; i < len(s); i += 3 {
		if len(out) > 0 {
			out = append(out, ',')
		}
		out = append(out, s[i:i+3]...)
	}
	return string(out)
}
