# Enrichment Scope — Shadow IT & Shadow AI Detection

**Status**: agreed scope (Dec 14 2026). Everything the platform builds serves one
priority: **identify shadow IT and shadow AI on the fleet, and quantify why each
item is a risk.** Enrichment pipelines must be 100% verifiable, trusted,
up-to-date, and maintained — a source that dies must read as "source down",
never as "data missing", and never silently misclassify.

Operator rulings recorded here: endoflife.date lifecycle data is OUT (not part
of the platform). NVD CPE is OUT (same). Cross-team findings are DEAD.

---

## 1. What "enrichment value" means for this mission

For every piece of software in the fleet, enrichment must answer four questions:

1. **Identity** — what product is this, and who makes it? (name, vendor, homepage)
2. **Risk class** — what does it do that can hurt us? (remote access, password
   vault, cloud sync, tunneling, crypto, **AI tool**…)
3. **Trust** — is the vendor identified by a trusted source, or unknown?
4. **AI-ness** — is this an AI tool? (the shadow-AI half of the mission)

Risk is then quantified as: **capability (risk class) × trust (identity
resolved?) × exposure (hosts/users) × rarity**, producing a 0–100 score, a
band (low/medium/high/critical), and human-readable signals — the same shape
the platform already computes for browser extensions in `internal/extintel`.

Shadow IT findings are therefore **rarity × risk**: the headline finding is a
rare, high-capability app — not merely a rare app.

## 2. Measured current state (Dec 14 2026, `d47017b`, live graph)

- Fleet: 35 hosts (**25 ubuntu, 8 windows, 2 darwin**), 126 users, 3,640
  software nodes. Partition: 205 candidates / 805 system / 27 extensions /
  2,338 out-of-scope (pkg feeds) / 265 categorized — sums exactly.
- Actionable pool = 194 unique names: **105 on windows hosts, 90 on darwin
  hosts, 0 on ubuntu**. Linux inventory is pkg-feed territory (out of scope by
  design); enrichment targets the Windows + macOS user-facing fleet.
- `shadow_it` today = statistical rarity only (host_count ≤ per-platform
  threshold, OODA Decide cycle, stamped on the graph).

### Gaps found by measurement (not opinion)

- **G1 — detector contamination.** The `shadow_it` flag currently includes
  `azcmagent.exe`, `createdump.exe`, `cp210xvcpinstaller_x64.exe`, the whole
  CUDA component family, the unexpanded MSI template `${{arpdisplayname}}`,
  and `ca-certificates` — plumbing and template artifacts. The detector query
  never applies `IsSystemPackage`. 25 ubuntu flags are package noise. Signal
  is drowned in noise; the dashboard's shadow-IT list is not trustworthy yet.
- **G2 — taxonomy is weak for risk.** 258 of 366 categorized items sit in the
  generic "Application" bucket. Risk-bearing classes are rare (Remote Access
  5, Password Manager 3, Cloud Storage 3). **There is no AI category at all**
  even though the inventory contains `claude code url handler`, `copilot`,
  `copilot computer use`, `comfy desktop`, `unsloth`, `docker-ai.exe`,
  `docker-mcp.exe`, `dfd_mcp_server.exe`. Shadow AI is invisible today.
- **G3 — risk quantification is extensions-only.** The extintel model
  (capability/trust/threat/exposure → risk_score, risk_band, risk_signals)
  covers 27 extension nodes. **0% of regular software has a risk_band**, even
  though the API already accepts `?risk_bands=` filters (hostfilter,
  workersapi) and the graph UI already colors by stored risk_band. The
  surface exists; the data does not.
- **G4 — identity coverage.** The existing resolver chain (Homebrew Cask
  index 24h TTL, Homebrew formula API, VS Code Marketplace, Wikipedia) leaves
  all 194 pool names unresolved after ~463 attempts each. Chocolatey OData
  was measured against a 32-name Windows sample: 16/32 coverage but only
  ~11/32 clean identity matches — fuzzy search returned `notepad++ →
  notepad2-mod`, `msi center → StarfaceUCC`, `unsloth → llmfit`,
  `adobe acrobat dc → adobereader`. Fuzzy search cannot assign identity
  without strict validation.

## 3. Source scope — verdicts

| # | Source | What it gives | Verdict |
|---|--------|---------------|---------|
| S1 | Homebrew Cask index (existing, 24h TTL) | macOS name/desc/homepage | **IN** — macOS primary, keep |
| S2 | Homebrew formula API (existing) | desc + homepage + SPDX license | **IN** — keep |
| S3 | Wikipedia/Wikidata (existing) | categories + description + developer | **IN** — keep; `wikidata_description` is persisted on hits |
| S4 | **winget-pkgs-index** (svrooij/winget-pkgs-index, MIT, GitHub Action refresh every 4h) | 3.9 MB `index.v2.json`: Name, PackageId (publisher prefix = vendor), Tags (incl. `ai-agents`, `copilot`, `mcp`, `chatgpt-app`), Version, LastUpdate; ~17k packages | **IN** — Windows primary identity source; same cached-index pattern as S1; exact/normalized Name match, never substring trust |
| S5 | Chocolatey OData API | id/title/summary | **OUT as primary** — measured identity precision ~34%; revisit only as strict-validated fallback if S4 leaves a measured gap (YAGNI until then) |
| S6 | endoflife.date | lifecycle/EOL | **OUT** — operator ruling: not part of the platform |
| S7 | NVD CPE | vendor/product CVE ids | **OUT** — operator ruling |
| S8 | **Risk-semantics layer** (no external source) | keyword→risk-class map over descriptions already persisted; fully code-verifiable | **IN** — highest value per line of code |
| S9 | **AI seed list** (in-repo curated) | known AI tools/agents for first-pass detection | **IN** — small, testable, maintained with the code |

## 4. Risk model (how "why it is a risk" gets quantified)

Port the extintel scoring shape to regular software:

- **Capability** — from risk class: remote access / tunneling / password
  vault / crypto wallet = high; **AI tool = data-exfiltration capability**
  (prompts, credentials, code sent to third-party APIs or local models);
  cloud storage / FTP / BitTorrent = medium-high data movement; media /
  office / dev tools = low.
- **Trust** — publisher resolved by a trusted source (winget PackageId
  prefix, cask homepage domain, Wikipedia developer) = trusted; unresolved =
  unknown vendor, same "not_found" pressure extintel already applies.
- **Exposure** — host_count × user_count × platform spread from the graph.
- **Rarity** — the existing per-platform threshold signal, demoted from
  "the finding" to "one input".
- Output: `risk_score` 0–100, `risk_band`, `risk_signals` (human-readable
  reasons, e.g. "remote-access class", "unknown vendor", "installed on 1/35
  hosts", "AI tool — sends prompts to a third-party API"). Persisted as
  additive properties on Software nodes; existing `?risk_bands=` API filters
  and UI coloring start working with real data.

**Shadow AI becomes a first-class detection type**: AI category + seed list +
winget AI tags; quantified per host (AI footprint, data-flow class: cloud LLM
vs local model vs coding agent).

## 5. Verification & maintenance contract

Every pipeline must satisfy all six, or it does not ship:

- **V1 Provenance** — every enrichment write records source key + fetched_at
  + index version/hash (additive properties only).
- **V2 Drift canary** — an `enrich-verify` mode re-samples N enriched nodes,
  re-queries the live source, and reports identity mismatches. Runs weekly
  (scheduled) and after every deploy; a mismatch pages the operator, it does
  not silently rewrite categories.
- **V3 Source health** — per-source last_ok/last_error/age on the enricher
  status endpoint and panel. A dead source reads as "source down".
- **V4 Fail-open** — source failure is transient: items stay queued, nothing
  is ever guessed into a category.
- **V5 Two-way tests** — every classification/keyword change ships with tests
  that both the new names classify and observed real apps stay visible
  (existing wave-1/2 pattern).
- **V6 Cached indexes** — TTL + atomic write + download guard, the existing
  cask recipe, reused for the winget index.

## 6. Build order (each increment ships end-to-end)

1. **I1 — Detector decontamination.** `shadow_it` excludes `IsSystemPackage`
   software on every path (OODA Decide + /api/shadow-it); template artifacts
   (`${{arpdisplayname}}`) and pkg-feed noise leave the flag. Immediate: the
   shadow-IT list becomes trustworthy.
2. **I2 — Risk-semantics layer.** Extend `keywordToCategory` with AI classes
   (AI Assistant / AI Coding Agent / Local LLM / AI Agent Platform) and the
   remaining risk classes (tunneling/proxy, data-movement); curated AI seed
   list; backfill pass over persisted `wikidata_description`s.
3. **I3 — winget-pkgs-index resolver.** Windows identity: vendor from
   PackageId prefix, capability from Tags, exact/normalized Name match, V6
   cache recipe. Closes the Windows half of G4.
4. **I4 — Software risk scoring.** Port the extintel model; persist
   risk_score/band/signals; surface risk column + band coloring in the Shadow
   IT tab and graph; findings rank by risk, not rarity alone.
5. **I5 — Verification harness.** V2 canary + V3 source health in status
   endpoint and enricher panel.
6. **I6 — Shadow AI view.** AI detection type in the Shadow IT tab and a
   Shadow AI section in the Fleet Posture Report (per-host AI footprint).

UI/UX principle throughout: every number partitions honestly, every resolved
scope decision reads as handled coverage, and every risk shows its reasons.