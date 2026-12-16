<!-- generated-by: gsd-doc-writer -->
# Fleet Hound 🩸🐶
> **High-Performance Infrastructure Graph Analysis & Risk Quantization for Fleet.**

[![Platform: Fleet](https://img.shields.io/badge/Platform-Fleet-blue?style=for-the-badge&logo=fleet)](https://fleetdm.com)
[![Graph: Memgraph](https://img.shields.io/badge/Graph-Memgraph-brightgreen?style=for-the-badge&logo=neo4j)](https://memgraph.com)

Fleet Hound pulls hosts, users, and installed-software inventory from a [Fleet](https://fleetdm.com) MDM/osquery server, builds an `(:User)-[:USES]->(:Host)<-[:INSTALLED_ON]-(:Software)` graph in [Memgraph](https://memgraph.com), enriches software nodes with categories and descriptions from the VS Code Marketplace, Homebrew, and Wikipedia (fallback), and serves a Go web dashboard for blast-radius queries, pairwise relationship tracing, Shadow IT detection, extension risk, and per-snapshot graph diffs.

Everything ships as two containers. There is no host-side Go toolchain or dev server in the supported path: the `webviz` image is a single static `fleethound` binary on distroless.

![Fleet Hound Command Deck](assets/overview-dark.png)

---

## Capabilities

| Capability | What it does | Backed by |
|------------|--------------|-----------|
| **Command Deck** | Landing view: sampled fleet constellation, headline counts, Shadow IT / Extension / fleet-delta cards, a recent-actions strip off the operator audit log, and the current OODA cycle with a findings-per-cycle trend sparkline. Summaries only — each card deep-links into the view that owns the filters. | `GET /api/graph/full?sample=N`, `internal/api/graphapi/sample.go`, `GET /api/audit`, `GET /api/ooda/cycles` |
| **Universal Security Graph** | Models every host, user, and software install as nodes/edges in a Bolt-protocol graph DB. | `internal/ingest` → Memgraph |
| **Differential ETL** | Tracks `last_run_timestamp` per team in the state file, fetches only `updated_at` deltas on subsequent runs. `--full-scan` overrides. | `fleethound etl`, `internal/etl`, `internal/fleet` |
| **Blast Radius & Path Tracing** | Walks the graph from a compromised host, identity, or package to surface host reach, user impact, lateral movement, and platform spread. Seeds carry risk context (extension band, built-in/superuser flags, vendor, seen window) plus the top co-installed software on the reached hosts; any result exports to CSV. | `GET /api/blast-radius`, `GET /api/path` |
| **Pairwise Relationships** | Shortest paths between any 2–8 pinned nodes in one call (up to 28 pairs), rendered as a subgraph with per-pair via-chains and a union view. | `GET /api/relationships/paths` |
| **Shadow IT Detection** | Flags software a user deliberately installed that is rare across the fleet, high-risk by category, or version-sprawled — each detection with first/last seen, install channels, and vendor, and a "new only" window filter. | `GET /api/shadow-it`, `internal/catalog/shadow_it_filter.go` |
| **Extension Threat Intel** | Scores every browser extension (capability, trust, blocklist, rarity, install base) and plots prevalence × risk. | `internal/extintel`, `internal/extworker`, `GET /api/extensions` |
| **Extension Removal** | Removes a browser extension from selected hosts with a one-off Fleet script, and can block reinstall. Off by default. | `internal/remediate`, `internal/api/remediation`, `POST /api/extensions/uninstall` |
| **Software Enrichment** | Background worker attaches `category` + `description` to `Software` nodes via resolver back-channels — VS Code Marketplace, Homebrew formula API, cached Homebrew Cask index — with Wikipedia REST as fallback and OS-plumbing names filtered out of the queue. Every field records its source in `categorization_source`. Single-leader via a `flock` on the config volume. | `internal/enrich` (`resolvers.go`), `fleethound categorize` |
| **Graph Snapshots & Diff** | Streams the full graph to gzipped JSONL per ETL run; the UI diffs any two snapshots by node, edge, and property. | `internal/snapshot`, `GET /api/snapshots`, `GET /api/diff` |
| **Software Authorization** | Operators approve software, mutating Shadow IT scoring on the next read. Persisted atomically. | `POST /api/authorize-software` |
| **Operator-State Backup** | Checksummed archives of everything in `config/` that isn't rebuildable (approvals, publisher trust, threat feeds, audit log, watermarks; snapshots optional). `clear-db` refuses to wipe without a fresh backup. | `fleethound backup`, `internal/backup` |
| **Autonomous OODA loop** | Optional in-container supervisor driving Observe→Orient→Decide→Act cycles on a timer. | `internal/ooda` |

---

## The views

### Command Deck

The front door. On a first visit the app opens here; returning operators resume their last tab. The constellation is a degree-ranked, type-balanced sample — never presented as the full graph, and labelled as a sample in the caption. Below the exposure cards a **Recent actions** strip surfaces the operator audit log — authorizes, extension removals, worker triggers, backups — newest first, and the Autonomy strip carries a **trend sparkline**: shadow-IT findings per OODA cycle over the recent window, so a rising posture is visible at a glance.

![Light mode](assets/overview-light.png)

Mobile keeps the headline numbers and drops the constellation to three labels.

<img src="assets/overview-mobile.png" alt="Command Deck on a phone" width="320">

### Graph

Type is identity (hosts indigo, identities teal, software slate); risk is a halo; size follows degree. Labels are counter-scaled so they stay 11px at any zoom, and a declutter pass drops any that would collide. Click to inspect, double-click to expand, `+` / `−` / `0` for zoom.

Edges read without labels — solid teal = uses, short-dash slate = installed-on, and pivot edges get their own dash plus the hub's colour (dotted gold = category, long-dash purple = vendor, dash-dot = same team) — with legend swatches that appear only while that edge kind is on screen. A **Color** dropdown re-paints in place by type, category, team, vendor, or **risk** (software fills danger/warning/caution by the worst of its stored risk band and Shadow-IT flag, so scored extensions and flagged titles both read); **Layout** switches between force and an ego-radial sunburst (busiest node centred, peers ringed by hop); **Clusters** draws team/category hulls.

The inspector card is the cockpit: the node's Shadow-IT flag (risk-tinted), its team, platform + OS version, connection count with a neighbour-type breakdown, and — for software and identities — the top teams and platforms their host neighbours carry. **Explore around** presets and the right-click menu pivot to any neighbour kind (its users, its software, hosts with it, co-installed, same category/vendor/team), and taxonomy hubs pivot back to their member cloud.

Exploration has memory: a breadcrumb trail with **←/→ back–forward** (or Alt+←/Alt+→) walks every step, and **Views** saves the whole reading state — scope, layout, colours, pins — under a name. Shared views live server-side (`config/views.json`, cap 20) so every operator sees the same ones, marked with a **shared** pill; each row's ⧉ copies a `#view=<name>` link that lands the recipient on the exact scope, and the active scope serialises into a `#scope=` hash so any filtered graph is a shareable link on its own. **Cmd/Ctrl+K** opens the command palette — jump to any view, load a shared saved view, or type to search the graph, all from the keyboard.

The pin tray keeps pinned nodes on the canvas; **Find relationships** takes the newest pins (server caps at 8 ids = 28 pairs) with a hops selector, lists each pair's via-chain plus how many nodes the pair shares (co-installed software, common users), and renders any pair — or their union — as a graph subgraph with a trail of crumbs back to the full graph.

![Security graph](assets/graph.png)

### Blast Radius

Impact cascade by default: seed at the centre, then hosts, identities, and platforms on concentric rings, with the reachable-next halo. Radar stays available for the four normalized axes. Above the metrics, a seed header names the entity and carries risk-context chips — extension band/score, built-in/superuser flags, vendor, first/last seen, and the top co-installed software on the reached hosts — next to an **Export CSV** button that writes the whole calculation (seed, metrics, scores, details, related software) as one sectioned file.

![Impact cascade](assets/blast-cascade.png)
![Radar view](assets/blast-radar.png)

### Shadow IT

Severity ring, a detection-mix ribbon covering all six detectors, and the filterable detection table. The ribbon — and its legend — double as filter shortcuts: click a segment (or Tab to it and press Enter) to narrow the table to that detection type. The table leads with genuine findings — co-residence with known-bad software, new-install swarms, sensitive-category picks — and sinks the bulk outlier noise, then shows when each detection first and last appeared and through which channels (brew, programs, …); a **First Seen** window filter (24 h / 7 d / 30 d / 90 d) narrows the table to what just appeared. Any detection opens a details modal whose **View on graph** lands on the software or host seed with the current scope pre-applied. Approving a title suppresses it on the next read without a re-sync. The CSV export carries the time, channel, and vendor columns.

![Shadow IT](assets/shadow-it.png)

### Extensions

Prevalence × risk matrix over the scored extension inventory, with known-bad, unassessed, and per-store filters.

Open an extension to see its signals and hosts; the panel carries a **View on graph** jump that lands on the extension's software seed with the current scope pre-applied. When [extension removal](#removing-extensions) is on, the same panel removes it from the hosts you select.

![Extensions](assets/extensions.png)

### Changes

Snapshot timeline, delta ribbon, and a filterable diff. Ids are searchable; each changed property is listed with old → new values.

![Snapshot diff](assets/changes.png)

---

## Architecture

```text
                   ┌──────────────────┐
                   │  Fleet server    │  (REST: /api/v1/fleet/*)
                   └────────┬─────────┘
                            │ Bearer token
                            ▼
                   ┌──────────────────┐
                   │  webviz container│  fleethound etl: extract → ingest → snapshot
                   │ (internal/etl)   │  or the OODA loop on a timer
                   └────────┬─────────┘
                            │ Bolt
                            ▼
                   ┌──────────────────┐    ┌──────────────────┐
                   │   Memgraph       │◀───│ internal/enrich, │  (Marketplace / Homebrew / Wiki)
                   │   :7687          │    │   extworker      │  (store metadata)
                   └────────┬─────────┘    └──────────────────┘
                            │ Bolt
                            ▼
                   ┌──────────────────┐
                   │ fleethound serve │  Go net/http, one process
                   │   :8080          │  bearer-token auth, /api/*
                   └──────────────────┘
```

Two services run under Docker Compose: `memgraph` (graph DB) and `webviz` (dashboard + ETL + workers). `webviz` is the only process that talks to Fleet or Memgraph; the host runs neither.

---

## Quick start

**Prerequisites:** Docker Engine 20.10+ with Compose v2, and a Fleet API token. Nothing else.

**1. Configure the environment**

```bash
git clone <this repo> && cd fleet-hound
cp .env.example .env
$EDITOR .env                       # FLEET_URL + FLEET_API_TOKEN are required
openssl rand -hex 32               # paste into WEBVIZ_API_TOKEN
chmod 600 .env
```

**2. Boot the stack**

```bash
./start.sh
```

`start.sh` builds the image, starts both containers, waits for Memgraph and the dashboard healthcheck, and prints the OODA status. The dashboard is published on `0.0.0.0:8080` (reachable locally at `http://127.0.0.1:8080`).

**3. Pull the first baseline**

```bash
docker compose exec -T webviz fleethound etl --full-scan
```

**4. Open the dashboard**

```bash
open http://127.0.0.1:8080
```

Paste `WEBVIZ_API_TOKEN` when prompted; the UI stores it in `sessionStorage` (cleared when the tab closes) and sends it as `Authorization: Bearer …` on every `/api/*` call.

To skip step 3 forever, set `OODA_ENABLED=true` in `.env`: the container's first cycle behaves like `--full-scan` and later cycles are delta syncs.

---

## Common operations

Everything runs inside the `webviz` container, with the same code, env, and state file the dashboard uses.

```bash
# Dashboard / DB logs
docker compose logs -f webviz
docker compose logs -f memgraph

# One delta sync (or a full rescan, or a team-scoped sync)
docker compose exec -T webviz fleethound etl
docker compose exec -T webviz fleethound etl --full-scan
docker compose exec -T webviz fleethound etl --teams 1,2

# Software enrichment only (Marketplace / Homebrew / Wikipedia)
docker compose exec -T webviz fleethound categorize --limit 0

# Wipe the graph + watermarks, then re-baseline.
# clear-db takes a checksummed backup of config/ (snapshots included)
# first and refuses to wipe if that backup fails; --skip-backup is the
# only way past it.
docker compose exec -T webviz fleethound clear-db --yes
docker compose exec -T webviz fleethound etl --full-scan

# Stop (keep volumes) / stop and drop volumes (asks to type PURGE; --yes skips)
./stop.sh
./stop.sh --purge
```

### Backup and restore

`config/` holds the only copies of operator data: `whitelist.json`, `audit.log`, `known_publishers.json` and threat-feed edits, worker history, ETL watermarks and `snapshots/`. `fleethound backup` archives them as a checksummed tar.gz (with a `.sha256` sidecar and an in-archive manifest) under `config/backups/`, then prunes by retention (`BACKUP_RETAIN_DAYS` = 30, `BACKUP_RETAIN_MAX` = 50). Memgraph itself is derived data and is not archived.

```bash
# Create a backup, then prune by retention (the default)
docker compose exec -T webviz fleethound backup
docker compose exec -T webviz fleethound backup --with-snapshots   # include snapshots/*.jsonl.gz (large)
docker compose exec -T webviz fleethound backup --list             # list archives, newest first
docker compose exec -T webviz fleethound backup --verify-all       # verify every archive end-to-end
docker compose exec -T webviz fleethound backup --restore <name>   # restore into the config dir (confirms first)
```

`clear-db` runs the same backup automatically before wiping, so a wipe is never one step away from losing operator state. Restore by extracting an archive (or `--restore`) into the repository root before `./start.sh`; after a Memgraph tag change or volume loss, rebuild the graph with `docker compose exec -T webviz fleethound etl --full-scan`.

### Upgrade and rollback

1. Back up `config/` (see above).
2. `git pull`, then `./start.sh`. It rebuilds the image from the pinned base digest and pinned dependencies.
3. To roll back, `git checkout <previous commit>` and run `./start.sh` again. State in `config/` is compatible in both directions; the extension worker re-scores on a scorer version change.

`./start.sh --full-scan` boots the stack and runs one full pass in the same command.

Snapshots are pruned on every ETL run: `SNAPSHOT_RETAIN_DAYS` (age horizon, default 30) is the primary control and `SNAPSHOT_RETAIN_MAX` (file count, default 5000) is a disk-bound safety valve. Both live in `.env`.

---

## CLI reference (`fleethound etl`, run in the container)

Other subcommands: `serve` (the dashboard, image default), `backup`, `clear-db`, `categorize`, `selfcheck`, `healthcheck`. Run `fleethound help` for the list.

| Flag | Purpose |
|------|---------|
| `--fleet-url URL` | Fleet base URL. Falls back to `FLEET_URL`. |
| `--api-token TOKEN` | Fleet API token (recommended). Falls back to `FLEET_API_TOKEN`. |
| `--email` | Legacy email/password login against `POST /api/v1/fleet/login`; the password comes from `FLEET_PASSWORD` only (no CLI flag, so it never lands in `ps` or shell history). |
| `--memgraph-uri URI` | Bolt URI. Default in-container `bolt://memgraph:7687`. |
| `--insecure` | Skip TLS verification (self-signed Fleet certs only). |
| `--debug-auth` | Print auth status code + a 300-char body snippet. |
| `--teams 1,2,3` | Fleet team IDs to scan. **Required**: falls back to `OODA_TEAMS`, prompts on a TTY, otherwise exits listing the teams. ETL never scans all teams by default. |
| `--full-scan` | Ignore the watermark and re-fetch every host. |
| `--complete-enrichment` | Enrich every uncategorized `Software` node via the resolver back-channels, falling back to Wikipedia (slow). |
| `--enrich-software "Slack,Zoom"` | Force enrichment for specific names. |
| `--dump-host-sample` | Write the first host object next to the state file and exit. |
| `--list-teams` | Print the Fleet team table and exit. |

---

## Configuration (`.env`)

| Variable | Required | Notes |
|----------|----------|-------|
| `FLEET_URL` | yes | Base URL of your Fleet server. |
| `FLEET_API_TOKEN` | yes | Bearer token. Alternative: `FLEET_EMAIL` + `FLEET_PASSWORD`. |
| `WEBVIZ_API_TOKEN` | yes in Docker | Every `/api/*` call must send it. The image sets `WEBVIZ_REQUIRE_AUTH=true` and refuses to start without one. |
| `MEMGRAPH_USER` / `MEMGRAPH_PASSWORD` | recommended | Bolt auth, in `.env` (chmod 600). The first user becomes the Memgraph superuser; `start.sh` refuses the `change-me` placeholder. |
| `MEMGRAPH_URI` | no | Compose pins `bolt://memgraph:7687`. |
| `PORT` | no | Dashboard listen port inside the container. Default `8080`. |
| `STATE_FILE` | no | Compose pins `/app/config/.state.json` (the writable mount) because the rootfs is read-only. |
| `SNAPSHOT_DIR` | no | Default `config/snapshots`, i.e. `/app/config/snapshots` in the container. |
| `SNAPSHOT_RETAIN_DAYS` / `SNAPSHOT_RETAIN_MAX` | no | Snapshot retention: 30 days / 5000 files. |
| `BACKUP_DIR` | no | Archive directory for `fleethound backup`. Default `<config>/backups`. |
| `BACKUP_RETAIN_DAYS` / `BACKUP_RETAIN_MAX` | no | Backup retention: 30 days / 50 archives. |
| `DEBUG` | no | Extractor + auth diagnostics. |
| `ENRICHER_ENABLED` / `_INTERVAL_SEC` / `_BATCH_SIZE` | no | Enrichment worker tuning (Marketplace / Homebrew / Wikipedia resolvers). |
| `KNOWN_PUBLISHERS_FILE` | no | Override path of the known-good extension publisher list (default `config/known_publishers.json`). Edit that file to trust a publisher: add an entry with `name`, `added_at` (ISO 8601 UTC) and, for Chrome/Brave/Vivaldi/Opera, `chrome_publisher_ids` (the `u…` ID from the listing's publisher link). For Firefox, add `amo_author_ids` (integer `authors[].id` from `https://addons.mozilla.org/api/v5/addons/addon/<guid>/`). For Edge (no publisher ID in its store), list individual extensions in `edge_extension_ids`; they count only while the Edge store lists them as public. For Safari, add `apple_team_ids` (the 10-character code-signing team of the extension's containing app, e.g. `codesign -dv /Applications/X.app` → `TeamIdentifier`). Every store trusts only these IDs; `match_names` are display-only. Applied on the next scoring cycle; no rebuild. |
| `EXTENSION_THREAT_FEEDS_FILE` | no | Override path of the open threat-feed list (default `config/extension_threat_feeds.json`). Every fleet extension is matched against every feed each cycle. Add a feed with `name`, `url` (https), `format` (`csv`), `platform` (`chromium` or `firefox`), `id_field`, optional `reason_field`/`source_field`/`date_field`, and `added_at`. Ships with MalExt Sentry (CC BY 4.0). Feed health and per-store enrichment coverage appear in `GET /api/extensions/status` (`threat_feeds`, `coverage`) and on the Extensions tab status line. |
| `EXTENSION_WORKER_ENABLED` / `_INTERVAL_SEC` / `_BATCH_SIZE` / `_PARALLELISM` | no | Extension intel worker tuning. |
| `EXTENSION_UNINSTALL_ENABLED` | no | **Default OFF.** Turns on [extension removal](#removing-extensions). It lets a holder of `WEBVIZ_API_TOKEN` run a root/SYSTEM script on hosts, and needs a `FLEET_API_TOKEN` with a maintainer or admin role. |
| `EXTENSION_UNINSTALL_WINDOWS` | no | **Default OFF.** Second opt-in for Windows hosts; see [Removing extensions](#removing-extensions) for the reason. |
| `OODA_ENABLED` / `_INTERVAL_SEC` / `_FULL_SCAN_EVERY` / `_TEAMS` | no | Autonomous supervisor (below). |
| `SHADOW_IT_OUTLIER_PCT` | no | Outlier threshold as a fraction of a platform's hosts. Default `0.03`. |
| `SHADOW_IT_INCLUDE_LINUX_PACKAGES` | no | Include `deb`/`rpm` packages. **Default OFF** — osquery can't distinguish a deliberate `apt install` from a transitive dependency. |
| `WEBVIZ_ALLOW_ANONYMOUS_READ` | no | Only meaningful when no token is set; the production image requires one. |

See `.env.example` for the canonical list and defaults.

---

## Dashboard API surface (selected)

All routes are under `/api/`. Send the token as `Authorization: Bearer <token>` or `X-Api-Token: <token>`.

| Route | Purpose |
|-------|---------|
| `GET /api/health` | DB ping; used by the Docker healthcheck. |
| `GET /api/meta` | Counts for the topbar pill. |
| `GET /api/graph/full?sample=N` | Graph payload; `sample` (20–300) returns a degree-ranked, type-balanced slice. The response reports `sample`, `total_nodes`, `total_links`. |
| `GET /api/blast-radius?type=software&id=…&team=all` | Reachability set; `team` defaults to `all`, `scope.totals` carries the denominators the UI shows, `seed` the seed's risk context, and `related_software` the top co-installed titles by host overlap (software seeds). |
| `GET /api/path?from=…&to=…` | Shortest path between two typed IDs. |
| `GET /api/relationships/paths?ids=host_5,user_beast,software_slack&max_hops=4` | Pairwise shortest paths between 2–8 typed IDs (max 28 pairs), `max_hops` 1–6 (default 4); returns per-pair paths, via-chains, and a summary. Each pair also carries the full shared-neighbour set — every node adjacent to both endpoints (co-installed software, common users, …) — merged into the pair's render payload, plus `summary.shared_nodes`. |
| `GET /api/shadow-it` | Outlier-software ranking with whitelist suppression. Each detection carries `first_seen`/`last_seen`/`channels`/`vendor`; `new_within_days=N` keeps only detections first seen inside the window. |
| `POST /api/authorize-software` | Mark software as approved. |
| `GET /api/extensions?risk=…&store=…&search=…` | Scored extension inventory. |
| `GET /api/extensions/uninstall/preflight?key=…` | Whether removal is possible: the Fleet token's role, and per host its status, eligibility and the reason when not eligible. |
| `POST /api/extensions/uninstall` | Queue removal. Body: `{"extension_key": "…", "host_ids": [1, 2], "block_reinstall": true}`. At most 50 hosts per request. |
| `GET /api/extensions/uninstall/jobs?key=…` | Latest removal run per host, refreshed from Fleet. |
| `GET /api/extensions/uninstall/script?key=…&os=macos\|linux\|windows&block=0\|1` | The exact script a removal would send, for review. |
| `GET /api/snapshots?limit=N` | Snapshot list, newest first (default 100, max 500). |
| `GET /api/diff?from=<ts>&to=<ts>` | Per-property, node, and edge diff between two snapshots. |
| `GET /api/ooda/status`, `/findings`, `/cycles`, `POST /trigger` | OODA supervisor introspection. |
| `GET /api/enricher/status`, `POST /api/enricher/trigger` | Enricher introspection (resolver + Wikipedia worker). |

---

## How Shadow IT detection works

Premise: **ubiquitous software is sanctioned; rare software is suspect.** Six detectors run over the graph, the software ones sharing one eligibility gate (`internal/catalog/shadow_it_filter.go`).

**Eligibility gate** — a candidate must be a *deliberate user install*:
- **In scope:** native apps (`apps`/`programs`/`homebrew_packages`/`chocolatey_packages`) and browser/IDE extensions (`chrome`/`firefox`/`safari`/`ie` extensions, `vscode`/`atom`/`jetbrains` plugins).
- **Filtered out:** OS plumbing (`lib*`, kernel, CUDA, MS runtimes…), dev-language transitive deps (`npm`/`pip`/`gem`/`cargo`/`go_binaries`), subprocess noise (Electron helpers, auto-updaters, crash reporters), junk display names, and — by default — Linux distro packages.

**Detectors:**
1. **Outlier (rarity)** — flag software installed on ≤ `max(2, platform_hosts × SHADOW_IT_OUTLIER_PCT)` hosts of its platform, so 1-of-10 Linux ≠ 1-of-100 Windows. `host_count == 1` → high risk, else medium.
2. **High-risk category** — curated brand list (remote access, personal file sync, personal messaging, crypto miners, Tor/VPN). Word-boundary match on the enriched category first, then name. Always high risk.
3. **Version sprawl** — more than two distinct versions of one title across the fleet.
4. **Built-in / service accounts** — built-in and service accounts (`catalog.BuiltinAccountList`) doing day-to-day work; counted as findings and hidden behind a toggle in the UI.
5. **New-install swarms** — a host whose inventory gained ≥3 first-seen installs inside a window (`swarm_days`, default 7; `0` disables). A burst of new tools is the tool-drop / fresh-onboarding shape; `first_seen` is only stamped at edge creation, so this reports genuine discoveries, not re-sync noise. The same shape also feeds the OODA Decide phase (`new_swarm` findings).
6. **Rare next to bad** — a rare title (≤ `rare_max` hosts, default 2; `0` disables) sharing a host with flagged software: the high-risk category classifier from detector 2, or a stored `high`/`critical` `risk_band`. Co-residence of a rarely-installed title with a flagged one is the bundle/dropper shape; the detection names the flagged titles and the shared hosts.

`config/whitelist.json` of approved names suppresses matches on the next read.

---

## Removing extensions

Off by default. To turn it on, set this in `.env` and restart the dashboard:

```ini
EXTENSION_UNINSTALL_ENABLED=true
# EXTENSION_UNINSTALL_WINDOWS=true   # second opt-in for Windows hosts, see below
```

Then open **Extensions**, click an extension, and use **Remove from N hosts**. Eligible hosts are pre-selected; one confirm queues the removal. Each host row shows `Queued`, then `Removed`, `Not found` or `Failed`, with the script output.

**How it works**

- There are two generic scripts: POSIX `sh` for macOS and Linux, PowerShell for Windows. The server fills in three parameters per run (extension ID, store, block flag). The script finds the users, browsers and profiles on the host. No per-extension script exists and nothing is saved in Fleet.
- The script is sent with Fleet's one-off script API (`POST /api/v1/fleet/scripts/run`). An online host picks it up within about a minute. An offline host runs it when it next checks in.
- The extension leaves the inventory after Fleet next refreshes the host's software and Fleet Hound syncs.
- **View script** shows the exact script before you send it. Every request is written to `config/audit.log`.

**What the script does**

| Host OS | Removes | Can block reinstall | Deletes as |
|---------|---------|---------------------|------------|
| Linux | Extension folder in every user and profile (Chrome, Edge, Brave, Chromium, Opera, Vivaldi); Firefox `.xpi` | Yes, with a managed browser policy (not Opera or Vivaldi) | The profile's owner |
| macOS | Same | No. A mandatory browser policy on macOS needs a configuration profile | The profile's owner |
| Windows | Same | Yes, with a registry policy (Chromium family only) | SYSTEM |

**Requirements**

- `FLEET_API_TOKEN` with a **maintainer** or **admin** role, global or on the host's team. Observer roles cannot run scripts. The panel shows the token's role and the reason for each host that is not eligible.
- fleetd with scripts enabled on the host (`fleetctl package --enable-scripts`, or MDM-enrolled macOS).

**Limits**

- The browser drops the extension at its next restart. Firefox stays in the inventory until it next starts.
- Without a block, the user can install the extension again.
- The block is skipped, and reported, when the host already has a browser policy that sets `ExtensionSettings`. Add the ID to that policy instead.
- Safari extensions ship inside an app and are not removed. Unpacked extensions outside the browser profile are reported as not found.
- Built-in browser extensions cannot be removed.

**Security model**

- The feature turns the dashboard token into the ability to run a root/SYSTEM script on hosts, which is why it is off by default.
- The extension ID is validated against a strict pattern before it is written into the script, and only hosts that the graph shows with that extension can be targeted.
- The scripts work inside folders that users can write to. They refuse any path that goes through a symbolic link or junction, and never follow links while deleting. On macOS and Linux the delete also runs as the profile's owner, so a link swapped in mid-run cannot reach anything that user could not already delete.
- The Windows script cannot drop to the profile's owner. A local user who swaps a folder for a junction while it runs could redirect a delete. That is why Windows needs `EXTENSION_UNINSTALL_WINDOWS=true` as a separate opt-in.

**Verification status**

- Linux: tested end to end against a lab Fleet server (removal, block, offline queue, observer token refused).
- macOS and Windows: the scripts were tested against fixture folder trees only, not yet through Fleet on real hosts. The Windows registry block has not run on Windows.

---

## Autonomous mode (OODA)

```ini
OODA_ENABLED=true
OODA_INTERVAL_SEC=1800        # 30-minute cycle
OODA_FULL_SCAN_EVERY=24       # refresh per-team watermarks every ~12h
```

`docker compose up -d` then runs Observe → Orient → Decide → Act in-process. Cycle state is at `GET /api/ooda/status` and `/api/ooda/cycles`; `POST /api/ooda/trigger` starts an out-of-band cycle (60s cooldown). A lock file (`.etl.lock`) makes a manual `fleethound etl` run and an OODA cycle mutually exclusive — the second one skips with a logged reason instead of corrupting the watermark.

---

## Repository layout

```text
fleet-hound/
├── cmd/fleethound/          # single binary: serve, etl, clear-db, categorize, selfcheck, healthcheck
├── internal/                # Go packages: server, api/*, etl, fleet, ingest, snapshot,
│                            #   extintel, extworker, remediate, enrich, ooda, catalog,
│                            #   hostfilter, graphdb
├── go.mod / go.sum          # module github.com/karmine05/fleet-hound
├── start.sh / stop.sh       # docker compose wrappers
├── Dockerfile               # multi-stage: static Go build -> distroless, uid 10001, read-only rootfs
├── docker-compose.yml       # memgraph + webviz services
├── webviz/
│   └── static/              # index.html, app.js, app.css, boot.js, vendored D3, fonts
├── config/                  # bind mount: state, snapshots, whitelist, logs
└── assets/                  # README screenshots

Local-only (git-ignored): `*_test.go` unit tests and `webviz/static/ping.html`
debug page — they never ship to GitHub.
```

The UI is plain static files (`index.html` markup, `app.js`, `app.css`, `boot.js`) with vendored D3 7.9.0 and local fonts: no CDN, no build step, no external requests at runtime, works behind an air-gapped proxy. No inline script or `on*=` handlers, so the server sends a strict `Content-Security-Policy` (`script-src 'self'`); keep it that way when editing the UI.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2025 Fleet Hound Contributors.
