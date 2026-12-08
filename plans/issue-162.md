# Revised implementation plan: issue #162, posture scan instead of "newest scan"

Baseline: `main` at a43e13a. The only open PR is #170 (`issue-92-engine-integrity`). It touches no code under `server/` or `web/`, so the only expected rebase conflicts are in `docs/roadmap.md` and `docs/architecture.md`.

## 1. Problem and root cause

Every dashboard figure comes from the project's newest stored scan:

- `service.latest_scans()` (`server/service.py:364`) takes `max(Scan.id)` per project.
- `breakdown()` (`:897`) and `trend()` (`:864`) build counts, categories, policy, top lists and trend from that rule.
- The same rule feeds:
  - `/projects` and `GET/PATCH /projects/{key}`, through `latest_summary` (`api_projects.py:149`);
  - both dashboards (`api_jobs.py:177-198`).
- The documented contract says the same: `docs/api.md:152-154`, `docs/webui.md:10` and the UI text at `web/src/pages/Dashboard.tsx:33`.

So a narrow job becomes the "latest scan" and zeroes the dashboard. That job is a `trivy,osv-scanner` run whose engines failed with `database_missing`, or completed with only dependency coverage.

Facts the design relies on:

- **Each selected engine leaves an import entry, whatever its outcome.** `run_engines` (`engines.py:979-1026`) records an `origin: "engine"` import for every selected engine with its status: `complete`, `partial`, `failed`, or `skipped` with `not_applicable`, `no_packages` or `not_installed`.
- **`Scan.coverage` already holds the evidence for every schema-3 row.** It stores `imports`, `errors`, `parser_coverage`, `container_coverage`, `target` and `repository` (`history.py:41-52`, set in `store_scan` at `service.py:238`). Posture can therefore be backfilled without reading `report_gz`.
- **Pre-schema-3 rows waiting for history have `coverage` NULL.** `history.prepare()` fills it later (`history.py:323-334`, rows with `stream_id IS NULL`).
- **Skipping `incomplete` scans is not enough.** `scan_status()` (`service.py:144`) marks any scan with errors as incomplete, and the good ECC scan was itself `incomplete`.
- **Built-in (`crab`) coverage already has a definition.** `policy.comparable_scopes` (`policy.py:242-279`) decides when `crab` counts as evaluated: no global error, no `crab`-attributed error, no partial or unexpectedly skipped parser, and no compose `parser_not_installed`. It also blocks any producer that appears in `errors[]`.
- **Job branches.** A git job whose ref is a branch or a tag records it as `branch` (`worker.py:362-366`). Path jobs, git jobs with no ref or a commit ref, and `crab scan` uploads without `--branch` record NULL.
- **Locking.** `store_scan()` holds `lock_project` (`service.py:226`). `update_project` (`api_projects.py:160-180`) takes no lock.
- **Schema versions.** `initialize()` refuses to start on a database newer than its release (`db.py:327-329`).

## 2. Rule: the posture scan

`latest_scan` keeps its meaning: the newest stored scan. A new **posture scan** per project drives counts, categories, policy, top lists and trend.

### 2.1 Coverage signature of a scan (pure function, stdlib core)

Add `posture_signature(coverage, files_scanned=None)` to `crab_risk_scan/policy.py`, next to `comparable_scopes`, so the coverage logic lives in one place. It takes a `coverage_subset()`-shaped dict and returns `{"evaluated": [...], "neutral": [...], "files": int|null}`.

**Known producers.** These are `{"crab"} | {engine.producer for engine in engines.REGISTRY.values()}`. Anything else is ignored. This bounds the stored data and the API output to roughly 12 names, and makes spoofed producers harmless.

**Which imports count.** Only imports with `origin == "engine"` take part. `report` and `manifest` imports are left out, both as evidence and as requirements, because CI attaches them only on some builds. Example: `sarif` and `trivy-image` in `tests/fixtures/report-v3.json`.

**Evaluated set.**

- Engine producer `p` is evaluated when all of these hold:
  - the scan has exactly one engine import for `p`;
  - its status is `complete` or `partial`;
  - `p` is not in the blocked set, which is `{error.producer}` over `errors[]`.
- `crab` is evaluated when the `crab` condition of `comparable_scopes` holds for the scan on its own: no global error, `crab` not blocked, and the parser and compose checks pass.
- Refactor that `crab` condition into a shared helper, `crab_evaluated(head)`, and have `comparable_scopes` call it. Do not use `comparable_scopes` itself: it requires the same tool, rule pack and producer version, which is too strict for posture.

**Neutral set.** Engine imports `skipped` with reason `not_applicable` or `no_packages`.

**`files`.** The report's `files_scanned` at insert time. It is NULL when the signature is rebuilt from `coverage` for legacy rows, which do not store it.

### 2.2 Replacement rule

Candidate scan C replaces the current posture scan P when all of these hold:

1. **C is branch-eligible.** If `project.default_branch` is unset, every scan is eligible. If it is set, C's `branch` must equal it or be NULL. NULL is admitted until #138 is done. Tag jobs carry the tag as `branch`, so they are not eligible.
2. **C covers what P evaluated.** For every producer `p` evaluated in P, either:
   - `p` is evaluated in C, or
   - `p` is neutral in C, and C's `files > 0`, and C has the same scope `(target, repository, scan_root)` as P.

   The neutral exception lets a repository drop its Terraform or lock files without freezing posture. It does not let an empty checkout (`files == 0`), a different path job, a different target or a legacy row with unknown `files` wipe posture.
3. **No current posture scan.** If P does not exist (the first eligible scan, or the first one after the baseline), C qualifies whenever it is eligible.

The rule is a superset test, so an equal set qualifies. A genuine full scan can therefore always replace an earlier one. An upload-token scan that claims every known engine `complete` with zero findings becomes posture, as it would today, but only until the next equal scan: the evaluated set can never grow beyond the known producers.

`partial` counts as evaluated (D2).

**ECC check.**

- The narrow job without a cache: `trivy` and `osv` fail, and the other engines are not selected. Its evaluated set is `{crab}`, so it does not replace posture.
- With a cache: `{crab, trivy, osv}`. `bandit`, `opengrep`, `gitleaks`, `checkov` and the rest are missing, so it does not replace posture either.

## 3. Data and migration (schema 3 → 4)

`server/db.py`: raise `SCHEMA_VERSION` (`:12`) to 4 and add an idempotent `migrate_v4()` that follows the pattern of `migrate_v3`. It changes no data and reads no reports.

- `scans.posture_signature` JSON, nullable: the signature from §2.1. It is a few hundred bytes at most.
- `scans.posture` Boolean, nullable. `NULL` means **undecided**, not "eligible forever".
- An index on `(project_id, posture, id)`.
- `projects.posture_baseline_scan_id` Integer, nullable, FK to `scans.id` with `ON DELETE SET NULL` (see §4.4).

Do not run a backfill at startup. Decisions are made by `decide_posture` (§4.2), which runs from `store_scan`, from the scheduler and from an admin CLI command.

## 4. Service changes (`crab_risk_scan/server/service.py`)

### 4.1 Signature at insert

In `store_scan`, set `scan.posture_signature = posture_signature(coverage_subset(report), report.get("files_scanned"))`.

### 4.2 `decide_posture(db, project, limit=None)`

The caller must hold `lock_project`.

1. Load the current posture scan: the newest row with `posture IS TRUE`, at or after the baseline if one is set. Select only `id`, `branch`, `target`, `repository`, `scan_root`, `posture_signature` and `coverage`.
2. Walk the undecided rows (`posture IS NULL`) in id order and decide each one with §2.2.
   - A row whose `posture_signature` is NULL gets its signature from `coverage` (`files` NULL).
   - A row whose `coverage` is also NULL is a pre-schema-3 row that history has not prepared yet. Stop there and leave it and every later row undecided, so the order is kept. History prepares it on a later pass.
3. Commit in chunks (e.g. 500 rows) under the lock, as `history.process_project` does.

Use explicit `Scan.posture.is_(True)` and `Scan.posture.is_(None)` tests everywhere. Do not write `posture is not false`.

### 4.3 Where it runs

- **`store_scan`.** If the project has no undecided row older than the new scan, decide the new scan inline. Otherwise leave it NULL so the pass decides it in order.
- **Retried uploads.** They go through `uploaded_scan` (`service.py:207`), never reach `store_scan` and must not recompute anything.
- **Scheduler.** Extend `history.process_pending`, or add `posture.process_pending` called from `Scheduler.tick` (`scheduler.py:21`) after history, to cover projects that have `posture IS NULL` rows. It decides within the same tick budget. This covers:
  - legacy rows after the upgrade (the real ECC path: the old full scan gets its signature from `coverage`, and the narrow job is then decided `False`);
  - rows written by a schema-3 instance that was still running during the rollout.
- **Admin CLI.** Add `crab-risk-scan admin posture [--project KEY] [--recompute]` (`server/cli.py`, `run_admin`, `server/admin.py`) for deployments that run with `--no-scheduler`. `--recompute` clears the flags and decides again.

### 4.4 Recompute and maintainer escape hatch

- **PATCH `default_branch`.** In `update_project`, when `default_branch` changes, call `lock_project` first. Then set `posture = NULL` for the project's rows at or after the baseline and call `decide_posture(limit=N)`. The scheduler finishes any rest.
- **New endpoint `PUT /projects/{key}/posture` with body `{scan_id}`.**
  - Access: maintainer plus `require_session`, like PATCH. Upload and CI tokens cannot call it.
  - Under the lock: check that the scan belongs to the project, set `projects.posture_baseline_scan_id`, set that scan `posture = TRUE` whatever its branch, clear the flags of later rows, and decide again.
  - This is the way out of a frozen posture: an engine removed from the runner image, or a hostile or wrong upload.
- **`DELETE /projects/{key}/posture`** clears the baseline and recomputes.
- Both endpoints rewrite historical flags, so past trend values change. Document this.

### 4.5 Reads

- **`posture_scans(db, project_ids)`.** For each project:
  1. Take the newest row with `posture IS TRUE`.
  2. If the project has undecided rows newer than that row, use the newest undecided row instead, which is the old behaviour for a short window, and mark the payload `pending`.
  3. If no row qualifies, fall back to `latest_scans`.

  This keeps the read side free of writes. NULL is a short-lived state, because §4.3 guarantees every row is decided. Keep `latest_scans` unchanged.
- **`breakdown()`.** Build counts, categories, policy and the top lists from `posture_scans`.
- **`trend()`.** Apply the same per-day selection to the `before` subquery and the window query: the newest row that is `TRUE`, or `NULL` while undecided.
- **Two-scan summaries.** Call `summaries`/`aggregate` on the union of the latest and posture ids, so a project whose two scans are the same is not counted twice. Keep the query free of `report_gz` and `sbom_gz`: `test_history_and_dashboard_load_only_summary_columns` (`tests/test_server.py:328`) must stay green.
- **`posture_gap(latest, posture, project)`.**
  - It returns `null` when the ids are equal.
  - Otherwise it returns `{reasons: [...], missing_producers: [...]}`. The possible reasons are `branch`, `missing_producers`, `scope`, `pending` and `no_eligible_scan`.
  - `missing_producers` is limited to known producers, so its length is bounded by the registry.
  - It reads only `posture_signature` and the cheap columns.

## 5. API changes (additive only)

- **Project dashboard (`/projects/{key}/dashboard`).**
  - New fields: `posture_scan` (ScanSummary or null), `posture_gap`, and `posture_evaluated: {latest: [...], posture: [...]}`.
  - `latest_scan` keeps its meaning.
  - `counts`, `categories`, `policy`, `trend` and the top lists now describe the posture scan.
- **Organization dashboard.** Each `projects_summary[]` entry gains `posture_scan` and `posture_gap`.
- **Project item (`/projects`, `GET/PATCH /projects/{key}`).** Gains `posture_scan` and `posture_baseline_scan_id`.
- **ScanSummary.** No new field. Unlike the original plan, `evaluated` is not added to every scan list or detail response; it stays in the dashboard payloads.
- **New endpoints.** `PUT` and `DELETE /projects/{key}/posture` (§4.4).
- **Report schema.** `report-v3.schema.json` does not change, and the CLI changes only by the new admin subcommand.

## 6. WebUI (`web/`)

- **`web/src/api/types.ts`.** Add `posture_scan`, `posture_gap`, `posture_evaluated` and `posture_baseline_scan_id`.
- **`web/src/pages/Dashboard.tsx`.**
  - Change the text at `:33` to "Figures cover each project's posture scan."
  - Rows `:85-89` show status, counts and date from `posture_scan`.
  - When the ids differ, show a compact "newer scan #id: <reason>" note that links to `latest_scan`.
- **`web/src/pages/Projects.tsx:108-110`.** The same change.
- **`web/src/pages/ProjectOverview.tsx:16,55-66`.**
  - Use `data.posture_scan ?? latest`.
  - When the ids differ, show a banner: "The latest scan (#id, date) <reason, e.g. did not evaluate X, Y>; figures come from scan #id (date)."
  - Render the producer names as plain text through React escaping.
  - Handle `posture_gap == null` while the ids differ without crashing, with a generic message.
  - Maintainers get a "Use latest scan as posture baseline" action that calls `PUT /posture`.

## 7. Tests (synthetic fixtures only)

### `tests/test_server.py` (`DashboardTests`)

Build each case from `fixture()` with modified `imports`, `errors`, `parser_coverage` and `files_scanned`.

1. **Narrow failed job.** First a full scan with several engine imports `complete` and one path error, so its status is `incomplete`. Then a scan whose only imports are `trivy` and `osv-scanner`, both `failed` with `database_missing`, and no findings. Assert:
   - `latest_scan` is the second scan and `posture_scan` the first;
   - `counts` and `policy` come from the first scan;
   - `posture_gap.missing_producers` is non-empty;
   - the same holds on `/dashboard` `projects_summary` and on `/projects`.
2. **Narrow complete job.** The same two engines `complete`: the scan still does not replace posture.
3. **Superset or equal scan** replaces posture.
4. **Neutral producers.**
   - A later scan with an engine `skipped/not_applicable` and with `no_packages`, `files_scanned > 0` and the same scope replaces posture.
   - The same scan with `files_scanned == 0` does not.
   - The same scan with a different `scan_root` or `target` does not.
5. **Report-origin imports.** A posture scan with `sarif` `imported`, then a scan without it: the second scan replaces posture.
6. **Spoofed producers.** Many invented producers marked `imported`/`complete`, plus a few spoofed `origin: engine` entries with unknown names: they are ignored, and the stored signature and `missing_producers` stay bounded.
7. **`crab` coverage.**
   - A scan whose head has compose `parser_not_installed` does not replace posture.
   - A scan with a producer-less global error does not replace posture.
   - An engine `complete` with an error attributed to it counts as not evaluated.
8. **Branches.** With `default_branch: main`:
   - a `feature` upload does not replace posture;
   - a tag-ref job does not replace posture;
   - a NULL-branch job scan does.
   - PATCH of `default_branch` recomputes the flags, and the trend changes accordingly.
9. **Trend.** On the narrow scan's day the trend keeps the full scan's counts. Also cover one day that mixes an undecided (NULL) row and decided rows.
10. **Legacy and upgrade (the real ECC path).**
    - Rows with `posture` and `posture_signature` NULL but `coverage` set: a full scan, then a narrow scan. After the pass or the next `store_scan`, the full scan is posture.
    - Rows written by an "old instance": insert with `posture` NULL after decided rows, then the pass decides them.
11. **Retried upload.** The same `X-Crab-Upload-Id` does not recompute anything or change any flag.
12. **Job path.** Complete a narrow job through `/jobs/{id}/complete`: posture is unchanged.
13. **Baseline endpoint.**
    - A maintainer `PUT /projects/{key}/posture` moves posture, and later scans are decided relative to it.
    - A viewer or an upload token gets 403.
    - `DELETE` restores the computed chain.
14. **Summary columns.** `test_history_and_dashboard_load_only_summary_columns` (`:328`) stays green.

### `posture_signature` unit tests

Add them in `tests/test_policy.py` or the closest existing policy test module. Cover:

- each status;
- `not_applicable` and `no_packages`;
- report and manifest origins left out;
- blocked producers;
- the `crab` conditions;
- unknown producers.

Also check that `comparable_scopes` behaves exactly as before the `crab_evaluated` refactor, by running the existing tests.

### Migration tests

- Update the schema-version assertions to 4: `tests/test_server.py:319` and `tests/test_history.py:336-337`.
- Extend `MigrationTests` (`tests/test_history.py`, around 314-336). Its downgrade helper must also drop the v4 columns and the index. Add tests for:
  - the chain v2 → v3 → v4;
  - running `migrate_v4` twice (idempotence);
  - a v2 row with `coverage` NULL, which stays undecided until history has prepared it.

### vitest (`web/src/test/render.test.tsx`)

- Dashboard and ProjectOverview render the posture counts, and show the banner or note when the ids differ.
- Ids that differ while `posture_gap` is null do not crash.
- A malicious producer name is rendered as text.
- The baseline action is shown only to maintainers.

## 8. Documentation

All documentation changes are CC-BY-4.0.

- **`docs/api.md:152-154`.**
  - Define the posture scan, the replacement rule, `posture_gap` and its reasons.
  - Change "latest scan" to "posture scan" for counts, policy, top lists and trend.
- **`docs/api.md` Project object (`:59`) and endpoint table.** Add `posture_scan`, `posture_baseline_scan_id` and the `PUT`/`DELETE /projects/{key}/posture` endpoints.
- **`docs/webui.md:10-12`.** Say that the figures come from the posture scan, and describe the banner and the baseline action.
- **`docs/architecture.md`, `## Server` (line 68).** One paragraph on the signature, the flag, the undecided state and the decision points.
- **`docs/roadmap.md`, new subsection "### Upgrading to posture scans" under "## Migration from 0.2" (around lines 100-160).** It says:
  - the schema moves to 4;
  - **stop every older API instance before starting this release**, because an older release refuses to start on a schema-4 database;
  - legacy scans are decided from their stored coverage by the scheduler, or by `crab-risk-scan admin posture` when the scheduler is disabled, and dashboards show the newest scan until then;
  - `counts` can now differ from `latest_scan.counts`;
  - a `default_branch` change or a baseline change rewrites the historical trend;
  - NULL-branch scans count toward the default branch until #138 is done;
  - follow-ups: #138, #140, and per-stream posture.
- **README.** Mention the admin subcommand only if the README already lists the admin commands.

## 9. Verification

```
python -m pip install -e '.[docx,server,dev]'
python -m unittest discover -s tests -v
cd web && npm ci && npm run typecheck && npm test && npm run build
```

Manual check:

1. Start `crab-risk-scan serve` on a temporary database.
2. Upload the full demo report.
3. Upload a copy whose imports are reduced to `trivy`/`osv-scanner` `failed` and whose findings are removed.
4. `GET /projects/demo/dashboard`:
   - `counts` are non-zero;
   - `posture_scan.id` is 1 and `latest_scan.id` is 2;
   - `posture_gap.reasons` contains `missing_producers`.
5. Check the exit status and the JSON of the CLI demo; it is unchanged.
6. Upgrade test:
   - create a database with `main` (schema 3) holding a full scan followed by a narrow scan;
   - start this branch;
   - run one scheduler tick, or `crab-risk-scan admin posture`;
   - the full scan is now posture.
7. Start an older release against the upgraded database and confirm that it refuses with the documented error.

## 10. Remaining risks

- **Frozen posture.** An engine removed from the runner for good means no later scan qualifies. Mitigations: `posture_gap`, the posture date shown in the UI, and the maintainer baseline endpoint.
- **`partial` counts as evaluated.** A badly partial run can replace a complete one. Revisit with #131, #134 and #148.
- **Mixed scopes in one project.** Path jobs with several `scan_root` values, or uploads with several targets, still share one chain. The neutral exception is limited to the same scope and `posture_gap` reports `scope`, but posture per history stream (`history.stream_key`) is a follow-up.
- **NULL-branch scans admitted under `default_branch`.** Local uploads without `--branch` can replace posture, but only when they cover as much. Documented, pending #138.
- **Open PR #170.** An engine that fails its integrity check is recorded as `failed`, so posture is held. That is the intended behaviour. Test 1 covers it through the generic `failed` status. Expect a docs rebase.

## 11. Decisions

| # | Decision | Choice |
|---|---|---|
| D1 | Naming | Keep `latest_scan` and add `posture_scan`; the change is additive. |
| D2 | Evaluated statuses | `complete` and `partial` for engine-origin imports from known producers that have no producer errors, plus the `crab` condition from `policy`. `not_applicable` and `no_packages` are neutral under the `files > 0` and same-scope guard. |
| D3 | Escape hatch | `PUT`/`DELETE /projects/{key}/posture` baseline in the first cut (maintainer, session only). |
| D4 | Compare against | A chain against the previous posture scan, after the baseline. |
| D5 | NULL branch | Included until #138; tag refs are excluded when `default_branch` is set. |
| D6 | Persist or compute | Persist the flag. NULL means undecided, and the scheduler, `store_scan` and the admin CLI guarantee that every row is decided. |
| D7 | Backfill | From `Scan.coverage` in `decide_posture`. No report reads and no startup cost. |

## Critique summary

**Accepted, main flaws in the original plan:**

1. **Upgraded databases.** Treating legacy NULL rows as "no constraint" let the first narrow job after the upgrade become posture, which is exactly the ECC bug again. The `history.prepare` backfill only covers pre-schema-3 rows. Fixed by deciding legacy rows from the stored `coverage`, and by making NULL a short-lived "undecided" state.
2. **Rolling upgrade.** The claim was wrong. An older instance cannot start on a schema-4 database, and the NULL rows it writes were never fixed. Fixed with a scheduler and admin decision pass, plus a roadmap note to stop older instances.
3. **Spoofed producers.** Untrusted, unbounded producer lists could freeze posture permanently, and there was no escape hatch. Fixed by limiting the comparison to engine-origin imports from known producers and by adding a maintainer baseline endpoint.
4. **`not_applicable`.** Counting it as evaluated let an empty or wrong-directory scan wipe posture, and `no_packages` was left out. Both are now neutral, accepted only when `files > 0` and the scope matches.
5. **Report-origin imports.** Imports such as `sarif` and `trivy-image` would freeze posture in normal CI. They are now left out of the comparison.
6. **`crab` coverage and producer errors.** Both were ignored. They now reuse the `policy.comparable_scopes` logic through a shared `crab_evaluated` helper.
7. **PATCH recompute.** It ran without the project lock, and the trend rewrite was not documented. Both are fixed.
8. **Missed call sites and tests.**
   - The `Dashboard.tsx:33` text was missed.
   - The schema-3 assertions (`test_server.py:319`, `test_history.py:336-337`) were missed.
   - The migration downgrade helper and the v2 → v3 → v4 chain had no tests.
   - The new test list adds the spoof, sarif, compose, tag, upgrade, old-instance, retry and gap-null-in-UI cases.
9. **Read cost.** The latest and posture summaries are now deduplicated, and the `evaluated` field is kept out of every ScanSummary.
10. **Doc references.** Corrected to `api.md:152-154`, the Project object at `:59`, and `architecture.md` `## Server`.

**Rejected or narrowed:**

- **Drop the stored signature column (critique 1).** Rejected. Keep it: it is small and bounded, it avoids reading `coverage` for every project on dashboards, and it falls back to `coverage` when NULL.
- **Tag refs not eligible (critique 7).** Kept as the correct behaviour, because a tag is not the default branch. It is now documented and tested, but needs no change to the rule.
- **PR #170 integrity failures freeze posture (critique 15).** Holding posture on a failed engine is the intended outcome, not a flaw. The generic `failed` test covers it, and only a docs rebase is expected.
- **Per-stream posture (critique 14).** Deferred. It is mitigated by the same-scope guard and the `scope` reason in `posture_gap`.
