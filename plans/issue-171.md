# Revised implementation plan for issue #171: coverage signal missing from Server API list views and WebUI

Checked read-only against HEAD `a43e13a`. Open PRs: only #170 (`issue-92-engine-integrity`).

## 0. Current state on main

PR #165 already delivered the detail half of the issue:
- `crab_risk_scan/server/service.py:338-339`: `scan_detail()` returns `parser_coverage` and `container_coverage`, both `{}` when absent.
- `web/src/api/types.ts:140-147,178-179`: `BuiltinScope`, plus `ScanDetail.parser_coverage?` and `container_coverage?`.
- `web/src/pages/ScanDetail.tsx:22-34,70-83`: the Coverage table renders `crab/<scope>` rows.
- Docs: `docs/api.md:85`, `docs/webui.md:14` and `docs/roadmap.md:141`.
- Tests: `tests/test_server.py:274-285,298-299` and `web/src/test/render.test.tsx:60-94`.

One correction to the issue: the parser families are `sql`, `mojo` and `jinja`, and they live in `parser_coverage`. There is no `templates` scope in `container_coverage` (`schemas/report-v3.schema.json:24-41`).

**Still open (the rest of the issue's ask: "a `coverage_complete` flag computed with `summary.coverage_complete` from scan detail and list endpoints"):**
1. `summary()` (`service.py:320-325`) carries no coverage signal. `scan_status()` (`:144-147`) returns `incomplete` only when there are errors. Every list and summary surface therefore shows a scan that skipped SQL, Mojo, Jinja or Compose as plain `passed` or `failed`. These surfaces are:
   - project scans: `api_projects.py:314`
   - projects overview: `:128`
   - latest scan: `:151`
   - upload response: `:288`
   - job `recent_scans`: `api_jobs.py:199`
   - compare: `api_scans.py:143`
   - dashboard `breakdown()`: `service.py:903`
2. The WebUI only shows `StatusBadge status={scan.status}` in these places: `components/scans.tsx:74` (`ScanTable`, which also covers ScanHistory and the ProjectOverview recent list), `Dashboard.tsx:85`, `Projects.tsx:108`, `ProjectOverview.tsx:33` and `:59`, `Compare.tsx:17`, and the `ScanDetail.tsx:205` header. When there are no errors, ScanDetail gives no overall notice.
3. Docs: ScanSummary (`docs/api.md:83`), `docs/webui.md`, `docs/coverage.md:32-37` and `docs/roadmap.md`.

## 1. Root cause

The CLI and the renderers use `reports/summary.py:348-350` `coverage_complete(report)`, which checks three things: errors, import gaps (`coverage_gap`) and built-in gaps (`builtin_gaps`). The server never calls it. Its only coverage-derived value is `status`, which looks at errors only.

## 2. Decisions

**D1. A separate flag, not a new `status` value.** Add `coverage_complete: bool | null` to ScanSummary and leave `status` unchanged.
- `status` mirrors the CLI exit. In `auto` mode a skipped parser exits 0 or 1.
- `breakdown()` does `policy[item["status"]] += 1` (`service.py:905-907`).
- The TS `status` type is a closed union (`types.ts:71`).

**D2. Source of the flag.** Compute it with `coverage_complete()` from the stored `Scan.coverage` subset (`history.coverage_subset`, `history.py:41-53`).
- The subset keeps every key the function reads:
  - error entries, as projected dicts; a dict projected to `{}` still counts, because the list is non-empty;
  - the full `imports`;
  - both coverage maps.
- This needs no DB column, no `SCHEMA_VERSION` bump (it stays 3, `db.py:12`) and no migration. A column would need schema 4, and older servers refuse newer schemas (`db.py:326-328`), which breaks rolling upgrades.
- Import it **inside the function** (`from ..reports.summary import coverage_complete`), the same way `api_scans.py:160` does. A module-level import would run `reports/__init__.py:5`, which loads every renderer into each server process. Everything involved is standard library, so the stdlib-core rule holds either way.
- Do not create a leaf module unless a reviewer asks for one.

**D3. Rows where `Scan.coverage` is NULL** ("pending" scans: legacy data, **or uploads stored by an older API instance during a rolling upgrade**, `history.py:10-12`; `prepare()` fills them later at `history.py:323-328`).
- List and summary endpoints return `coverage_complete: null` (unknown). Never unpack `report_gz` on list paths.
- `scan_detail()` computes the flag from the report it has already unpacked (`service.py:333`), so detail always returns a boolean.
- Document that list and detail can disagree for pending rows. This includes a retried upload (the 200 path, `api_projects.py:281-289`) that returns a row stored by an older instance.

**D4. Which gaps count.** Exactly `summary.coverage_complete`, so the server agrees with the Markdown, HTML, DOCX and `ci` outputs. That covers:
- errors;
- import gaps: `not_installed`, Checkov `frameworks: []`, and partial frameworks;
- built-in gaps.

This is broader than the issue's built-in scopes and will turn many existing `auto` scans `false`. That is intentional, and it must be stated in both `docs/api.md` and the roadmap note. PR #170 adds the skip reason `not_in_manifest`, which also yields `false`. Mention it once #170 lands, or word the docs generically ("any skipped or partial input").

**D5. Dashboard count: deferred (out of scope).** The issue asks for detail and list only. The per-project marker on the dashboard table covers what the UI needs. A `coverage_incomplete` count can follow later.

**D6. History semantics stay errors-only.** `Head.complete` (`history.py:124-126`), the resolved/unverified rules (`api.md:101-102`) and `policy.comparable_scopes` (`policy.py:254-255`) are not changed. The docs must say that `coverage_complete: false` does not affect resolved/unverified history.

## 3. Code changes

### Server: `crab_risk_scan/server/service.py`

1. `summaries(db, scans, keys, day=None)` (`:314-317`):
   - Load coverage in a batch: `for batch in chunks(ids): db.execute(select(Scan.id, Scan.coverage).where(Scan.id.in_(batch)))`. Use the existing `chunks` helper; `Scan.coverage` is deferred (`db.py:125`), so this avoids an N+1 query.
   - Build `{id: coverage_complete(cov) if cov is not None else None}` with a function-local import.
   - Pass the value to `summary()`.
2. `summary(scan, key, totals, complete=None)` (`:320-325`): add `"coverage_complete": complete`.
3. `scan_detail()` (`:332-346`): set `detail["coverage_complete"] = coverage_complete(report)` from the unpacked report. Note: `scan_detail` → `scan_summary` → `summaries` already runs the batched select for one id. That costs one extra small query and is acceptable. Optionally pass a flag to skip it.
4. `scan_status()`: no code change. Add a docstring saying it mirrors the CLI exit (errors only) and that `coverage_complete` is the broader signal.
5. No defensive key guards in `coverage_complete`. Its only hard key access is `report["imports"]` (`summary.py:349`), and both the subset and the full report always have it. (The original step that guarded `tool` and `policy` was a no-op and is dropped.)

All callers (upload response, lists, latest scan, compare, job recent scans, dashboard `latest`) gain the field through `summaries()`. The change is additive JSON. There is no Pydantic `response_model` that would strip it.

### WebUI: `web/src`

1. `api/types.ts:65` `ScanSummary`: add `coverage_complete?: boolean | null`. It is optional so the UI still works against older servers.
2. `components/scans.tsx`: add `CoverageMarker({ scan })`.
   - Render it only when `scan.coverage_complete === false && scan.status !== "incomplete"`. Scans with errors already show `incomplete`, so this avoids a double signal.
   - Render nothing for `true`, `null` or `undefined`.
   - Use a dedicated `<span className="badge badge-partial" title="Coverage incomplete: some inputs or built-in checks did not evaluate all applicable files">coverage incomplete</span>`. Reuse `.badge-partial` (`styles.css:645`) directly. Do **not** use `StatusBadge status="partial"`: that component prints its status string (`ui.tsx:61-63`), so it would show "partial" as if it were a scan status.
   - Keep the text and `title` fixed. Do not interpolate reasons or producer strings.
3. Place the marker next to each scan-status badge:
   - `scans.tsx:74` (`ScanTable`, which also covers `ScanHistory.tsx:53` and the ProjectOverview recent list at `:95`)
   - `Dashboard.tsx:85`
   - `Projects.tsx:108`
   - `ProjectOverview.tsx:33` and `:59`
   - `Compare.tsx:17`, for base and head
   - `ScanDetail.tsx:205` header
4. `pages/ScanDetail.tsx` Coverage section: when `coverage_complete === false` and `status !== "incomplete"`, render `<p className="muted">Coverage is incomplete: some inputs or built-in checks did not evaluate all applicable files.</p>`. Leave `builtinRows` and `NOTHING_TO_SCAN` unchanged; they only control table rows, not the flag.
5. No new CSS unless `.badge-partial` turns out to need a size tweak.

## 4. Tests

### unittest: `tests/test_server.py`

Use synthetic fixtures via `fixture()` and `self.upload`.

- **Parity test.** For each case below, assert `coverage_complete(coverage_subset(r)) == coverage_complete(r)`, and assert the expected value:
  - errors only;
  - an error whose keys are all outside `COVERAGE_ERROR_KEYS` (projected to `{}`, must still count);
  - an import with `not_installed`;
  - Checkov with `frameworks: []`;
  - `parser_coverage.sql` with `partial`;
  - `container_coverage.compose` skipped with `parser_not_installed`;
  - `image-config` with `no_image_archive` only (expect `True`);
  - all scopes `not_applicable` (expect `True`).

  This guards against drift between the subset and the function.
- `test_summary_flags_skipped_parser_family`: `parser_coverage.sql` skipped with `["parser_not_installed"]`, no errors. Expect `coverage_complete is False` and `status` in `passed`/`failed` on:
  - the upload response;
  - `GET /projects/demo/scans` items;
  - the latest scan on `/projects` and on the project route;
  - `GET /scans/{id}`.
- `test_summary_flags_skipped_compose`: Compose skipped with `parser_not_installed`. Expect `False`.
- `test_summary_complete_when_nothing_applicable`: all scopes not applicable, imports complete. Expect `True`.
- `test_errors_keep_incomplete_status`: a report with errors gives `status == "incomplete"` and `coverage_complete is False`.
- `test_coverage_unknown_for_pending_rows`:
  - Set `Scan.coverage = None` **and** `stream_id = None` in the DB, so the row matches a real pending row.
  - Make sure history processing does not refill it before the assertions; assert straight after the commit, before any route that triggers `prepare`. Check which routes call `prepare` while implementing.
  - Expect list `coverage_complete is None` and detail to return a boolean.
- Compare (`/scans/{id}/compare`): both summaries carry the key.
- Job detail `recent_scans` (`api_jobs.py:199`): the items carry the key.
- Extend `test_history_and_dashboard_load_only_summary_columns` (`:328-343`; it already captures `before_cursor_execute`):
  - keep the assertion that `report_gz` and `sbom_gz` are never selected;
  - add an assertion that the statements selecting `coverage` stay batched: at most one per 500-id chunk per route, i.e. one for a small fixture.

### vitest: `web/src/test/render.test.tsx`, or a new `scans.test.tsx`

- `CoverageMarker` / `ScanTable`:
  - the marker shows for `coverage_complete: false` with status `passed`;
  - no marker for `true`, `null` or a missing field;
  - no marker when `status === "incomplete"`.
- ScanDetail shows the Coverage notice when `coverage_complete === false` and `errors` is empty, and the header shows the marker.
- `Compare` and the `ProjectOverview` badges render the marker.
- Keep the existing builtin-row tests.

## 5. Docs

- `docs/api.md:83` ScanSummary: add `coverage_complete`. Suggested text:
  > "`true` when the report has no errors, no import coverage gap (a skipped or partial engine, or a Checkov summary without frameworks) and no built-in scope (`parser_coverage`, or Compose skipped without a parser) that skipped or partially evaluated applicable files. This is the same rule as the Markdown and HTML reports. It is `null` while a scan is pending history processing (legacy rows, or uploads stored by an older API instance during a rolling upgrade). ScanDetail always returns a boolean. It does not affect resolved or unverified history."

  Keep the existing sentence "`status` is `incomplete` when the report has errors" unchanged.
- `docs/webui.md:12-16`: scan lists, Projects, Dashboard, the project overview and Compare mark scans with incomplete coverage. The scan detail page shows a notice.
- `docs/coverage.md:32-37`: extend "the server's scan page lists the family under Coverage" to say that the scan lists and dashboard also mark the scan with incomplete coverage.
- `docs/roadmap.md` near `:141`: extend the existing sentence "The server scan detail API adds `container_coverage`…" instead of repeating it.
  - ScanSummary gains the additive `coverage_complete`, with no schema, DB or CLI change.
  - Many existing `auto` scans with skipped engines will now show as incomplete coverage.
  - Restate that reports carrying `parser_coverage` or `container_coverage` need an upgraded server first: older servers' closed report schema returns 422, and this cannot be fixed server-side.
  - This is the only file that PR #170 also edits, so rebase and merge that hunk carefully.
- No change to the report schema or the CLI.

## 6. Verification

```
python -m pip install -e '.[docx,server,dev]'
python -m unittest discover -s tests -v
cd web && npm ci && npm run typecheck && npm test && npm run build
```

Manual check:
1. The `dev` extra includes Jinja2 and PyYAML (`pyproject.toml:78`), so build a separate venv with only `.[server]`. That leaves `jinja`, `compose` and `pinch` missing.
2. Run the AGENTS.md demo there: `crab-risk-scan scan examples/demo --engines none --output-dir out`.
3. Check the exit status (expect 0 or 1, not 2).
4. Check that `out/*.json` has the expected `parser_coverage` and `container_coverage` entries `skipped`. If the demo has no applicable SQL, Jinja or Compose files, add a synthetic file in a temp copy.
5. Upload the report to a local server.
6. `GET /projects/<key>/scans` should show `coverage_complete: false` and an unchanged `status`.
7. In the WebUI, the list shows the marker and the detail page shows the notice and the header marker.

PR #170 changes no server code and does not touch `docs/api.md`. Expect a conflict only in `docs/roadmap.md`.

## 7. Risks

- **More scans read as incomplete** (D4). This is deliberate parity with the reports. Explain it in api.md and the roadmap.
- **List cost.** `Scan.coverage` holds the full `imports`, including Checkov framework rows. It is now loaded on:
  - `/projects`;
  - `/dashboard` (unpaged per visible project);
  - project scans (up to `page_size` 500);
  - job recent scans;
  - single-project latest-scan routes, at one extra query each.

  Accepted cost: one batched select per 500-id chunk, and never `report_gz`. The real I/O fix is a precomputed column, which needs schema 4. Defer it until it proves needed, and note it as a follow-up in the roadmap if desired.
- **Subset drift.** The parity test guards it. Also add a comment in `coverage_subset` pointing to `summary.coverage_complete`.
- **Version skew.** The TS field is optional and the JSON change is additive, so older and newer UI/server pairs both work.
- **Security.** There is no new untrusted-input path: `Scan.coverage` is server-written from a schema-validated report, and the marker text is fixed and rendered as React text.

## 8. Remaining decision to confirm

- Confirm the D4 breadth (all gaps, parity with reports). If only built-in scopes are wanted, rename the field to `builtin_coverage_complete` to avoid implying parity with the reports.

## Critique summary

**Accepted**
- **Import style.** A module-level `from ..reports.summary import` loads the whole reports package through `reports/__init__.py:5`. Switched to a function-local import.
- **PR #170 conflict claim was wrong.** It touches neither `service.py` nor `docs/api.md`; only `docs/roadmap.md` overlaps. Its `not_in_manifest` skip reason also affects the flag.
- **Manual check could not run as written.** The `dev` extra includes Jinja2 and PyYAML. Now uses a `.[server]`-only venv, the real demo command and an exit-status check.
- **D3 cause too narrow.** NULL coverage also comes from rolling-upgrade uploads, not only pre-v3 scans. This affects the docs text and the retried-upload 200 path.
- **Step 3.5 was a no-op guard.** Dropped.
- **Missed UI spots.** `Compare.tsx:17`, both `ProjectOverview` badges (`:33`, `:59`) and the `ScanDetail` header. Coverage of `ScanHistory` through `ScanTable` is now stated.
- **Double signal.** The marker could repeat `status === "incomplete"`; it is now suppressed in that case.
- **`StatusBadge status="partial"` would show the word "partial".** Replaced with a dedicated component that reuses `.badge-partial`.
- **Missed docs.** `docs/coverage.md` was missing. The plan now also states that history semantics stay errors-only.
- **Testing.**
  - The query-count test now extends the existing `test_history_and_dashboard_load_only_summary_columns`.
  - Added the parity test cases, the compare and job tests, and the errors case.
  - The pending-row test now also sets `stream_id` NULL.
  - Added vitest cases for Compare and ProjectOverview.
- **D5 (dashboard count) dropped as scope creep.**

**Rejected or softened**
- **Leaf-module refactor of `coverage_complete`.** Not needed; a function-local import solves the import cost.
- **Precomputed boolean inside the JSON.** It does not reduce I/O, so it adds no value over computing the flag at read time. The column alternative stays deferred because it needs a schema bump.

Key files:
- /home/user/crab-risk-scan/crab_risk_scan/server/service.py
- /home/user/crab-risk-scan/crab_risk_scan/server/history.py
- /home/user/crab-risk-scan/crab_risk_scan/reports/summary.py
- /home/user/crab-risk-scan/web/src/api/types.ts
- /home/user/crab-risk-scan/web/src/components/scans.tsx
- /home/user/crab-risk-scan/web/src/pages/ScanDetail.tsx
- /home/user/crab-risk-scan/web/src/pages/Dashboard.tsx
- /home/user/crab-risk-scan/web/src/pages/Projects.tsx
- /home/user/crab-risk-scan/web/src/pages/ProjectOverview.tsx
- /home/user/crab-risk-scan/web/src/pages/Compare.tsx
- /home/user/crab-risk-scan/tests/test_server.py
- /home/user/crab-risk-scan/web/src/test/render.test.tsx
- /home/user/crab-risk-scan/docs/api.md
- /home/user/crab-risk-scan/docs/webui.md
- /home/user/crab-risk-scan/docs/coverage.md
- /home/user/crab-risk-scan/docs/roadmap.md