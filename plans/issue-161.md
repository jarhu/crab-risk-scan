# Final implementation plan: issue #161. Secrets findings cannot be triaged without `CRAB_CREDENTIAL_KEY`, and the server, worker and CI docs do not say so

Baseline: `main` at 339114c. This is a read-only plan: I did not edit, commit or push anything. I re-checked the critique's key claims against the code: `overlay_finding`, `suppressed_clause`, the `action.yml` and Azure branches, Checkov file-level secrets, `reporting.py:193`, `FindingDetail.tsx`, the `test_delivery.py` regex and the `summary.build` consumers.

## 1. Root cause

The behaviour works as designed. The problem is that nobody can see the requirement or tell when it applies.

- **Key parsing.** `evidence.assign_fingerprints` (`crab_risk_scan/evidence.py:324-325`) reads `CRAB_CREDENTIAL_KEY` from the environment of the process doing the fingerprinting. It accepts exactly 64 hex characters. If the key is missing, empty or malformed, it silently uses `None`.
- **Which findings are affected.** `credential()` (`evidence.py:306-308`) covers every `secrets` finding plus Bandit B105, B106 and B107. These findings get `credential_identity = "hmac-sha256-v1"` only when three things are true (`evidence.py:337-343`):
  - a valid key is set,
  - the finding has a line range,
  - the source at that range is readable.
- **Effect of no identity.** `exception_eligible()` (`evidence.py:311-312`) is then false. That has these effects:
  - `policy.py:524`: embedded and CLI `--exceptions` never match.
  - `policy.py:279` (`stable_ids`): the finding is never "unchanged". Compare (`api_scans.py:139-152`) and CLI `--new-since` list it as both `new` and `unverified`.
  - `server/service.py:435-437` (`overlay_finding`): drops any `exception` and forces `suppressed = False`.
  - `service.py:251`, `db.py:146`: the result is stored as `Finding.credential_match`.
  - `service.py:272-274` (`suppressed_clause`): filters on `credential_match` in SQL.
  - `history.py:138` uses it as well.
- **Who needs the key.** Every process that fingerprints:
  - CLI `scan` and `ci`;
  - saved-report imports (`reporting.py:193`, for example Gitleaks; built-in checks at `:79`);
  - the worker's `scan` subprocess, which inherits the worker's whole environment (`worker.py:444-447`).

  The API server never computes the HMAC. `engines.isolated_env` (`engines.py:347-351`) keeps the key away from external engines.
- **Some findings can never be eligible, with or without the key.** Checkov file-level secrets have no line range (`adapters.py:282-288`), and SARIF imports tagged as secrets (`adapters.py:770`) may lack one too.
- **Where the variable is documented today.** Only `docs/coverage.md:126` and `docs/roadmap.md:126` name it. `README.md:70` and `docs/architecture.md:58` say "a project-specific key" without naming it. It is absent from:
  - `docs/server.md`, `docs/ci.md`, `docs/api.md`, `docs/webui.md`, `docs/integrations.md`;
  - `worker --help`;
  - `compose.yaml`.
- **The packaged CI wrappers do not forward the key.**
  - `integrations/github-actions/action.yml:222-229` and `integrations/azure-devops/crab-scan.yml:141-146` add `-e CRAB_TOKEN` only in the connected-mode branch.
  - Offline scans with `--exceptions` or `--new-since` need the key too.
  - So documenting the variable alone is false advice for these two wrappers.
- **One key per worker, not per project.** Any worker token can claim any project's job (`docs/api.md:132`). A worker therefore applies one key to every project it serves.

## 2. Scope

- **A.** Document the variable for the server/worker, CI, saved-report imports, `worker --help` and compose.
- **B.** Forward the key in the GitHub Action and the Azure template, with tests.
- **C.** Add a per-finding `exception_eligible` flag to the API and WebUI.
- **D.** Derive a report sentence and print a stderr notice when credential findings have no identity.

**Out of scope (roadmap follow-ups):**
- per-project worker keys;
- an `eligible=` filter on findings;
- `exception_eligible` on the project-level finding-history API (`api_projects.py:325`, `:344`);
- a badge in the WebUI findings list;
- rejecting exceptions for ineligible findings with a 422 (that belongs to #104).

## 3. Changes

### A. Documentation and help

| File | Change |
|---|---|
| `docs/server.md` Configuration table (`:56-74`) | New row: `CRAB_CREDENTIAL_KEY`, 64 hex characters, worker and scan environment only. Default: unset, so credential findings cannot be excepted or matched across scans. |
| `docs/server.md` Workers | Add one paragraph **after the network-policy paragraph**, not after the command block at `:126-127`, which #186 rewrites. It says:<ul><li>Set the key on every worker.</li><li>It reaches only the CRAB scan subprocess, never engines.</li><li>All workers of a deployment must share the key.</li><li>A worker applies its one key to all projects. Per-project keys need separate deployments.</li><li>Rotating the key changes every credential fingerprint and requires new reviews.</li></ul> |
| `docs/server.md` Triage (`:153-161`) | Credential findings without `credential_identity` show `exception_eligible: false`, stay open and are not suppressed by any exception. Causes: no valid key at scan time, no line range, or unreadable source. Link `coverage.md` and `roadmap.md#upgrading-stored-scans-and-exceptions`. Do not say what happens to a PUT of such an exception; #104 decides that. |
| `docs/ci.md` Usage and platform examples | Set `CRAB_CREDENTIAL_KEY` from the CI secret store and add it to the GitHub, GitLab and Azure examples the same way `CRAB_TOKEN` is handled. State that the packaged GitHub Action and Azure template forward it (see B). Do not claim anything about Jenkins (see Risks). |
| `docs/integrations.md` "Saved-report imports" (`:159`) and "Policy, exceptions and gates" (`:202-207`) | Imports fingerprint too: the key must be set when importing Gitleaks or other secret reports, and when using `--exceptions` or `--new-since` on credential findings. |
| `server/cli.py:121` (worker subparser registration) | Add `description=` and `epilog=` only: "Set CRAB_CREDENTIAL_KEY (64 hex characters) in the worker environment so credential findings can be triaged." **Do not edit `worker.py` `add_arguments`**, because #186 and #159/#160 touch `worker.py`. |
| `compose.yaml` | Worker `environment`: add `CRAB_CREDENTIAL_KEY: ${CRAB_CREDENTIAL_KEY:-}`. An empty value means unset, which is fine. Add a header comment near the `CRAB_WORKER_TOKEN` instructions (`:6-8`) on how to generate the key, for example `python -c "import secrets;print(secrets.token_hex(32))"`. Expect a conflict with #186 in the neighbouring lines. |
| `README.md:70`, `docs/architecture.md:58` | Name the variable and link `coverage.md`. |
| `docs/api.md` (finding item, about `:87`) | Document `exception_eligible` (see C). |
| `docs/webui.md` (about `:15`) | Mention the "cannot be excepted" notice in the finding detail drawer. |
| `docs/roadmap.md` | Separate bullet: additive API field, derived report sentence, stderr notice; no schema or DB change; no migration. Follow-ups: per-project worker keys, history API flag, Jenkins verification. |

### B. CI wrapper forwarding

- **`integrations/github-actions/action.yml`:**
  - Add an optional input `credential-key`. Document it as "pass from secrets", like the token input.
  - Map it in `env:` as `CRAB_CREDENTIAL_KEY: ${{ inputs.credential-key }}`, near `:112`.
  - Add `[ -n "${CRAB_CREDENTIAL_KEY:-}" ] && docker_args+=(-e CRAB_CREDENTIAL_KEY)` **before or outside** the `if [ -n "$INPUT_SERVER_URL" ]` branch, so offline scans get it too.
  - Never write the value to the log.
- **`integrations/azure-devops/crab-scan.yml`:**
  - Add a matching optional parameter or secret variable.
  - Neutralise an unexpanded `$(...)` macro as `:99` does for `CRAB_TOKEN`, and export the result.
  - Add `-e CRAB_CREDENTIAL_KEY` outside the connected-mode branch, only when the value is non-empty.
- **`tests/test_delivery.py`:**
  - Extend the env-name regex at `:177` (`INPUT_\w+|CRAB_TOKEN`) to include `CRAB_CREDENTIAL_KEY`.
  - Add tests, for both wrappers, in offline and connected mode:
    - `-e CRAB_CREDENTIAL_KEY` reaches the `docker run` arguments when the key is set;
    - it is absent when the key is unset;
    - for Azure, it is absent when the value is an unexpanded macro.
  - Follow the existing runs at `:309`, `:333` and `:377`.
- **GitLab:** an `image:` job inherits CI/CD variables, so docs are enough.
- **Jenkins:** not verified (see Risks).

### C. API and WebUI eligibility flag

- **`server/service.py` `finding_item` (`:446`):** add `item["exception_eligible"] = exception_eligible(finding)`. The import is already at `:19`.
  - This one change covers `GET /scans/{id}/findings` (`api_scans.py:123`) and all compare lists (`api_scans.py:149-152`).
  - The value is derived from stored JSON, so there is no new column and no migration.
- **Stale exception rows.** `overlay_finding` removes `exception` for ineligible findings, so the drawer never sees a stored row and cannot show a Remove button.
  - **Decision: do not add a `stored_exception` field.**
  - The notice links to the project Exceptions page (`web/src/pages/Exceptions.tsx`), where stored rows can be reviewed and removed.
  - This keeps the API change to one boolean.
- **`web/src/api/types.ts` `Finding` (`:204-238`):** add `exception_eligible?: boolean`. It is optional so the WebUI tolerates older servers.
- **`web/src/components/FindingDetail.tsx` (`:259-264`):**
  - When `finding.exception_eligible === false`, render a notice instead of the `TriageForm` section.
  - Notice text: "This credential finding has no credential identity (no valid CRAB_CREDENTIAL_KEY when it was scanned, no line range, or unreadable source), so exceptions cannot suppress it and comparisons cannot match it. Any stored exception for this fingerprint can be managed on the Exceptions page."
  - Do not promise that a rescan fixes it, because file-level secrets can never become eligible.
- **Do not touch `web/src/components/scans.tsx`** (no list badge). Open PR #185 edits that file.

### D. Report sentence and stderr notice (no report schema change)

`crab_risk_scan/schemas/report-v3.schema.json` uses `additionalProperties: false`. A new report field would make older servers reject uploads, so the value is derived at render time.

- **`reports/summary.py`:**
  - Add a helper: `credential_without_identity(report) = sum(1 for f in report["findings"] if credential(f) and f.get("credential_identity") != "hmac-sha256-v1")`.
  - Expose it inside `policy_summary` / the `build()` model (`:520+`).
  - Only the markdown, HTML and DOCX renderers consume `build()`. CSV, VEX and codequality use other helpers, so no fixed-shape JSON output is affected. Add an assertion test anyway (see Tests).
- **Sentence**, shown only when the count is above 0, with counts only and no paths or source text: "N credential findings have no credential identity (no valid CRAB_CREDENTIAL_KEY at scan time, no line range, or unreadable source); exceptions cannot suppress them and comparisons cannot match them."
  - **Markdown:** `reports/markdown.py` `policy_lines` (`:59-70`), in both technical and executive output.
  - **DOCX:** the policy table in `reports/docx_report.py` (about `:183`).
  - **HTML:** rendered client-side from the embedded `data.policy`. The model is built at `html.py:521-555`; the JS renders at about `:160` and `:353`.
    - Add the value to the embedded policy payload and render it in the JS.
    - **Coordinate with #188**, which restricts the executive HTML embedded fields. Rebase on #188 if it merges first, and add the new key to its allowlist, otherwise the executive HTML drops it silently.
  - The sentence also appears in `crab-risk-scan report` output and in server report downloads (`api_scans.py:157-166`, via `apply_exceptions`). That is intended and gets tested.
- **Key-status helper:** add `evidence.credential_key_status() -> "valid" | "missing" | "malformed"`. Reuse it in `assign_fingerprints` so the parsing logic lives in one place. Empty counts as missing.
- **stderr notice**, from `__main__.run_scan` (after `:48`) and the `ci` path through `_warn` (`runner.py:537`):
  - Print it only when the report has credential findings without identity **and** the key status is `missing` or `malformed`.
  - Missing: "N credential findings have no credential identity: CRAB_CREDENTIAL_KEY is not set."
  - Malformed: "... CRAB_CREDENTIAL_KEY is set but is not 64 hex characters."
  - **Never echo any part of the value, its length or its prefix.** `_warn` output becomes public CI annotations.
  - stdout, the JSON and the exit status are unchanged.
  - When the key is valid but findings still lack identity (no line range or unreadable source), the report sentence is enough; no stderr line.
- **Import path:** the CLI command that runs `reporting.py:193` imports gets the same stderr notice, through the same helper.
- **Worker startup line:** `Worker.log` (`worker.py:189`) prints "worker <name>: CRAB_CREDENTIAL_KEY not set or malformed; credential findings will not be exception-eligible".
  - It is one small hunk in `worker.py`, placed away from the heartbeat and cancel code and from `add_arguments`.
  - If #159 or #160 conflict there, drop it; it is optional.

## 4. Compatibility

- **Report schema v3:** unchanged.
- **DB:** unchanged.
- **API:** one additive response field.
- **CLI:** no flag changes; new stderr lines only; stdout and exit codes unchanged.
- **WebUI:** the field is optional, so older servers still work.
- **CI wrappers:** a new optional input or parameter; existing pipelines behave the same.
- **Roadmap:** the note in `docs/roadmap.md` documents the additions. No migration is needed.
- **Core:** uses only the standard library.

## 5. Tests (synthetic fixtures only; fake keys such as `"11"*32`)

- **`tests/test_server.py`** (near `test_old_report_credentials_ignore_cross_scan_exceptions`, about `:470`):
  - A secret without identity returns `exception_eligible: False` in `/findings` and in compare `new`/`unverified`.
  - A keyed secret and a non-credential finding return `True`.
  - A server report download (`api_scans.py:157-166`) contains the sentence with the correct count.
- **`tests/test_architecture.py`** (`:138-160`, which already patches the key):
  - `credential_key_status()` returns the right value for unset, empty, malformed (`"zz"*32`, 63 characters) and valid keys.
  - `assign_fingerprints` behaviour is unchanged.
  - A Checkov-style file-level secret (no line range) is never eligible, even with a valid key.
- **Imports:** an imported synthetic Gitleaks report is eligible with the key, and not eligible without it, with the stderr notice.
- **`tests/test_reports.py` / `tests/test_renderers.py`:**
  - Markdown (technical and executive), HTML (technical and executive) and DOCX show the sentence with the correct count when identities are missing.
  - The sentence is absent when every credential finding is keyed or there are none.
  - The output contains no flagged-line content.
  - The `report` subcommand on saved JSON shows the sentence.
  - CSV, VEX and codequality output is unchanged.
- **CLI `scan`** (`tests/test_scan.py` or `tests/test_pipeline.py`) and **`ci`** (`tests/test_runner.py`):
  - The notice appears for a missing key and for a malformed key, with distinct wording.
  - It is absent with a valid key.
  - Exit status and stdout JSON are unchanged.
  - With a malformed key containing a recognisable marker, the marker never appears in stderr or the report.
- **`tests/test_delivery.py`:** wrapper forwarding as described in 3B.
- **`tests/test_worker.py` (or a CLI test):** `worker --help` mentions `CRAB_CREDENTIAL_KEY`. If implemented, the startup notice appears without the value.
- **vitest `web/src/test/findingDetail.test.tsx`:**
  - With `exception_eligible: false`, the notice and the Exceptions-page link render, and no triage form appears, even for a maintainer.
  - With `true` or the field absent, the form renders as before.
- **No docs test.** No pattern exists for `docs/*.md`, and adding one is optional.

## 6. Verification

```sh
python -m pip install -e '.[docx,server,dev]'
python -m unittest discover -s tests -v
(cd web && npm ci && npm run typecheck && npm test && npm run build)
# Demo (path per README quick start), from outside the target checkout:
env -u CRAB_CREDENTIAL_KEY crab-risk-scan scan <demo-dir> --output "$TMP/no-key.json"; echo $?   # notice on stderr, same exit
CRAB_CREDENTIAL_KEY=zzMARKER crab-risk-scan scan <demo-dir> --output "$TMP/bad.json" 2>"$TMP/err"; grep -c MARKER "$TMP/err"  # expect 0
CRAB_CREDENTIAL_KEY=$(python -c 'print("11"*32)') crab-risk-scan scan <demo-dir> --output "$TMP/key.json"; echo $?
python -c 'import json,sys;r=json.load(open(sys.argv[1]));print(sum("credential_identity" in f for f in r["findings"]))' "$TMP/key.json"
crab-risk-scan report "$TMP/no-key.json" --output "$TMP/no-key.md"   # sentence present
crab-risk-scan worker --help | grep CRAB_CREDENTIAL_KEY
```

As AGENTS.md requires, inspect both the JSON and the exit status.

## 7. Risks

- **Open PR conflicts:**
  - **#186:** rewrites `docs/server.md:120-131`. The Workers paragraph goes after the network-policy paragraph. #186 also edits `worker.py` `add_arguments`, the `compose.yaml` worker block and `tests/test_delivery.py`/`tests/test_worker.py`, so expect hunk conflicts in compose and the delivery tests. The help text lives in `server/cli.py` to avoid `worker.py`.
  - **#188:** changes the executive HTML payload. The new policy key must survive its filter.
  - **#185:** touches `service.py` (`:224`, `:257`, `:388+`, not `:432-450`), plus `types.ts`, `docs/api.md`, `docs/server.md`, `docs/webui.md`, `tests/test_server.py` and `scans.tsx`. That is why there is no list badge.
  - **#182 and #184:** touch `reports/summary.py` and `runner.py`.
- **#104 (open):** do not write text that says what an exception PUT does for an ineligible finding. `suppressed_clause` already excludes such findings from the SQL suppressed counts; #104 is about another path.
- **Wrong attribution:** reports only know the identity is missing; only stderr knows the key status. UI and report text list all three causes and never promise that a rescan fixes the finding.
- **Key leakage:** no value, length or prefix in diagnostics, reports, help examples, CI logs or test output. The `docker run -e NAME` form, without a value, keeps it out of the logged command line.
- **Jenkins:** not verified whether `docker.image().inside` (`Jenkinsfile:97`) passes pipeline environment variables into the container. The docs make no claim about it, and a roadmap follow-up covers it.

## 8. Decisions

1. Report value derived at render time, with no schema field.
2. The API field is named `exception_eligible`.
3. The sentence appears in both technical and executive templates.
4. The CI wrappers are fixed here, with an input/parameter, offline+connected forwarding and tests.
5. Per-project worker keys and the history-API flag are documented follow-ups.
6. The worker startup notice is included, and dropped if it conflicts.
7. No list badge and no `stored_exception` field; cleanup goes through the Exceptions page.

## 9. Overlap with the parallel plans (#160, #159)

- **Shared by all three:** `crab_risk_scan/worker.py` (only the optional startup line from #161), `docs/server.md` Workers section (#159's "Cancellation and timeout" row at `:136`; #161 adds a separate paragraph after the network-policy text), and `docs/roadmap.md` (separate bullet).
- **Shared with #160:** `crab_risk_scan/server/service.py`. #160 changes about `:32` and `:486`; #161 changes `finding_item` at `:446`. Different functions, low risk. `docs/api.md` is also shared.
- **#161 only:** `server/cli.py` help, `compose.yaml`, both CI wrappers, `tests/test_delivery.py`, the reports, `evidence.py`, `runner.py`/`__main__.py`, and the web files.
- **Suggested merge order:** #160 and #159 first, then #161, which is mostly additive and easy to rebase. Line references from the #159 and #160 plans were not re-verified.

## Critique summary

**Accepted critique points:**
- The "keep the Remove button" idea could not work: `overlay_finding` strips `exception` for ineligible findings. The plan now points cleanup to the Exceptions page.
- Wrapper forwarding must sit outside the connected-mode branch, because offline `--exceptions` and `--new-since` need the key. It also needs an input/parameter, Azure macro handling and `test_delivery.py` changes. The original "about 2 lines" estimate was too low.
- The HTML change is in the client-side JS and the embedded payload, not a server-side paragraph, and must be coordinated with #188's payload filter.
- Paths were fixed: `crab_risk_scan/schemas/...` and `docs/architecture.md:58`.
- "Rescan with the key set" was misleading. Checkov file-level and some SARIF secrets have no line range and can never be eligible.
- Missed call sites are now covered: saved-report imports (`reporting.py:193`), the `docs/integrations.md` sections, the `report` subcommand, server report downloads, and `suppressed_clause`.
- The Workers paragraph moved because #186 rewrites the original insertion point. The help text moved to `server/cli.py` to avoid `worker.py`.
- Tests were added for wrappers, imports, report downloads, file-level secrets, malformed-key marker leakage, and unchanged fixed-shape outputs.

**Rejected or narrowed critique points:**
- A `stored_exception` API field was rejected. The Exceptions page already handles cleanup, and it would widen the API change.
- The history API flag is explicitly out of scope, documented as a follow-up.
- The concern that the summary model might leak into fixed-shape JSON was checked. Only the markdown, HTML and DOCX renderers call `summary.build()`, so the risk is low; a regression test covers it.
- A new docs test is optional, since no such pattern exists.