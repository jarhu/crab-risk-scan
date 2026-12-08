# Implementation plan: issue #160, job options accept unknown engine names and `osv` is not accepted

I analysed HEAD `339114c` in `/home/user/crab-risk-scan` without changing any files. I re-checked the line numbers below against HEAD. The issue cites `service.py:32/:486` and `worker.py:32/:288`; those numbers are out of date.

## Root cause
- **The server only checks the pattern.** `crab_risk_scan/server/service.py:34` defines the `ENGINES` regex `auto|all|none|[a-z][a-z-]{0,31}(,...){0,15}`. `validate_options` (`service.py:589-605`, engines branch at `:594-598`) checks only the shape, so `"trivy,osv"`, `"nosuch"` and `"auto,trivy"` all pass. It is called from:
  - `POST /projects/{key}/jobs` (`server/api_projects.py:424`)
  - schedule create (`api_projects.py:465`)
  - schedule PATCH, when `options` is in the body (`api_projects.py:499-500`)
  - each schedule firing (`service.py:813`, `enqueue_due`)
  - No other path creates jobs: `new_job` is called only at `api_projects.py:427` and `service.py:808`, and requeue keeps the options.
- **The worker repeats the same regex.** `crab_risk_scan/worker.py:34`. `Worker.command` (`worker.py:299-303`) passes the value unchanged to `scan --engines`.
- **Only the CLI checks names against the registry.** `engines.parse_selection` (`crab_risk_scan/engines.py:846-857`) checks against `REGISTRY` (`engines.py:822-843`) and raises `ValueError("unknown engine osv; choose from ...")`. `pipeline.py:453` turns that into a usage error (exit 2, no report). The job then fails with only `scan exited with status 2 without a report`.
- **Why users type `osv`.** The engine is called `osv-scanner`, but its producer is `"osv"` (`engines.py:841`). The import flag is `--osv` (generated from `IMPORT_PRODUCERS`, `pipeline.py:27-28`, `:335`), and the docs and rule ids say `osv`. Nothing maps `osv` to `osv-scanner`.
- **`trivy-image` is a second hidden failure.** Job options have no image field (`service.py:591`), so `engines: "trivy-image"` passes the server check and always fails in `parse_selection` ("requires --image").

## Design decisions
1. **The list of valid names comes from the registry,** through a new pure helper in `crab_risk_scan/engines.py`.
   - `engines.py` imports only the standard library and in-package modules (`checkov_wheel`, `netpolicy`, `.evidence`, `.rules`; `engines.py:30-32`), so the core/extras rule holds.
   - The server process already loads it: `server/cli.py:6` imports `worker`, which imports `engines`.
   - Do not copy the list anywhere.
   - In `service.py`, import it as `from .. import engines as engine_registry` (or import only `normalize_names`). Never use `from ..engines import ENGINES`: `service.py:34` already defines a module-level `ENGINES` regex.
2. **`osv` is an alias of `osv-scanner` wherever an engine selection is parsed:** CLI `scan`/`ci --engines`, the job and schedule API, and the CI templates (they pass the value through).
   - The alias becomes `osv-scanner` when parsed, so the report's `imports`, `selected()` and `--engine-path` keys do not change.
   - The alias applies to selection only. `engines install --engine` and `--engine-path` keep tool and lock names (`engines.py:1265-1267`). Document this; do not add the alias there.
3. **Normalized order is input order.** Keep the current `",".join(dict.fromkeys(names))` and apply aliases before removing duplicates. `selected()` already sorts by registry order for execution, so input order is safe, and normalized CLI strings do not change. The server stores this normalized value: aliases resolved, duplicates removed, input order kept.
4. **Reject `auto`, `all` or `none` combined with engine names** (`"auto,trivy"`, `"none,bandit"`) with a specific message: `auto, all and none cannot be combined with engine names`. Today these fail as "unknown engine auto"; now they fail with a clearer message. Put the check in `normalize_names`, so the CLI and the API share it.
5. **Keep the existing regex as the first, cheap check on untrusted input** (length, characters, at most 16 names) in both the server and the worker. Then run the registry check. The status stays 422, and `"auto; rm"` and `"auto --policy x"` are still rejected first.
6. **Jobs reject `trivy-image` with 422:** `options.engines: trivy-image needs an image reference, which jobs do not accept`. Adding an image option to jobs is a separate feature and out of scope.
7. **Fix the misleading failure prefix in `enqueue_due` as part of this issue.** It must not stay optional, because this fix makes the options-rejected path common for legacy schedules.
   - Today, an options failure records `schedule source rejected: options.engines: ...` (`service.py:815`).
   - Split the `try` at `:810-815`. Source errors keep `schedule source rejected: ...`. Run `validate_options` in its own `try`, which records `schedule options rejected: ...`.
   - This hunk overlaps neither PR #187 (`same_source` and the PATCH source check) nor #185's `service.py` hunks.
8. **Legacy data:** no database migration.
   - A stored schedule with an unknown engine creates a `failed` job at every firing while it stays enabled. This matches today's behaviour for a rejected source. Document it in `docs/server.md`.
   - A stored schedule with `osv` keeps showing `osv` in `GET /schedules` until it is saved again. Only the jobs it fires are normalized (`service.py:813` assigns the validated result).
   - The WebUI schedule form sends the full input including `options` (`web/src/pages/Schedules.tsx:171-175`). Editing a legacy schedule with a bad engine therefore returns 422 until the user fixes the engines field. PATCH with only `{enabled}` (the toggle, `Schedules.tsx:146`) skips `validate_options` and still works. Document this and test it.
9. **The worker also validates against the registry.** This is a small, separate hunk.
   - In `Worker.command`, after the regex check, call `engines.parse_selection(engines, image=None)` (`engines` is already imported at `worker.py:23`).
   - Map `ValueError` to `JobError`. For `trivy-image`, use the server's wording rather than the CLI's "--image" text.
   - Pass the normalized string to `--engines`.
   - Effect: jobs queued before the upgrade fail with `unknown engine x; choose from ...` in `job.error`, not "status 2 without a report". A newer worker paired with an older server also accepts `osv`.
   - Error text holds only registry names and tokens that already passed the `[a-z-]` regex, so no source fragments appear.
   - Keep the hunk confined to the `engines` lines of `command`, because `worker.py` is contested (see Overlaps). If a merge conflict blocks it, it can be deferred: the server-side fix alone resolves the issue for new jobs.
10. **WebUI: no change.**
    - A `<datalist>` choice replaces the whole input value (`JobFields.tsx:67-72`), so single-name suggestions do not help build `trivy,osv-scanner`.
    - A static list would be another copy of the registry that drifts.
    - The 422 `detail` already reaches the form through `ApiError.detail` (`web/src/api/client.ts:45-54`).
    - Engine suggestions are deferred.

## Code changes

### `crab_risk_scan/engines.py`
- Near `ENGINES` (`:52-53`), add `ALIASES = {"osv": "osv-scanner"}` with a comment: selection aliases, for producer names that differ from the engine name.
- Add the pure helper `normalize_names(value) -> str`, with no image check and no side effects:
  - `value = (value or "auto").strip()`. Return `auto`, `all` or `none` unchanged.
  - Split on commas, strip each name, drop empty names.
  - If any name is `auto`, `all` or `none`, raise `ValueError("auto, all and none cannot be combined with engine names")`.
  - Map each name through `ALIASES`.
  - If any name is unknown (or there are no names), raise `ValueError(f"unknown engine {...}; choose from {', '.join(ENGINES)} (osv is accepted for osv-scanner)")`.
  - Return `",".join(dict.fromkeys(mapped))`, which keeps input order.
- `parse_selection(value, *, image=None)` (`:846`) becomes `names = normalize_names(value)` followed by the existing `trivy-image`/image check on `names.split(",")`. Behaviour and messages stay the same apart from the alias, the mixed-keyword message and the appended alias hint.

### `crab_risk_scan/server/service.py`
- Import as in decision 1.
- In `validate_options` (`:594-598`):
  - Keep the type check and the `ENGINES.fullmatch` check.
  - Then run `normalized = engine_registry.normalize_names(engines)`, mapping `ValueError` to `ApiError(422, f"options.engines: {exc}")`.
  - If `"trivy-image" in normalized.split(",")`, raise `ApiError(422, "options.engines: trivy-image needs an image reference, which jobs do not accept")`.
  - Set `result["engines"] = normalized`.
- In `enqueue_due` (`:810-815`), split the source and options checks with separate error prefixes (decision 7).

### `crab_risk_scan/worker.py`
- In `command` (`:299-303`), add the registry check after the regex, the `JobError` mapping (including the `trivy-image` wording) and the normalized value (decision 9). Change nothing else.

### `crab_risk_scan/pipeline.py`
- `--engines` help text (`:332-333`): keep the metavar and mention that `osv` is accepted for `osv-scanner`. Changing the help text does not change the CLI's behaviour.

### `crab_risk_scan/server/api_projects.py`
- No code change. All three call sites go through `validate_options`. `options` is a free-form `dict` (`:56`, `:62`, `:69`), so the OpenAPI model does not change.

## Schema, API and CLI compatibility
- **Report schema:** no change. `imports[].producer` stays `osv`, and the engine stays `osv-scanner`.
- **API (tightening):** values that used to return 201 and then always failed on the worker now return 422.
  - Affected values: unknown names, `auto`/`all`/`none` mixed with names, and `trivy-image`.
  - `osv` is now accepted.
  - Stored and echoed `options.engines` is normalized, so it can differ from the request: aliases are resolved (`osv` → `osv-scanner`) and duplicates removed (`bandit,bandit` → `bandit`).
- **CLI (widening):** `--engines osv` now works. The error messages for unknown names and for mixed keywords change slightly. The only existing assertion is `assertIn("unknown engine", ...)` at `tests/test_pipeline.py:174`, and it still passes.
- **`docs/roadmap.md`:** add one short line about the API 422 tightening and the normalized echo in the Phase 3 (WebUI and API) notes. Do not put it in `## CLI migration` (`:17`). That section holds only breaking changes that need user action, and the CLI here only accepts more input.
- **Database:** no migration (decision 8).

## Tests (synthetic fixtures only)

### `tests/test_engines.py` (next to `:300-308`)
- `parse_selection("osv") == "osv-scanner"`
- `parse_selection("trivy,osv,osv-scanner") == "trivy,osv-scanner"`
- `parse_selection("osv,trivy") == "osv-scanner,trivy"` (pins input order)
- `selected("osv-scanner") == ["osv-scanner"]`
- `parse_selection("semgrep")` raises, and the message contains every name in `ENGINES` and the alias hint
- `parse_selection("auto,trivy")` and `("none,bandit")` raise the mixed-keyword message
- `normalize_names("trivy-image") == "trivy-image"`, while `parse_selection("trivy-image")` still raises

### `tests/test_server.py` (next to `:588-589`)
- `POST /projects/demo/jobs` with `{"engines": "trivy,nosuch"}` returns 422, and the detail names `nosuch` and lists the valid engines.
- `{"engines": "auto,trivy"}` returns 422 with the mixed-keyword message.
- `{"engines": "trivy-image"}` returns 422.
- `{"engines": "trivy,osv"}` returns 201 with `options.engines == "trivy,osv-scanner"`.
- `{"engines": "bandit,bandit"}` returns 201 with `"bandit"`.
- `auto`, `all` and `none` are unchanged.
- Schedule create and PATCH with an unknown engine return 422.
- A legacy schedule row with options written directly as `{"engines": "nosuch"}`:
  - PATCH with those stored options returns 422.
  - PATCH `{"enabled": false}` alone returns 200.
- `enqueue_due` with a row whose options are `{"engines": "nosuch"}` creates a `failed` job whose error starts with `schedule options rejected:` and names the engine.
- `enqueue_due` with a valid options row but a bad source still gives `schedule source rejected:`.
- `enqueue_due` with a row `{"engines": "osv"}` creates a queued job with `osv-scanner`.

### `tests/test_worker.py` (next to `:112-120`)
- `command(..., {"engines": "nosuch"})` raises `JobError` containing `unknown engine`.
- `{"engines": "trivy-image"}` raises `JobError` with the job wording, not `--image`.
- `{"engines": "osv"}` produces `--engines osv-scanner`.
- `"auto --policy x"` still raises the regex `JobError` (existing check at `:118`).

### CLI test in `tests/test_pipeline.py` (near `:92`)
- Run `scan <tmp fixture with a synthetic lockfile> --engines osv --engine-path osv-scanner=<absolute nonexistent path> --output <tmp>/r.json`. This makes the result independent of whether osv-scanner is installed on the host or in CI.
- Do not assert on the exit status. A named engine that is missing is `failed`, which also exits 2.
- Assert instead:
  - the report file exists
  - `imports[]` has an entry with `producer == "osv"` (status `failed`)
  - stderr does not contain `unknown engine`
- Contrast case: `--engines nosuch` writes no report and stderr contains `unknown engine`.

## Docs
- **`docs/integrations.md:20`** (`NAME[,NAME]` row): list the valid names, say that `osv` is accepted for `osv-scanner` in selection only (not in `engines install --engine` or `--engine-path`), and say that `auto`/`all`/`none` cannot be combined with names. At the engines table (`:43`), note that engine `osv-scanner` has producer `osv`.
- **`docs/api.md:121`:**
  - `options.engines` is checked against the engine registry, and a 422 lists the valid names.
  - Jobs reject `trivy-image`.
  - The stored and echoed value is normalized (aliases resolved, duplicates removed, input order kept).
- **`docs/server.md`:**
  - In the jobs/schedules section, say the same. Add that a schedule saved earlier with an unknown engine creates a failed job (`schedule options rejected: ...`) at every run until it is fixed, and that editing it requires fixing the engines field.
  - Next to the worker usage line (`:134`), add one line saying the worker checks `--engines` names against the registry.
- **`integrations/github-actions/action.yml:12-14`** (`engines` input description) and **`integrations/azure-devops/crab-scan.yml:24`** (parameter): mention the valid names and the `osv` alias.
- **`docs/roadmap.md`:** the one line from the compatibility section.

## Verification
```
python -m pip install -e '.[docx,server,dev]'
python -m unittest tests.test_engines tests.test_server tests.test_worker tests.test_pipeline -v
python -m unittest discover -s tests -v
```
Manual CLI checks, run from outside the target directory with the installed entry point:
- `crab-risk-scan scan <synthetic dir with a lockfile> --engines osv --engine-path osv-scanner=/nonexistent/osv --output /tmp/x.json`: the exit status is 2 because the engine is missing, so check the JSON instead. `/tmp/x.json` exists and `imports[]` has `producer: "osv"`.
- `--engines nosuch` exits 2, writes no report, and stderr lists the valid names and the alias hint.

Manual API checks:
- `POST /projects/demo/jobs` with `{"engines":"trivy,osv"}` returns 201 with `options.engines` set to `trivy,osv-scanner`.
- `{"engines":"trivy,nosuch"}` returns 422 listing the valid names.
- `{"engines":"trivy-image"}` returns 422.

The WebUI does not change, so no `npm` steps are needed.

## Risks
- **The normalized echo differs from the input.** The WebUI edit form shows the stored value (`JobFields.tsx:21`), which is visible but acceptable, and it is documented.
- **Stricter API.** Clients that relied on 201 for typos now get 422. Those jobs always failed before, so the risk is low.
- **Bad legacy schedules** keep creating failed jobs at every firing. The behaviour is unchanged, but the message is now clearer and documented.
- **Mixed versions.** An older worker with a newer server is covered by server-side normalization. A newer worker with an older server is covered by the worker check.
- **No source fragments in diagnostics.** Error text contains only registry names and user tokens that already passed `[a-z-]`.

## Overlaps with parallel issues and open PRs
- **Parallel #159** (worker cancel latency): touches `worker.py`, `tests/test_worker.py` and `docs/server.md`. Its hunks are in the cancellation and heartbeat code, while this change is the `engines` lines of `command`, so expect only a textual conflict. Rebase whichever lands second.
- **Parallel #161** (credential key docs and eligibility flag): likely touches `service.py`, `docs/api.md`, `docs/server.md` and `tests/test_server.py`. These are different functions and sections. Not verified, because its plan was not available.
- **PR #187:**
  - `service.py`: `same_source` is added directly above `check_queue_capacity`/`validate_options`, so the hunks are adjacent.
  - `api_projects.py`: changes the PATCH block (`:492-500`). This plan does not change that file.
  - Also touches `docs/api.md`, `tests/test_server.py`, `web/src/pages/Schedules.tsx` and a new `web/src/test/schedules.test.tsx`.
- **PR #185:** `service.py` (not `validate_options` or `enqueue_due`), `scheduler.py`, `api_projects.py`, `api_jobs.py`, `docs/api.md`, `docs/server.md`, `docs/webui.md`, `docs/roadmap.md`, `tests/test_server.py`, and `web/src/api/client.ts`/`types.ts`.
- **PR #186:** `worker.py`, `tests/test_worker.py`, `docs/server.md`, `docs/roadmap.md`. Conflicts with decision 9.
- **PR #183:** `engines.py`, `tests/test_engines.py`, `docs/integrations.md`. Textual risk near `ENGINES` and `parse_selection`.
- **PRs #182/#184:** `pipeline.py` (only the help-text line here), `docs/integrations.md`, `docs/roadmap.md`.
- **PR #188:** no overlap.
- **`docs/roadmap.md`** is touched by almost every open PR. Keep this issue's note to one line.

## Critique summary
Points from the critique that I folded in:
- **Order contradiction.** The original said "registry order as `parse_selection` already produces", but `parse_selection` keeps input order (`dict.fromkeys`). The plan now keeps input order and adds the test `"osv,trivy"`.
- **The CLI smoke test and Verification relied on the exit status.** `--engines osv` without osv-scanner also exits 2. They are now based on the report and stderr, and made deterministic with `--engine-path` to a nonexistent path.
- **Mis-cited AGENTS.md.** The roadmap note now covers only the API tightening, not "CLI migration".
- **`auto`/`all`/`none` mixed with names** was not handled. It is now rejected with a specific message.
- **The `schedule source rejected:` prefix** for options failures was left optional. It is now fixed, with no overlap with #187 or #185.
- **Legacy schedule effects were missing:**
  - Edits to a schedule with stored bad options return 422, while the `{enabled}` toggle still works.
  - A stored `osv` is still shown on the schedule.
  - Failed jobs repeat at every firing.
- **Worker `trivy-image` message** named a CLI flag the user cannot set. It is now mapped to the job wording, and a test keeps the regex check first.
- **Echo beyond aliases** (duplicate removal) is now documented.
- **Missed docs targets:** the CI template descriptions, the `--engines` help text and the worker line in `docs/server.md`.
- **Overstated dependency risk.** The server already loads `engines`. The `ENGINES` name clash in `service.py` is now called out.
- **WebUI datalist** was dropped: single-value suggestions do not help build lists, and a static list would drift.

Critique points I did not adopt:
- **Hint for `engines install --engine osv`:** not added. Install and `--engine-path` deliberately use tool and lock names, so the alias stays selection-only and is documented as such.
- **Dropping the worker validation because of overlaps:** rejected. It is kept as a small isolated hunk because it gives jobs queued before the upgrade a readable error and covers mixed versions. It can be deferred only if a conflict blocks it.
