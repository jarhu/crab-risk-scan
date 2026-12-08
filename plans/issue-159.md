# Implementation plan for issue #159: cancellation reaches the worker only at the next heartbeat

Base: main at `339114c`. Most of this plan is a worker change. The server change is limited to a clearer 409 detail. There is no schema change, no new endpoint or field and no new CLI flag.

## Problem (checked against the code)

1. **The cancel check runs only at lease/3.**
   - `Heartbeat.__init__` sets `self.interval = max(1.0, lease_seconds / 3)` (`crab_risk_scan/worker.py:143`).
   - Each heartbeat response sets it again from the server's lease (`worker.py:167`).
   - The loop `while not self._halt.wait(self.interval)` (`worker.py:151`) is the only place the worker learns about a cancel (`body.get("cancelled")`, `worker.py:164`).
   - The default `CRAB_LEASE_SECONDS` is 300 (`server/config.py:95`, `:120`, minimum 10), so the worker checks every 100 s. A scan that ends within about 100 s of the cancel runs to the end.
   - This matches the issue: with lease 10 the interval is 3.3 s, and the scan stopped in 1.2-2.3 s.
2. **The server does nothing wrong here.**
   - `service.cancel_job` (`server/service.py:764-768`) only marks the row.
   - `service.heartbeat` (`service.py:740-748`) answers `{"lease_seconds": 0, "cancelled": true}` for a cancelled job. It does this *before* any ownership check, so any worker token gets that answer.
3. **The 409 message is misleading.**
   - After a cancel, `/complete` and `/fail` reach `held_job` (`service.py:726-737`). The ownership check passes, then `job.status != "running"` raises `409 "job lease is no longer active"` (`service.py:736`).
   - `Worker.process` checks `heartbeat.cancelled` only before it sends the result (`worker.py:418`).
   - `Worker.send` does not retry 4xx (`worker.py:385-395`), so the 409 falls into `except (ServerError, OSError)`. That handler logs `could not report the result of job N: HTTP 409: ...` and returns `"failed"` (`worker.py:439-441`).
4. **Docs.** `docs/server.md:142` says heartbeats go out "every third of the lease". `docs/server.md:144` says "the next heartbeat" stops the scan. Neither gives the latency.

## Change

### A. Cap the heartbeat interval (worker only)

File: `crab_risk_scan/worker.py`

1. Add a constant next to `STOP_GRACE` (`:30-31`), with a comment:
   ```python
   # Most seconds between two cancellation checks of a running job, whatever the lease.
   CANCEL_POLL = 10.0
   ```
2. In `Heartbeat`, add a helper and use it in both places (`:143` and `:167`):
   ```python
   def _interval(lease_seconds):
       return max(1.0, min(lease_seconds / 3, CANCEL_POLL))
   ```
   At `:167` keep the current fallback: `_interval(float(body.get("lease_seconds") or 30))`.
3. Split out the request so it can be reused without races:
   - Add `Heartbeat.check()`. It sends one heartbeat and **returns** an outcome without touching shared state:
     - `("cancelled", None)` for a body with `cancelled: true`
     - `("lost", None)` for `ServerError` 401/403/404/409
     - `("ok", lease_seconds)` otherwise
     - `("error", message)` for any other `ServerError`, or for `OSError`. Build the message as today: `str(exc)` for `ServerError`, `type(exc).__name__` for `OSError`, so no detail leaks.
   - `run()` loops on `check()` and applies the outcome exactly as today:
     - lost: set `lost`, set `cancelled`, return
     - cancelled: set `cancelled`, return
     - ok: update `interval`
     - error: print the same log line and continue
   - The behaviour of `run()` does not change; only the interval cap is new.
   - Because `check()` writes no shared flags, it can be called from `process()` even if the thread is still alive. `stop()` only joins for 5 s, and `Client` requests have a 120 s timeout (`worker.py:108`).
4. `run_scan` stays as it is. It already checks `heartbeat.cancelled` every second (`process.wait(timeout=1)`) and calls `stop_scan`: SIGTERM, then a kill after `STOP_GRACE` = 15 s.

**Latency, stated honestly:**
- With working heartbeats, the scan gets SIGTERM about `min(lease/3, 10 s)` + up to 1 s + one request round trip after the cancel. The scan then has up to 15 s to exit.
- A failed heartbeat (5xx or `OSError`) waits another full interval before retrying.
- A heartbeat request that hangs can block cancellation for up to the client timeout (120 s).
- This plan keeps the 120 s timeout. See open decision 2.

**Cost.** Each running job sends one heartbeat every 10 s instead of every 100 s. Each heartbeat is a locked UPDATE, a commit and `touch_worker`. That is fine at expected worker counts, so there is no server-side mitigation in this change.

### B. Log "job was cancelled" instead of the 409

**Worker** (`Worker.process`, `worker.py:397-442`):
- Wrap the `/complete` call and the `/fail` call. When either raises a `ServerError` with `status == 409`, handle it before the generic handler:
  1. If `heartbeat.cancelled.is_set()` (the thread may have seen the cancel during `stop()`'s join), use the thread's own `lost` flag.
  2. Otherwise call `heartbeat.check()` once.
     - `"cancelled"`: `self.say(f"job {job_id} was cancelled; result discarded")`, return `"cancelled"`.
     - `"lost"`: `self.say(f"job {job_id} lease was lost; result discarded")`, return `"cancelled"`. This matches the existing lost-lease path at `:418-420`.
     - `"ok"` or `"error"`: keep today's message (`could not report the result of job N: HTTP 409: ...`) and return `"failed"`.
- Keep the 413 handling on `/complete` as it is. A 413 still turns into a `/fail` call, and that call gets the same 409 handling.
- The worker decides only from the probe, not from the text of the 409 detail. That gives one code path, and it works the same against older servers, because `heartbeat` already answers `cancelled: true`. The worker does not depend on server strings.
- The new log lines do not echo `exc.detail`.
- Exit status: `"cancelled"` and `"failed"` both make `--once` exit 1 (`worker.py:555-556`), so CLI exit codes do not change. A lost lease is still reported as `"cancelled"`, as today. This hides the difference from `--once` callers, but only in the log text, not in the exit code.

**Server** (`held_job`, `service.py:726-737`):
- Add `if job.status == "cancelled": raise ApiError(409, "job was cancelled")`. Put it in this order:
  1. after the ownership/generation check, so another worker or a stale generation still gets "job lease is not held by this worker";
  2. after the `replay` early return, which only applies to `succeeded`;
  3. before the active-lease check.
- `held_job` is called three times on `/complete` (`api_jobs.py:121`, `:133`, `:140`), so the check also covers a cancel that lands while a `/complete` is being validated or stored. The `/fail` route also goes through `held_job`.
- The status code stays 409. Only the `detail` text is new. A grep finds no code, WebUI or test that matches these detail strings (only `service.py:732/736` and `docs/api.md:13`).
- One limitation: if the cancel lands during `store_scan`, the scan row is still written (inside the same transaction, before the third `held_job` call). The 409 rolls that transaction back, so no scan is stored. Confirm this in a test (see the tests below), or at least by reading `store_scan`/session handling before you rely on it.

### C. Git checkout cancellation: out of scope, file a follow-up

- `Worker.checkout` checks for a cancel only between `init`, `fetch` and `checkout` (`worker.py:278-280`). Each step is a blocking `subprocess.run(timeout=600)`, and `rev-parse` (60 s) is not cancellable either.
- A safe fix needs these pieces:
  - `Popen` with `start_new_session=True`
  - `os.killpg` on POSIX, `engines.kill_tree` on Windows
  - stderr written to a capped file instead of a pipe, because `git-remote-https` inherits the pipe and can block `communicate()`
  - category-only diagnostics through `git_failure`
- That is a separate design. File it as its own issue. For this issue, mention in `docs/server.md` that a cancel during a git checkout takes effect after the current git step.

## Compatibility

- DB schema: no change. API: no new field or endpoint; the heartbeat response `{lease_seconds, cancelled}` is unchanged. CLI: no new flag, no exit-code change, `add_arguments` untouched.
- Only the 409 `detail` text changes, for a cancelled job on `/complete` and `/fail`.
- New worker with an old server: works, and the probe detects the cancel. Old worker with a new server: works, with the old latency.
- AGENTS.md asks for a migration note only when something breaks, and nothing does. Do **not** add a `docs/roadmap.md` note. That also avoids conflicts with open PRs #183, #185 and #186, which all edit roadmap.

## Tests (unittest, synthetic fixtures only)

`tests/test_worker.py`:
1. **Interval cap (unit).**
   - `Heartbeat(None, 1, "w", 300, io.StringIO()).interval == 10.0`
   - lease 12 gives 4.0; lease 1 gives 1.0
   - `run()` with a fake client that returns `{"lease_seconds": 300, "cancelled": False}` once, then `{"cancelled": True}`: assert that the interval stays 10 after the first response and that `cancelled` is set at the end. Patch the `_halt.wait`/interval so the test does not sleep, or use `CANCEL_POLL` patched to a small value together with a lease where lease/3 is larger.
2. **`check()` outcomes (unit, fake client).**
   - `{"cancelled": True}` gives cancelled
   - `ServerError(409, ...)` and `ServerError(404, ...)` give lost
   - `ServerError(500, ...)` gives an error
   - `OSError` gives an error with the type name only
   - `{"lease_seconds": 30}` gives ok, 30
   - Assert that `check()` leaves `cancelled` and `lost` unset in every case.
3. **Cancel during `/complete`.**
   - Reuse the pattern of `test_workspace_left_behind_is_logged_without_failing_the_worker` (`:193-207`). Add `check=lambda: ("cancelled", None)` to the `SimpleNamespace` heartbeat.
   - `execute` returns `(report, None, "")`; `send` raises `ServerError(409, "job was cancelled")`.
   - Assert that `process()` returns `"cancelled"`, the log contains "was cancelled; result discarded", and the log does not contain "could not report".
4. **Cancel during `/fail`.** Same setup, but `execute` raises `JobError` and `/fail` raises the 409. Assert the same as in test 3.
5. **Lost lease on probe.** `check` returns `("lost", None)`. Expect `"cancelled"` and "lease was lost; result discarded".
6. **Negative case.** `check` returns `("ok", 30)`, and in a second case `("error", "OSError")`. Expect `"failed"` and the log to still contain "could not report the result".
7. **Thread already saw the cancel.** `heartbeat.cancelled` is set by the time `send` raises 409, which simulates a cancel picked up during `stop()`. Assert that `check` is not called (use a mock that fails when called) and that the result is `"cancelled"`.
8. Keep `test_heartbeat_observes_cancellation` (`:520-536`) unchanged as an end-to-end regression test. Its server uses `lease_seconds=3`, so it cannot exercise the 10 s cap. The unit tests above cover the cap.

`tests/test_server.py`, `test_cancel_and_fail` (`:650-660`) or a new test next to it:
- After cancelling a running job, `/complete` and `/fail` from the holder (`self.worker`) answer 409 with detail `"job was cancelled"`.
- The same calls with `self.worker2` (`:643`) answer 409 "job lease is not held by this worker", which proves the ownership check runs first.
- Optional: a cancel between the first and the last `held_job` call in `/complete` (patch `service.store_scan` to cancel the job from inside the call) gives 409 "job was cancelled", and no scan is stored for the job.

## Docs (CC-BY-4.0)

- `docs/server.md:142` (Lease row): "The worker sends a heartbeat every third of the lease, at most every 10 seconds. Each heartbeat also checks for cancellation."
- `docs/server.md:144` (Cancellation row): replace "makes the next heartbeat stop the scan subprocess" with text that says:
  - the worker notices a cancel at its next heartbeat, normally within 10 seconds, and later if heartbeats fail or the server is slow;
  - a cancel during a git checkout takes effect after the current git step;
  - when a scan finishes before the worker sees the cancel, the server refuses the result and the worker logs that the job was cancelled.
  Keep the rest of the row as it is.
- `docs/api.md`:
  - `:13`: add "job was cancelled" to the 409 list.
  - `:127` (heartbeat row) or the prose at `:132`: say that heartbeat also serves as the cancellation poll.
  - Note that `/complete` and `/fail` on a cancelled job answer 409 `job was cancelled`.
- No changes to `docs/architecture.md`, `docs/network.md` or `docs/roadmap.md`.

## Verification

```sh
python -m pip install -e '.[docx,server,dev]'
python -m unittest tests.test_worker tests.test_server -v
python -m unittest discover -s tests -v
```

Manual check with the default lease (300). Install CRAB in a trusted environment and run the worker from outside the checkout.
1. Start `crab-risk-scan serve`. Start a worker with `--scan-root` pointing at a synthetic tree and `--once`.
2. Enqueue a path job that runs for 60 s or more. Send `POST /jobs/{id}/cancel` after about 15 s.
3. Expect `job N was cancelled; stopped` within about 11 s, and the scan child gone within 15 s after that.
4. Expect no `HTTP 409` line, and the worker exit status to be 1.
5. `GET /jobs/{id}` shows `status: cancelled` and `scan_id: null`.
6. Optional: use a scan short enough to finish before the next heartbeat (for example with `CANCEL_POLL` patched in a dev build). Expect `was cancelled; result discarded`.

## Open decisions (recommendation first)

1. **Where the cadence comes from:** a fixed worker constant, `min(lease/3, 10 s)`.
   - A `--cancel-poll` flag or a server-advertised `heartbeat_seconds` would be additive. Both would touch `add_arguments` (which collides with #161 and #186) or the API docs, so defer them.
2. **Shorter request timeout for heartbeats:** not in this change. Document the bound instead.
   - If wanted later: an optional `timeout=` on `Client.request`, used only by the heartbeat (for example 30 s).
3. **5 s or 10 s:** 10 s. It is within the issue's 5-10 s range, and 5 s doubles the writes for a small gain next to the 15 s stop grace.
4. **Git checkout cancellation:** a follow-up issue (section C).

## Overlap with parallel and open work

| Work | Shared files | Expected conflict |
|---|---|---|
| #160 (engine name validation) | `worker.py` (`ENGINES` `:34`, `command` `:294-318`), `server/service.py` (validation), `docs/api.md` (`:124`/`:132`), `tests/test_worker.py`, `tests/test_server.py` | Different functions; adjacent hunks in `docs/api.md` and the tests. The `CANCEL_POLL` constant sits near `ENGINES`: a small textual conflict at most. |
| #161 (`CRAB_CREDENTIAL_KEY` docs) | `docs/server.md` Workers section, possibly `worker --help` (`worker.py:476-492`) | Nearby hunks at `docs/server.md:142-144`. #159 does not touch `add_arguments`. |
| PR #186 (worker https) | `worker.py` `add_arguments`/`run`, `docs/server.md`, `docs/roadmap.md`, `tests/test_worker.py` | Adjacent hunks only. It depends on unmerged `engine_manifest` work. |
| PR #185 (posture scan) | `service.py`, `api_jobs.py`, `scheduler.py`, `docs/api.md`, `docs/server.md`, `docs/roadmap.md`, `tests/test_server.py` | Its patch has no hunks in `held_job`, `heartbeat` or `cancel_job`, and it does not touch the `/complete` handler hunks #159 relies on; I did not re-check this. Expect docs and test adjacency. |
| PR #187 (schedule PATCH) | `service.py`, `docs/api.md`, `tests/test_server.py` | No `held_job`/heartbeat hunks; docs and test adjacency only. |
| PR #183 | `docs/roadmap.md` | None, because #159 leaves roadmap alone. |
| PRs #182, #184, #188 | none known | None. |

Files to change:
- `/home/user/crab-risk-scan/crab_risk_scan/worker.py`
- `/home/user/crab-risk-scan/crab_risk_scan/server/service.py`
- `/home/user/crab-risk-scan/tests/test_worker.py`
- `/home/user/crab-risk-scan/tests/test_server.py`
- `/home/user/crab-risk-scan/docs/server.md`
- `/home/user/crab-risk-scan/docs/api.md`

## Critique summary

**Accepted:**
- **Race in the probe.** The original `poll()` was called after `stop()` as if the thread had ended. With a 120 s request timeout and a 5 s join, the thread can still be running. Fix: `check()` returns an outcome and writes no shared state, and `process()` first looks at `heartbeat.cancelled`.
- **Latency claim too optimistic.** The bound now says that failed or hanging heartbeats delay the cancel.
- **Server check placement.** It now sits after ownership, after the replay return and before the lease check. It covers all three `held_job` calls in `/complete`. The plan no longer describes the heartbeat's `cancelled` answer as ownership-checked.
- **Lost lease reported as `"cancelled"`.** Now stated explicitly, with the exit code unchanged.
- **The e2e test could not prove the cap** (lease 3 on the test server, minimum lease 10). The cap is now covered by unit tests, and the e2e test stays a regression test.
- **The completion test needs a `check` stub.** Added, together with the `/fail` 409 path, the negative "ok/error" cases and the `worker2` ownership test.
- **Git checkout (C) was underspecified.** Process-group kill, inherited pipes and `rev-parse` were not covered. Moved to a follow-up issue.
- **Server-side write skipping was scope creep.** Dropped.
- **The roadmap note was not required** and would conflict with #183, #185 and #186. Dropped. The plan had also misnamed the roadmap section.
- **Overlap list was incomplete.** Corrected: #183 touches `docs/roadmap.md`, #185 touches `scheduler.py` and `api_jobs.py`, and the hunk positions in `docs/api.md` are now listed.

**Refined, not taken as proposed:**
- The original plan had the worker short-circuit on the 409 detail string and keep the probe as a fallback. The worker now always uses the probe: one code path, no coupling to server strings, and the same behaviour against older servers.

**Rejected:** none. All points in the critique held when checked against `339114c`.

**New point:**
- A cancel during `store_scan` relies on transaction rollback to discard the scan. This needs a test or an explicit check before anyone relies on it.
