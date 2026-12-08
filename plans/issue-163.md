# Revised implementation plan: issue #163, extensionless shell scripts with only a shebang are not sent to ShellCheck

Read-only analysis against the current HEAD of `/home/user/crab-risk-scan`. I edited nothing. Line numbers below were re-checked against HEAD.

## Problem and root cause
- `crab_risk_scan/engines.py:664-665`: `_shellcheck_files(files)` returns `files.matching(".sh", ".bash", ".ksh", ".bats")`. `Files.matching` (`engines.py:572-573`) looks only at `PurePosixPath(p).suffix`. A file like `scripts/codex-git-hooks/pre-commit` has suffix `""`, so it is never selected. The issue cites `engines.py:449-450`, which is out of date.
- The same helper decides whether the engine applies (`REGISTRY["shellcheck"]`, `engines.py:831-832`). `_prepare` (`engines.py:950-954`) checks applicability before it looks for the executable. A tree whose only shell scripts have no extension therefore gets `skipped/not_applicable` and exit 0.
- `inventory(root)` (`engines.py:576-594`) never reads file contents. `Files` (`engines.py:562-570`) does not store the root.
- `build_shellcheck` (`engines.py:724-729`) passes the selected list after `--` in batches of 200. ShellCheck reads the dialect from the shebang itself, so the argv needs no other change.
- The adapter needs no change. `adapters.shellcheck` (`adapters.py:342-353`) maps `row["file"]` through `relative_path`, keeps SC2086/2046/2068/2294, and marks 1009/1072/1073/1089 as partial.

## Design decisions
1. **Which files to probe: only files with no extension** (`PurePosixPath(name).suffix == ""`, which also covers dotfiles such as `.bashrc`). This matches the issue and keeps the I/O bounded. Files like `foo.cgi` or `pre-commit.sample` stay out of scope.
2. **When to probe: lazily, inside `_shellcheck_files`, cached on `Files`.** This replaces the original plan's eager probe in `inventory`.
   - Why: `inventory()` runs for every `run_engines` call whatever engines are selected (`engines.py:990`). It also runs on the OSV database update path just to compute `ecosystems` (`engines.py:1328`).
   - An eager probe would add up to `FILE_LIMIT` opens on untrusted paths for `--engines trivy`, `--engines bandit` and database updates.
   - Under `auto`, ShellCheck is still evaluated for applicability, so the probe runs there. That is acceptable and bounded.
3. **Interpreters: `sh`, `bash`, `dash`, `ksh`, exactly as the issue asks.**
   - `zsh` is excluded because ShellCheck does not support zsh (SC1071), so it would only add noise.
   - `busybox sh` is excluded for a separate reason: the issue does not ask for it, and I have not verified how ShellCheck 0.11.0 handles busybox dialects. Treat it as a possible follow-up.
   - Extensionless `#!/usr/bin/env bats` files are out of scope, even though `.bats` files are selected. Say so in the docs.
4. **BOM and leading whitespace before `#!`: reject.** Whitespace after `#!` is allowed (`#! /bin/sh`).
5. **First-line limit: 256 bytes, as a CRAB policy.** If the first 256 bytes contain no newline, the file is not selected. Note that Linux truncates long shebangs rather than rejecting them, so do not describe this as "what the kernel does".
6. **Order: inventory order, single pass.** No separate list and no dedup merge.
7. **Analysed-file count (#136, open): out of scope.** `_shellcheck_files` stays the single source of truth, so a future `targets` count picks these files up automatically.
8. **`LANGUAGE_SUFFIXES` (`engines.py:94-95`) and Opengrep `rule_pack_suffixes`: unchanged and out of scope.** State this in the PR so reviewers do not expect parity.

## Code changes: `crab_risk_scan/engines.py` only

### Constants, near `inventory`
- `SHEBANG_LIMIT = 256`
- `SHELL_INTERPRETERS = frozenset({"sh", "bash", "dash", "ksh"})`
- `SHELL_SUFFIXES = (".sh", ".bash", ".ksh", ".bats")`
- `_HEAD_READ = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)`. This is the same set of flags as `rawreports._READ` (`rawreports.py:20`). Keep a local copy rather than importing `rawreports` into the engine module.

### `_read_head(path, limit) -> bytes | None`
Follow the safe-open pattern from `rawreports._open_source` (`rawreports.py:115-138`; `ownership.py:365-371` and `image_config.py:150-156` use the same one).
- `os.lstat(path)`. Return None on `OSError`, on `S_ISLNK`, or on anything that is not `S_ISREG`. Devices, FIFOs and sockets are therefore never opened.
- `os.open(path, _HEAD_READ)`. Return None on any `OSError`; `ELOOP` and `EMLINK` mean the path became a symlink after the `lstat`.
- `os.fstat(fd)`. Require `S_ISREG`, and require `(st_dev, st_ino)` to equal the `lstat` values. Otherwise return None.
- Read at most `limit` bytes, looping on short reads. Close the descriptor in `finally`.
- `O_BINARY` keeps Windows from translating CRLF or stopping at Ctrl-Z.

### `_shell_shebang(path) -> bool`
1. `head = _read_head(path, SHEBANG_LIMIT)`. If it is None or does not start with `b"#!"`, return False.
2. Take the bytes up to the first `\n`. If there is no `\n` and `len(head) == SHEBANG_LIMIT`, return False. Strip one trailing `\r`.
3. Drop the `#!`, decode as latin-1 (this never fails), and `split()`. Non-ASCII text after the interpreter, such as `#!/bin/bash # é`, no longer causes a rejection. If there are no tokens, return False.
4. Take the basename of the first token (`rsplit("/", 1)[-1]`). If it is not `env`, the result is that name.
5. If it is `env`, walk the remaining tokens:
   - `--` ends option parsing.
   - `-u`, `-C`, `-P` consume the next token. So do `--unset`, `--chdir`, and `--default-signal` when it has no `=`.
   - `-S` alone means the next token starts the command.
   - `-S<rest>` means `<rest>` is the next token.
   - `--split-string=<rest>` means `<rest>` is the next token.
   - `-i` and any other `-…` option is skipped.
   - A token containing `=` (a `NAME=value` assignment) is skipped.
   - The first remaining token is the interpreter; use its basename.
6. Return `name in SHELL_INTERPRETERS`.

Never log, store or return the line, so diagnostics stay free of source fragments (AGENTS.md).

### `Files`
- Add `root: Path | None = None`.
- Add `_shell: list | None = field(default=None, repr=False, compare=False)`.
- Both fields have defaults, so existing keyword construction still works. `Files` is built only by `inventory` (`engines.py:577`); no test calls `Files(` directly.

### `inventory(root)`
- Change only `files = Files(root=Path(root))`. No content I/O here.
- `paths`, `names`, `suffixes` and `truncated` stay exactly as they are.

### `_shellcheck_files(files)`
- If `files._shell` is None, compute in one pass over `files.paths`, which is the possibly truncated list, consistent with PR #170's `inventory_truncated` handling. Keep `p` when:
  - its suffix (lowercased) is in `SHELL_SUFFIXES`, or
  - its suffix is `""`, `files.root` is not None, and `_shell_shebang(files.root / p)` is true.
- Cache the result in `files._shell` and return it.
- This keeps inventory order and needs no dedup. Applicability (`831-832`) and `build_shellcheck` (`724-729`) call this helper, so both pick the new files up unchanged.
- The cache means the probe runs once per scan, even though applicability and the build each call the helper.

### Unchanged
- `adapters.py`
- the report schema, CLI flags and import rows
- `LANGUAGE_SUFFIXES`
- the WebUI

## Compatibility and behaviour changes
- **Trees whose only shell scripts have no extension:** ShellCheck now reports `complete`, `partial` or `failed` instead of `skipped/not_applicable`.
- **`auto`:** without ShellCheck installed, the row becomes `skipped/not_installed`. The exit code does not change.
- **`--engines all` or `--engines shellcheck`:** without ShellCheck, the row becomes `failed/not_installed` with exit 2 (`engines.py:961-964`). Before, it was skipped with exit 0.
- **More findings:** expect more SC2086, SC2046, SC2068 and SC2294 findings.
- **More `partial` results:** templated `#!/bin/sh` files may produce SC1009/1072/1073/1089, which mark the row `partial`.
- **Migration note in `docs/roadmap.md` "## CLI migration" (line 17):** add a short paragraph saying this can turn a passing gate into exit 2 or new findings.
  - Append it at the end of that section, not directly under the heading. PR #170 adds a paragraph at lines 18-20 (`@@ -18,6 +18,8 @@`).
  - Rebase on #170 if it lands first.

## Tests
All fixtures are synthetic and written into `self.target` in `tests/test_engines.py`.

### `test_shellcheck_selects_shebang_only_scripts`
**Selected:**

| File | Shebang |
|---|---|
| `hooks/pre-commit` | `#!/usr/bin/env bash` |
| `run` | `#!/bin/sh -e` |
| `sp` | `#! /bin/sh` |
| `d` | `#!/bin/dash` |
| `k` | `#!/usr/bin/ksh` |
| `envs` | `#!/usr/bin/env -S bash -e` |
| `envsp` | `#!/usr/bin/env -Sbash` |
| `envu` | `#!/usr/bin/env -u X bash` |
| `envv` | `#!/usr/bin/env A=1 bash` |
| `nonascii` | `#!/bin/bash # é` (UTF-8) |
| `crlf` | `#!/bin/sh\r\n` |
| `.hook` | a `#!/bin/sh` dotfile |

**Not selected:**

| File | Content |
|---|---|
| `py` | `#!/usr/bin/env python3` |
| `z` | `#!/bin/zsh` |
| `bb` | `#!/bin/busybox sh` |
| `plain` | no shebang |
| `empty` | empty file |
| `late` | shebang on line 2 |
| `bom` | UTF-8 BOM before `#!` |
| `lead` | `" #!/bin/sh"` |
| `long` | `#!/bin/sh` followed by more than 256 bytes with no newline |
| `notes.txt` | a sh shebang, but it has a suffix |

Assert that the argv after `--` equals the expected list in inventory order, alongside the existing `.sh` files. The `endswith(".sh")` assertion in `test_shellcheck_norc_and_batches` (`tests/test_engines.py:166-178`) stays valid; add this as a sibling test.

### `test_shellcheck_applicable_with_only_extensionless_scripts`
- `REGISTRY["shellcheck"].applicable(inventory(target), options)` is true.
- Through `execute(ScanOptions(target, engines="shellcheck"))` with the executable missing, the row is `failed/not_installed`, not `not_applicable`.
- Under `auto`, the same setup gives `skipped/not_installed`.
- Follow the pattern at `tests/test_engines.py:390-405`.

### `test_shebang_probe_is_lazy`
- `inventory()` never calls `_shell_shebang`; check with `mock.patch.object`.
- `inventory` output (`paths`, `names`, `suffixes`) is unchanged for a tree with extensionless scripts.
- `_shell_shebang` is called once per file across repeated `_shellcheck_files` calls (the cache works).

### `test_shebang_probe_rejects_special_files`
- Mock `os.lstat` (filtered by path) to return `S_IFCHR`. Assert `os.open` is never called for that path and the file is not selected.
- Mock `os.open` to raise `OSError(errno.ELOOP)`. Assert the file is not selected.
- Mock an `fstat` whose inode differs from the `lstat` result. Assert the file is not selected.

### `test_shebang_probe_fifo_does_not_block`
- Guard with `skipUnless(hasattr(os, "mkfifo"))`.
- Create an extensionless FIFO and run `_shellcheck_files(inventory(target))` in a thread with `join(timeout=5)`.
- Assert the thread finished and the FIFO is not selected. A regression then fails the test instead of hanging the suite.

### `test_shebang_text_not_in_diagnostics`
- Put a unique marker after the interpreter, for example `#!/bin/sh # CANARY123`.
- Run `execute` with the ShellCheck executable missing.
- Assert the marker does not appear in the serialized JSON meta or diagnostics.

### Live tests
In `tests/test_live_engines.py`, near `test_bandit_and_shellcheck` (line 143), using the pinned ShellCheck 0.11.0 (`engines.lock.json:28-35`):
- An extensionless `hooks/pre-commit` with `#!/usr/bin/env bash` and `echo $HOME` gives an SC2086 finding with path `hooks/pre-commit`, and the engine row is `complete`, not `skipped`.
- An extensionless `#!/usr/bin/env -S bash -e` file and a CRLF `#!/bin/sh` file give a row that is not `partial`, with no unexpected codes kept.
- **Acceptance gate:** if 0.11.0 mis-parses `env -S` (for example SC1008 or the wrong dialect), remove `-S` support from `_shell_shebang` and move those fixtures to "not selected". I could not verify this, because ShellCheck is not installed in this environment.

### Existing tests and WebUI
- `tests/test_pipeline.py:130-131` (demo ShellCheck row `skipped/not_applicable`) and `tests/test_live_engines.py:162` must still pass. The demo and `examples/` contain no extensionless shebang files.
- No WebUI change, so no vitest.

## Docs
- **`docs/integrations.md:39`** ("Runs when the target has"): add "or an extensionless regular file whose first line is a `sh`/`bash`/`dash`/`ksh` shebang (direct or via `env`; first 256 bytes; symlinks and special files skipped; `zsh`, `busybox` and extensionless `bats` not selected)".
- **`docs/detection-rules.md:119`**: make the same change to "CRAB passes `.sh`, `.bash`, `.ksh` and `.bats` files…". The original plan missed this file.
- **`docs/gap-analysis.md:21`**: remove "shebang-only" from the missing list. Keep the here-document and intentional-splitting fixtures as missing. Update the evidence column (for example "one live fixture" becomes two).
- **`docs/coverage.md:16`** (Bash row): mention shebang-only selection.
- **`docs/roadmap.md`**: the migration note described above.

## Verification
```
python -m pip install -e '.[docx,server,dev]'
python -m unittest tests.test_engines -v
python -m unittest discover -s tests -v
# manual: a temp dir that contains only hooks/pre-commit ("#!/usr/bin/env bash\necho $HOME\n")
crab-risk-scan scan <tmpdir> --engines shellcheck --format json ; echo $?
crab-risk-scan scan <tmpdir> --format json ; echo $?   # auto
```
- With `--engines shellcheck`, the row is `complete` with an SC2086 finding at `hooks/pre-commit`. Without ShellCheck it is `failed/not_installed` with exit 2.
- Under `auto` without ShellCheck, it is `skipped/not_installed` with exit 0.
- Run the demo as AGENTS.md describes and compare its JSON and exit status with the output before the change. They should be unchanged; treat any difference as a regression.
- Install CRAB outside the target checkout and run the installed entry point from outside it.

## Risks
- **Special files:** never opened, because `lstat` rejects anything that is not `S_ISREG`. A file swapped after the check is caught by `O_NONBLOCK` plus the `fstat` checks for type and inode.
- **Symlink races:** `O_NOFOLLOW` covers only the last path component. If a parent directory is swapped for a symlink after `os.walk`'s check (`engines.py:579`), the race is not closed. The impact is low: the probe yields one bool, and ShellCheck opens the path itself anyway. Document this rather than claiming the race is closed.
- **Windows:** `O_NOFOLLOW` and `O_NONBLOCK` fall back to 0, so protection relies on `lstat`. `O_BINARY` keeps byte semantics.
- **Cost:** one `lstat`, open and read of at most 256 bytes per extensionless file, only when ShellCheck is evaluated, and at most once per scan. The total is bounded by `FILE_LIMIT` (`engines.py:56`).
- **Gate changes:** new findings, `partial` results, and exit 2 under `all` or an explicit engine name without ShellCheck. These are documented in the migration note.
- **PR #170** (`issue-92-engine-integrity`, the only open PR) also touches `engines.py`: `run_engines` around 990-1000 (`inventory_truncated`) and line 1328. It also touches `docs/roadmap.md` (lines 18-20), `docs/integrations.md` and `tests/test_live_engines.py` (after line 162).
  - This plan leaves the `inventory(target)` call sites alone, so the code conflict should stay small. Textual conflicts are likely in `roadmap.md` and the live tests.
  - Rebase after #170 lands. The lazy probe must keep using `files.paths` so that a truncated inventory stays consistent.

## Key files
- `/home/user/crab-risk-scan/crab_risk_scan/engines.py` (56, 94-95, 562-594, 664-665, 724-729, 831-832, 950-964, 990, 1328)
- `/home/user/crab-risk-scan/crab_risk_scan/rawreports.py` (20, 115-138: the safe-open pattern to follow)
- `/home/user/crab-risk-scan/crab_risk_scan/adapters.py` (342-353, no change)
- `/home/user/crab-risk-scan/tests/test_engines.py` (166-178, 390-405)
- `/home/user/crab-risk-scan/tests/test_live_engines.py` (143-163)
- `/home/user/crab-risk-scan/tests/test_pipeline.py` (118-134)
- `/home/user/crab-risk-scan/docs/integrations.md:39`
- `/home/user/crab-risk-scan/docs/detection-rules.md:119`
- `/home/user/crab-risk-scan/docs/gap-analysis.md:21`
- `/home/user/crab-risk-scan/docs/coverage.md:16`
- `/home/user/crab-risk-scan/docs/roadmap.md:17`

## Critique summary

### Accepted
1. **Missed doc:** `docs/detection-rules.md:119` was not in the original plan. It is now listed.
2. **Eager probe:** probing in `inventory` cost I/O for scans that never use ShellCheck, including OSV database updates. Replaced by a lazy, cached probe on `Files`.
3. **Unsafe open order:** the original opened the file before checking its type and omitted `O_BINARY`. Replaced with the repository's `lstat` → `O_NOFOLLOW` open → `fstat` pattern, plus an inode match. The parent-directory race is now stated rather than claimed closed.
4. **Shebang parsing gaps:** `#! /bin/sh` was not handled, strict ASCII decoding rejected valid non-ASCII trailers, and `env` options that take an argument (`-u`, `-C`, `-P`), `--` and packed `-Sbash` were mishandled.
   - The busybox exclusion was justified with a non sequitur; it now has its own reason.
   - The `bats` gap and the 256-byte policy are now documented as CRAB choices.
5. **Ordering and dedup:** the "inventory order" claim was false, and the dedup merge and its test could never trigger. Replaced by a single pass that keeps inventory order; the vacuous test is dropped.
6. **PR #170 conflict understated:** it also touches `roadmap.md` at the exact insertion point, plus `integrations.md` and the live tests. The note now goes at the end of the section, with a rebase after #170 lands.
7. **Weak or missing tests:** added a special-file test with mocks, an `ELOOP` test, a FIFO test with a timeout, a laziness test, an unchanged-inventory test, a diagnostics no-leak test, and live gates for `env -S` and CRLF. The no-op symlink test is dropped.

### Rejected or adjusted
- **"Probe only when `shellcheck` is in names":** not adopted. The lazy cache achieves the same without threading engine names into `inventory`.
- **Treating `busybox` like `env`:** deferred, not adopted. It is outside the issue's ask, and ShellCheck support is unverified.
