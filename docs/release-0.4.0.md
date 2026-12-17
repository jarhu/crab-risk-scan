# v0.4.0 release preparation and acceptance ledger

**Candidate pending qualification and publication.** This refresh of [#252](https://github.com/jarhu/crab-risk-scan/pull/252) includes [main at 13a1c2f](https://github.com/jarhu/crab-risk-scan/commit/13a1c2f882d8c1198ed9713844f61fca6a233f7c). [Compare with the previous source tag, v0.3.2](https://github.com/jarhu/crab-risk-scan/compare/v0.3.2...13a1c2f882d8c1198ed9713844f61fca6a233f7c). Recheck the final candidate SHA before approving a tag.

## Release decision and milestones

The next release after v0.3.2 is planned as v0.4.0. New features and changes to reporting and operations warrant a minor release. Preserve published tags and historical verification records. The project makes no 1.0 compatibility commitment.

| Active milestone | Scope | Source of open work |
| --- | --- | --- |
| [v0.4.0](https://github.com/jarhu/crab-risk-scan/milestone/11) | Feature release and security qualification | [v0.3.3](https://github.com/jarhu/crab-risk-scan/milestone/12) |
| [v0.4.1](https://github.com/jarhu/crab-risk-scan/milestone/15) | Scan correctness and coverage | [v0.3.4](https://github.com/jarhu/crab-risk-scan/milestone/13) |
| [v0.4.2](https://github.com/jarhu/crab-risk-scan/milestone/16) | Server, WebUI and CI reliability | [v0.3.5](https://github.com/jarhu/crab-risk-scan/milestone/10) |
| [v0.5.0](https://github.com/jarhu/crab-risk-scan/milestone/14) | Detection, policy and operational enhancements | Enhancements previously assigned to v0.4.0 |

The v0.4.0 milestone now tracks [release qualification](https://github.com/jarhu/crab-risk-scan/issues/253). The v0.3.3, v0.3.4 and v0.3.5 milestones were closed after their open work moved. Closed issues retained their original milestones.

The [qualification record](https://github.com/jarhu/crab-risk-scan/issues/253) tracks the reconciliation of thematic milestones #4, #6 and #7. Verify #86 (PR #229) and #88 (PR #232) again on the final candidate.

## Draft release notes (verify at final SHA)

- Offline Docker/OCI archive and multi-platform scans, image reference policies, image secrets, OS lifecycle, layer/base attribution, image baselines, per-image SBOMs and remediation, rendered Compose and saved Docker Bench evidence, build-input and offline signature/provenance checks (#75–#89 where implemented).
- Monorepo ownership and CODEOWNERS, comparable finding history and remediation deadlines (#39–#41).
- Dependency paths, npm/Cargo lockfile derivation, Python reachability evidence and upgrade grouping (#42–#44).
- Optional consented Report Analysis with separate advisory results: OpenAI, Anthropic, Gemini, LiteLLM, OpenRouter and [experimental ChatGPT plan sign-in](analysis-providers.md#chatgpt-plan-sign-in-with-chatgpt) (#60–#66). Original scan findings and gates remain unchanged; ordinary scans remain offline-first. Actual remote eligibility and behavior require qualification.
- Network policy, recorded engine integrity, report-output boundaries, guarded processes, worker hardening and private SQLite storage. Tested guides for system owners, code owners and security teams.
- New release evidence: attested distributions, checksums, manifest and qualified amd64/arm64 scanner/server image digests (#97). Do not advertise verified published artifacts until the evidence job succeeds.
- Managed engine discovery (#93, PRs #249 and #299), engine installation fixes (PR #246) and CIS/OWASP policy profiles (#90, PR #251). Confirm behavior on the final build before including these in public notes.

## Qualification work

[Rehearsal 49380957741](https://github.com/jarhu/crab-risk-scan/actions/runs/49380957741) passed for #301 before this refresh. The following changes are in the refreshed source. Repeat the checks against the final SHA. Record any unresolved risk, evidence, owner and mitigation in #253 before accepting it.

| Area | Included changes | Check before approval |
| --- | --- | --- |
| Access and isolation | #111 (PR #263), #125–#127 (PR #256), #197 and #198 (PR #270) | Check login limits, engine isolation and loopback handling in both CI and worker clients. Retest engine trust and version policy. |
| Comparisons and gates | #195 (PRs #282 and #320), #110 (PRs #271 and #285), #150 (PRs #281 and #302) | Verify credential key continuity and invalid saved report rejection. An explicit severity cutoff excludes unknown severity and records `unknown_below_threshold`. |
| Scan coverage | #137, #235, #236 (PR #255), #130, #148, #151 (PR #262), #108 (PR #258) | Check ignored and development dependencies and Dockerfiles with no explicit final USER. An inherited user can remain unknown. |
| Missing inputs | #131 (PRs #275, #307 and #309), #134 (PRs #274 and #307), #152 (PRs #280 and #302), #142 (PRs #279 and #318) | Check [per-engine lockfiles](integrations.md#lockfile-reconciliation), safe paths on OSV exit 128, Opengrep skip counts, raw replay and partial coverage of unparseable Python. Inspect OSV `unevaluated_manifests` separately because the field alone does not change the exit status. |
| Server evidence | #138 (PRs #276 and #311), #139 (PRs #277 and #312), #140 (PRs #278 and #316), #313 and #314 (PRs #331 and #332), #315 (PRs #344 and #345) | Check rejected snapshot labels on Git jobs and schedules, path revision and branch, WebUI schedule edits that keep a path branch label, archived scan time with current triage, worker cache and job summaries. |
| CI adoption | #120 (PRs #273 and #303), #121 (PRs #272 and #304), #122 (PR #305) and #260 | Exercise cold caches and separate protected GitLab caches. Verify [versioned defaults](ci.md#verifying-a-release) against the public tag, files and images after publication. |
| Test environment | #200 (commit cfa2437) | Retain non-root test coverage. Record skips and required platform checks. |
| Remote analysis | [Experimental ChatGPT plan support](analysis-providers.md#chatgpt-plan-sign-in-with-chatgpt) | Review consent, network isolation, credential storage, JWT verification and original finding preservation. Keep live usage experimental pending real account checks including scope, model discovery, synthetic inference, renewal, quota denial and sign-out. No automatic metered fallback. |

Defer ordinary UX and feature enhancements to v0.4.1, v0.4.2 or v0.5.0 after triage; do not defer confirmed security or false-negative risks solely because of the old milestone. Freeze unrelated features during qualification.

## 16 December integration review

The refresh integrates main into the candidate at 0f8b423. It includes the data-handling correction from #326 and the changes proposed for backport in #329, #333, #334, #338 and #339. The [release gate](https://github.com/jarhu/crab-risk-scan/issues/253) tracks the new run and exact commit. Earlier rehearsals apply only to their own revisions.

The local Opengrep test reported one scanned target and two skipped targets (minified and oversized) with partial coverage and exit 2. Two demo scans produced identical schema-valid JSON with two findings and exit 1. The clean, malformed and mixed fixtures returned 0, 2 and 2. All eight exports passed the synthetic privacy check. WebUI type checking, 126 tests and the build passed.

The GitHub controls check passed for both environments and the tag rules. Repository administrators can bypass the tag rules. No workflow was awaiting approval at this check. Recheck before tagging and obtain maintainer confirmation of the PyPI publisher and the reviewed SHA.

## Upgrade notes

- Back up SQLite/PostgreSQL and configuration; rehearse restore/rollback from actual v0.3.2. Verify migration, history/posture/exception behavior; historic and newer findings may occupy different history streams. Use a protected stable CRAB_CREDENTIAL_KEY across comparable scans.
- Review the [CLI and server migration notes](roadmap.md#cli-migration) for group-based gate counts (#132), path-scoped policy (#156), changes in parser coverage, scan-time reports and checkout labels.
- Upgrade strict schema-validating consumers and receiving server before scanners emitting new optional fields. Recheck baseline identity, coverage, new-only gates and saved reports. New rules and coverage can alter counts and exit codes.
- Review network/engine trust settings and operator-controlled provider configuration. Use synthetic data for smoke tests.
- Versioned CI integrations and WebUI package metadata must match package version. Historical guide transcripts are not evidence of v0.4.0 qualification.

### Database rehearsal

With the candidate's server dependencies installed, run the following from the candidate root. The argument must point to a trusted checkout of v0.3.2 (`37e37cdffc07a6a47713e47c20142484d6b36c04`). The test executes Python from both trees.

```sh
python -I tests/deployment/upgrade.py /path/to/v0.3.2
```

This runs SQLite in a temporary directory. The PostgreSQL job in `test.yml` also uses a disposable PostgreSQL 17 service with `pg_dump` and `pg_restore`. Both paths seed a synthetic report and exception with v0.3.2, back up the old database, migrate, process history and posture, restart and verify the stored data. The old server must refuse the migrated schema and read the restored backup in a separate database. For an actual rollback, stop writers and restore the matching pre-upgrade database, configuration and secrets together. Rehearse that operational procedure separately.

## Previous releases

On 12 December 2026 the [v0.3.0 run](https://github.com/jarhu/crab-risk-scan/actions/runs/47515469425) and [v0.3.2 retry](https://github.com/jarhu/crab-risk-scan/actions/runs/47687566322) were cancelled while awaiting PyPI approval. The v0.3.1 run had already failed. All three releases remain unverified and lack versioned container images. Only v0.3.1 and v0.3.2 have PyPI files. No approval was pending after cancellation.

## Publication rehearsal for #260

The [v0.3.1](https://github.com/jarhu/crab-risk-scan/actions/runs/47667980106) and [v0.3.2](https://github.com/jarhu/crab-risk-scan/actions/runs/47687566322/attempts/1) uploads succeeded. The immediate PyPI lookup returned 404 and blocked both image promotions. On 12 December the four public files matched the original build hashes. Both 0.3.2 image indexes resolved by digest, but neither version tag resolved.

The [v0.4.0 rehearsal](https://github.com/jarhu/crab-risk-scan/actions/runs/48897787367) failed because the data-handling test required historical references to match the new version. The corrected example builds the scanner from the same commit as the action. Local tests with the 0.4.0 wheel and sdist recovered from a missing release, a partial listing, a delayed wheel and an interrupted sdist download. The workflow’s Docker command wrote each of the six tags (`0.4.0`, `0.4` and `latest` for scanner and server) exactly once in a local registry with synthetic multi-architecture indexes. All six resolved to the expected digests. Public verification remains pending.

## Release acceptance (unchecked)

- [ ] Resolve or explicitly disposition release blockers; record owner, rationale and evidence against final main.
- [ ] Review exact candidate SHA; full suite, CodeQL, dependency/security review, WebUI typecheck/tests/build, offline scanner and server smoke (SQLite/PostgreSQL), both Linux architectures; Windows/macOS relevant paths and Python 3.11+.
- [ ] Rehearse Release on release/v0.4.0 without a tag; repeat on final main SHA if different. Record run URLs and evidence; wheel from sdist, pip check, engine lock, image tests, offline import, integrations.
- [ ] Verify release/pypi environment reviewers, v* tag restrictions, bypass permissions and PyPI trusted publisher with authenticated maintainer procedure in docs/ci.md; confirm package visibility.
- [ ] Before tagging, check again for older pending approvals so an old promotion cannot roll back `latest`. Arrange reviewers for staging, PyPI, image promotion and evidence.
- [ ] Review final notes, upgrade/rollback and limitations; approve exact SHA and only then create v0.4.0 tag on main. Never create release manually.
- [ ] Confirm public PyPI wheel/sdist hashes, staged/published multi-arch image indexes/digests, public release assets and attestations. Archive workflow evidence; mark qualified only after evidence job succeeds.
- [ ] Before recommending the template defaults, record successful `verify-pypi`, `images`, both `verify-published` jobs and `evidence` from the same run. Confirm anonymous resolution of `ghcr.io/jarhu/crab-risk-scan:0.4.0` and `ghcr.io/jarhu/crab-risk-scan-server:0.4.0` to the manifest digests.

Follow [release settings](ci.md#release-settings). No release tag, registry promotion or PyPI publication is authorized by this draft.
