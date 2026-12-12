# v0.4.0 release preparation and acceptance ledger

**Proposed candidate; NOT qualified or published.** Last release v0.3.2 (2026-12-06). Analysis snapshot 2026-12-12: [main b002093](https://github.com/jarhu/crab-risk-scan/commit/b002093fcd52d6978a9d5b2b3822ccb1b1eef2bf). [Compare v0.3.2 with main](https://github.com/jarhu/crab-risk-scan/compare/v0.3.2...main). Refresh against the final candidate SHA.

## Release decision and milestones

The next release after v0.3.2 is planned as v0.4.0. New features and changes to reporting and operations warrant a minor release. Preserve published tags and historical verification records. The project makes no 1.0 compatibility commitment.

| Active milestone | Scope | Source of open work |
| --- | --- | --- |
| [v0.4.0](https://github.com/jarhu/crab-risk-scan/milestone/11) | Feature release and security qualification | [v0.3.3](https://github.com/jarhu/crab-risk-scan/milestone/12) |
| [v0.4.1](https://github.com/jarhu/crab-risk-scan/milestone/15) | Scan correctness and coverage | [v0.3.4](https://github.com/jarhu/crab-risk-scan/milestone/13) |
| [v0.4.2](https://github.com/jarhu/crab-risk-scan/milestone/16) | Server, WebUI and CI reliability | [v0.3.5](https://github.com/jarhu/crab-risk-scan/milestone/10) |
| [v0.5.0](https://github.com/jarhu/crab-risk-scan/milestone/14) | Detection, policy and operational enhancements | Enhancements previously assigned to v0.4.0 |

The v0.4.0 milestone now tracks [release qualification](https://github.com/jarhu/crab-risk-scan/issues/253). The v0.3.3, v0.3.4 and v0.3.5 milestones were closed after their open work moved. Closed issues retained their original milestones.

Keep thematic milestones #2–#7 and #9; reconcile #4 (issue search and milestone counters disagree), #6 and #7 (zero open issues) before closing. Verify #86 and #88 against merged implementations and acceptance criteria. Leave #90 and #93 open until corresponding PRs are reviewed and merged. #100 is not by itself a release gate unless it finds an unacceptable risk. #1 and #8 are historical.

## Draft release notes (verify at final SHA)

- Offline Docker/OCI archive and multi-platform scans, image reference policies, image secrets, OS lifecycle, layer/base attribution, image baselines, per-image SBOMs and remediation, rendered Compose and saved Docker Bench evidence, build-input and offline signature/provenance checks (#75–#89 where implemented).
- Monorepo ownership and CODEOWNERS, comparable finding history and remediation deadlines (#39–#41).
- Dependency paths, npm/Cargo lockfile derivation, Python reachability evidence and upgrade grouping (#42–#44).
- Optional consented Report Analysis with separate advisory results: OpenAI, Anthropic, Gemini, LiteLLM, OpenRouter and ChatGPT plan sign-in (#60–#66). Original scan findings and gates remain unchanged; ordinary scans remain offline-first. Actual remote eligibility and behavior require qualification.
- Network policy, recorded engine integrity, report-output boundaries, guarded processes, worker hardening and private SQLite storage. Tested guides for system owners, code owners and security teams.
- New release evidence: attested distributions, checksums, manifest and qualified amd64/arm64 scanner/server image digests (#97). Do not advertise verified published artifacts until the evidence job succeeds.

Do not list open CIS/OWASP profile PR #251 or engine discovery policy PR #249 as released until merged and qualified. PR #246 is an open engine-installation security fix.

## Blocking work

Reproduce and resolve, or explicitly disposition with evidence, owner and mitigation; no unaccepted high-impact security or misleading gate/coverage behavior may ship.

| Area | Issues / PRs |
| --- | --- |
| Authentication, secrets and filesystem isolation | #111, #126, #197, #198, PR #246, #93 / PR #249 |
| Incorrect resolved findings, false clean reports or gates | #195, #137, #110, #150, #130; assess #125, #127, #131, #134, #148, #151, #152, #140 for silent missing coverage |
| Common scan failures and version-dependent diagnostics | #108, #235, #236; assess #142 |
| Delivery / CI usability | #120, #121, #122, [#260](https://github.com/jarhu/crab-risk-scan/issues/260). Assess #138 and #139 for misleading evidence. |
| Test environment | #200: verify non-root behavior and document root-only skips |
| Remote features | Verify provider consent, network isolation and original finding preservation. Review actual #226 changes and test real ChatGPT sign-in, scope, model discovery, synthetic inference, renewal, quota denial and sign-out. Verify supported platforms, credential storage, JWT verification and documented limitations. If unavailable, decide on disabling unsupported behavior or explicitly marking experimental scope. No automatic metered fallback. |

Defer ordinary UX and feature enhancements to v0.4.1, v0.4.2 or v0.5.0 after triage; do not defer confirmed security or false-negative risks solely because of the old milestone. Freeze unrelated features during qualification.

## Upgrade notes

- Back up SQLite/PostgreSQL and configuration; rehearse restore/rollback from actual v0.3.2. Verify migration, history/posture/exception behavior; historic and newer findings may occupy different history streams. Use a protected stable CRAB_CREDENTIAL_KEY across comparable scans.
- Upgrade strict schema-validating consumers and receiving server before scanners emitting new optional fields. Recheck baseline identity, coverage, new-only gates and saved reports. New rules and coverage can alter counts and exit codes.
- Review network/engine trust settings and operator-controlled provider configuration. Use synthetic data for smoke tests.
- Versioned CI integrations and WebUI package metadata must match package version. Historical guide transcripts are not evidence of v0.4.0 qualification.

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
