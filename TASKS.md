# Task Breakdown

Update this file as implementation progresses. Check off completed tasks in the same change that implements or verifies them.

Canonical source: `../ai-assist-architecture/implementation-task-breakdown.md`.

Cross-cutting `SAFE-*`, `OPS-*`, and `E2E-*` entries listed below are policy-service-specific decompositions of the workspace tasks. They cover this repo's policy decision, metadata-only audit, fail-closed, and verification responsibilities only.

Relevant LLD:

- `../ai-assist-architecture/lld-operations-safety.md`

## Completed Local Bootstrap

- [x] Create dependency-light Node.js ESM package for the policy decision boundary.
- [x] SAFE-001: Make trusted-user MVP posture explicit in code by requiring trusted principals for allow decisions.
- [x] SAFE-002: Implement MVP allow/stub policy service with stable `ALLOW` and `BLOCK` outcomes.
- [x] SAFE-002: Fail closed for public or untrusted mode until real policy checks exist.
- [x] OPS-003: Return metadata-only decision records and strip raw prompt, document, selected-text, nested context, model response, screenshot, OCR, accessibility tree, provider key, and OAuth token fields from policy output.
- [x] Add unit tests for trusted allow, untrusted block, tenant/user scoping, public-mode fail closed, metadata allowlisting, required audit fields, and invalid configuration.
- [x] Reach at least 95% line coverage.
- [x] Document test and coverage commands in `README.md`.
- [x] Ignore local prompts, feedback, coverage output, dependencies, and build artifacts.

## Architecture Tasks Pending

- Approved direction: migrate from the temporary Node.js ESM bootstrap to Python.
- Migration gate: Do not continue broad new feature work until the Python migration is completed or explicitly deferred.
- [x] REPO-001: Decide final language, runtime, package manager, framework, package layout, migration cost, deployment target, and test strategy for this repo.
- [x] REPO-002: Migrate policy service to a Python package layout with equivalent trusted-user MVP decisions, fail-closed behavior, metadata-only audit output, tests, coverage workflow, and repo docs.
- [ ] SAFE-001: Document product terms or acceptable-use requirement before broader distribution.
- [ ] SAFE-002: Define and implement the production policy-check interface used before provider calls and proposed action creation.
- [ ] SAFE-002: Add blocked-request metadata model with `tenantId`, `userId`, `requestId`, `correlationId`, policy category, decision, and timestamp, with no raw content by default.
- [ ] SAFE-002: Add stable policy error outcome for dependency or classifier failures.
- [ ] OPS-002: Design integration points for public-launch tenant/user app-level rate limits, tenant suspension, and repeated violation handling.
- [ ] OPS-003: Add metadata-only audit/event contract for policy decisions.
- [ ] OPS-004: Add metrics and alerts for policy blocks, policy errors, repeated violations, and configuration failures.
- [ ] E2E-005: Verify policy-related logs and blocked decisions exclude raw prompts, document text, model responses, secrets, screenshots, OCR, and accessibility-tree content.
- [ ] Add integration tests for orchestration policy calls, trusted allow decisions, fail-closed untrusted/public-mode decisions, and metadata-only audit output.
- [ ] Define deployment pipeline checks for policy config validation, contract compatibility, metadata redaction tests, and required environment gates.
- [ ] Add failure-mode validation for classifier or policy dependency errors, invalid configuration, audit sink failure, and repeated blocked-request handling.

## Future Production Tasks

- [ ] Add inline abuse/classifier checks before provider calls for untrusted users.
- [ ] Add admin or support review workflow only if public-launch policy requires it.
- [ ] Add policy dashboards and runbook links after observability tasks are defined.
