# ai-assist-policy-service

Trusted-user policy decision boundary for the AI Assist Platform MVP.

## Boundary

This service owns:

- The explicit policy decision interface.
- Trusted-user allow/stub behavior for the MVP.
- Metadata-only decision records.
- The public-launch gate that blocks untrusted mode until real checks exist.

This service does not own:

- Product authentication.
- Rate-limit infrastructure.
- Prompt construction.
- Provider or connector calls.
- Raw-content retention.

## Current Implementation

The package is dependency-light Node.js ESM. `createPolicyService` evaluates metadata-only requests and returns `ALLOW` only for trusted tenant/user principals in trusted-user mode. Public or untrusted operation returns a safe block decision until inline policy checks are implemented.

Callers may pass content fields for future classifier integration, but this MVP implementation intentionally excludes raw prompts, document text, selected text, model responses, screenshots, OCR text, accessibility-tree captures, provider keys, and OAuth tokens from decision output.

Trusted principals are tenant-scoped strings in the form `tenantId:userId`. Decision metadata is allowlisted to known scalar operational fields such as `sessionId`, `resourceId`, `provider`, `connector`, `contextMode`, `actionId`, and `operation`; arbitrary nested metadata is dropped.

## Task Breakdown

Implementation tasks are tracked in [TASKS.md](TASKS.md). Update the checkboxes there in the same change that implements or verifies a task.

## Testing And Coverage

Run the unit tests with either command:

```sh
node --test
npm test
```

View the built-in coverage report in the terminal:

```sh
node --experimental-test-coverage --test
npm run coverage
```

The coverage command uses Node's built-in test runner and prints a text report. If later tooling writes HTML, LCOV, TAP, JUnit, or build output, those generated paths are ignored by `.gitignore`.
