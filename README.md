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

The package is dependency-light Python. `create_policy_service` evaluates metadata-only requests and returns `ALLOW` only for trusted tenant/user principals in trusted-user mode. Public or untrusted operation returns a safe block decision until inline policy checks are implemented.

Callers may pass content fields for future classifier integration, but this MVP implementation intentionally excludes raw prompts, document text, selected text, model responses, screenshots, OCR text, accessibility-tree captures, provider keys, and OAuth tokens from decision output.

Trusted principals are tenant-scoped strings in the form `tenantId:userId`. Decision metadata is allowlisted to known scalar operational fields such as `sessionId`, `resourceId`, `provider`, `connector`, `contextMode`, `actionId`, and `operation`; arbitrary nested metadata is dropped.

The production-oriented repo direction is Python 3.11+ with a `src/ai_assist_policy_service` package layout. Runtime code uses the Python standard library only. Tests use `unittest`; coverage can be generated with the stdlib `trace` module or a future repo-local coverage tool if one is added. Until a packaging backend is selected, local commands run with `PYTHONPATH=src` instead of installing the package.

Trusted-user mode must be configured explicitly with `PolicyMode.TRUSTED_USER`; omitting `mode` is an invalid configuration.

## Task Breakdown

Implementation tasks are tracked in [TASKS.md](TASKS.md). Update the checkboxes there in the same change that implements or verifies a task.

## Testing And Coverage

Run the unit tests with:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

Generate a stdlib coverage report with:

```sh
PYTHONPATH=src python3 -m trace --count --summary --coverdir coverage --module unittest discover -s tests
```

The coverage command writes generated `.cover` files under `coverage/` and prints a text summary. Coverage output, Python caches, dependency folders, and build artifacts are ignored by `.gitignore`.
