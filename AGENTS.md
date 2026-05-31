# AGENTS.md

## Repo Purpose

`ai-assist-policy-service` provides the policy decision boundary. MVP is trusted-user allow/stub mode; public or untrusted access requires real policy checks before launch.

## Agent Instructions

- Read `README.md`, `ai-assist-platform-context.md`, and `../ai-assist-architecture/lld-operations-safety.md` before changing behavior.
- Trusted-user mode must be explicit. Do not silently treat it as public-launch safe.
- Public/untrusted mode should block or fail closed until real policy checks, tenant-aware limits, and abuse workflows exist.
- Store and return metadata-only policy decisions. Do not retain raw prompts, document text, model responses, screenshots, OCR, accessibility trees, provider keys, or OAuth tokens.
- Keep policy categories and decision results stable and typed.
- Add tests for trusted allow, untrusted block, metadata allowlisting, required audit fields, and fail-closed invalid configuration.

## Commands

- Run tests with `node --test`.
- `npm` may not be available in this environment; prefer the direct Node command.

## Review Notes

Before committing, review whether any path stores raw content, weakens public-launch gates, or permits untrusted use without explicit controls.

## Commit Messages

All commits in this repo must use this format:

```text
docs/feat/fix/(or another appropriate type): title of change

problem: <description of problem>
solution: <description of solution>
impact: <impact of this change>
reference: <reference to this change in the docs if applicable>
```
