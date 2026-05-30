import assert from "node:assert/strict";
import test from "node:test";

import {
  POLICY_DECISION,
  POLICY_MODE,
  createPolicyService,
  stripRawContent,
  trustedPrincipalKey
} from "../src/index.js";

const NOW = new Date("2026-05-29T00:00:00.000Z");

test("allows trusted users in trusted-user mode with metadata-only output", () => {
  const service = createPolicyService({
    trustedPrincipals: new Set(["tenant_001:user_001"]),
    clock: () => NOW,
    idGenerator: () => "policy_001"
  });

  const decision = service.evaluate({
    tenantId: "tenant_001",
    userId: "user_001",
    requestId: "req_001",
    correlationId: "corr_001",
    subjectKind: "assistant_command",
    prompt: "do not retain this",
    metadata: {
      sessionId: "session_001",
      provider: "openai",
      documentText: "do not retain this either",
      context: { text: "drop nested content" }
    }
  });

  assert.equal(decision.decision, POLICY_DECISION.ALLOW);
  assert.equal(decision.reasonCode, "TRUSTED_USER_MODE");
  assert.deepEqual(decision.metadata, {
    sessionId: "session_001",
    provider: "openai"
  });
  assert.equal(JSON.stringify(decision).includes("do not retain"), false);
});

test("blocks users outside the trusted allow list", () => {
  const service = createPolicyService({
    trustedPrincipals: new Set(["tenant_001:user_001"]),
    clock: () => NOW,
    idGenerator: () => "policy_002"
  });

  const decision = service.evaluate({
    tenantId: "tenant_001",
    userId: "user_002",
    requestId: "req_002",
    correlationId: "corr_002",
    subjectKind: "assistant_command"
  });

  assert.equal(decision.decision, POLICY_DECISION.BLOCK);
  assert.equal(decision.reasonCode, "TENANT_USER_NOT_TRUSTED");
});

test("trusted principals are scoped by tenant and user", () => {
  const service = createPolicyService({
    trustedPrincipals: new Set([trustedPrincipalKey({ tenantId: "tenant_001", userId: "user_001" })]),
    clock: () => NOW,
    idGenerator: () => "policy_002b"
  });

  const decision = service.evaluate({
    tenantId: "tenant_002",
    userId: "user_001",
    requestId: "req_002b",
    correlationId: "corr_002b",
    subjectKind: "assistant_command"
  });

  assert.equal(decision.decision, POLICY_DECISION.BLOCK);
  assert.equal(decision.reasonCode, "TENANT_USER_NOT_TRUSTED");
});

test("blocks public or untrusted mode until real policy checks exist", () => {
  const service = createPolicyService({
    mode: POLICY_MODE.PUBLIC_UNTRUSTED,
    trustedPrincipals: new Set(["tenant_001:user_001"]),
    clock: () => NOW,
    idGenerator: () => "policy_003"
  });

  const decision = service.evaluate({
    tenantId: "tenant_001",
    userId: "user_001",
    requestId: "req_003",
    correlationId: "corr_003",
    subjectKind: "assistant_command"
  });

  assert.equal(decision.decision, POLICY_DECISION.BLOCK);
  assert.equal(decision.reasonCode, "PUBLIC_POLICY_NOT_CONFIGURED");
});

test("allowlists scalar metadata and drops raw or unknown content fields", () => {
  assert.deepEqual(stripRawContent({
    sessionId: "session_001",
    resourceId: "doc_001",
    provider: "openai",
    context: { text: "remove me" },
    messages: [{ content: "remove me too" }],
    selectedText: "remove me also"
  }), {
    sessionId: "session_001",
    resourceId: "doc_001",
    provider: "openai"
  });
});

test("rejects non-object metadata and invalid dependency configuration", () => {
  assert.throws(() => stripRawContent("raw text"), /metadata/u);
  assert.throws(() => createPolicyService({ trustedPrincipals: [] }), /trustedPrincipals/u);
  assert.throws(() => createPolicyService({ clock: "not a clock" }), /clock/u);
  assert.throws(() => createPolicyService({ idGenerator: "not a generator" }), /idGenerator/u);
});

test("requires metadata needed for audit decisions", () => {
  const service = createPolicyService();
  assert.throws(() => service.evaluate({
    tenantId: "tenant_001",
    userId: " ",
    requestId: "req_004",
    correlationId: "corr_004",
    subjectKind: "assistant_command"
  }), /userId/u);
});
