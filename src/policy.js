export const POLICY_MODE = Object.freeze({
  TRUSTED_USER: "TRUSTED_USER",
  PUBLIC_UNTRUSTED: "PUBLIC_UNTRUSTED"
});

export const POLICY_DECISION = Object.freeze({
  ALLOW: "ALLOW",
  BLOCK: "BLOCK"
});

const ALLOWED_METADATA_KEYS = Object.freeze([
  "actionId",
  "connector",
  "connectorId",
  "contextMode",
  "idempotencyKey",
  "model",
  "operation",
  "provider",
  "requestRoute",
  "resourceId",
  "sessionId"
]);

export function createPolicyService({
  mode = POLICY_MODE.TRUSTED_USER,
  trustedPrincipals = new Set(),
  clock = () => new Date(),
  idGenerator = () => crypto.randomUUID()
} = {}) {
  if (!Object.values(POLICY_MODE).includes(mode)) {
    throw new TypeError("mode must be a supported policy mode");
  }
  if (!trustedPrincipals || typeof trustedPrincipals.has !== "function") {
    throw new TypeError("trustedPrincipals must be a Set-like object with has()");
  }
  if (typeof clock !== "function") {
    throw new TypeError("clock must be a function");
  }
  if (typeof idGenerator !== "function") {
    throw new TypeError("idGenerator must be a function");
  }

  function evaluate(request) {
    const normalized = normalizeRequest(request);
    const createdAt = clock().toISOString();
    const decisionId = idGenerator("policy_decision");

    if (mode !== POLICY_MODE.TRUSTED_USER) {
      return safeDecision({
        decisionId,
        decision: POLICY_DECISION.BLOCK,
        reasonCode: "PUBLIC_POLICY_NOT_CONFIGURED",
        policyMode: mode,
        createdAt,
        request: normalized
      });
    }

    if (!trustedPrincipals.has(trustedPrincipalKey(normalized))) {
      return safeDecision({
        decisionId,
        decision: POLICY_DECISION.BLOCK,
        reasonCode: "TENANT_USER_NOT_TRUSTED",
        policyMode: mode,
        createdAt,
        request: normalized
      });
    }

    return safeDecision({
      decisionId,
      decision: POLICY_DECISION.ALLOW,
      reasonCode: "TRUSTED_USER_MODE",
      policyMode: mode,
      createdAt,
      request: normalized
    });
  }

  return { evaluate };
}

export function stripRawContent(input) {
  if (!isPlainObject(input)) {
    throw new TypeError("metadata must be an object when provided");
  }
  return Object.fromEntries(
    Object.entries(input)
      .filter(([key, value]) => ALLOWED_METADATA_KEYS.includes(key) && isSafeMetadataValue(value))
  );
}

export function trustedPrincipalKey({ tenantId, userId }) {
  return `${tenantId}:${userId}`;
}

function normalizeRequest(request) {
  if (!isPlainObject(request)) {
    throw new TypeError("request must be an object");
  }
  const required = ["tenantId", "userId", "requestId", "correlationId", "subjectKind"];
  for (const field of required) {
    if (typeof request[field] !== "string" || request[field].trim().length === 0) {
      throw new TypeError(`${field} must be a non-empty string`);
    }
  }
  return {
    tenantId: request.tenantId,
    userId: request.userId,
    requestId: request.requestId,
    correlationId: request.correlationId,
    subjectKind: request.subjectKind,
    metadata: stripRawContent(request.metadata ?? {})
  };
}

function safeDecision({ decisionId, decision, reasonCode, policyMode, createdAt, request }) {
  return {
    decisionId,
    decision,
    reasonCode,
    policyMode,
    createdAt,
    tenantId: request.tenantId,
    userId: request.userId,
    requestId: request.requestId,
    correlationId: request.correlationId,
    subjectKind: request.subjectKind,
    metadata: stripRawContent(request.metadata)
  };
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isSafeMetadataValue(value) {
  return value === null
    || typeof value === "string"
    || typeof value === "number"
    || typeof value === "boolean";
}
