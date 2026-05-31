from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from math import isfinite
from typing import Any
from uuid import uuid4


class PolicyMode(StrEnum):
    TRUSTED_USER = "TRUSTED_USER"
    PUBLIC_UNTRUSTED = "PUBLIC_UNTRUSTED"


class PolicyDecision(StrEnum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class PolicySubjectKind(StrEnum):
    ASSISTANT_COMMAND = "assistant_command"
    PROPOSED_ACTION = "proposed_action"


class PolicyConfigurationError(ValueError):
    """Raised when policy service dependencies or modes are not safe to use."""


class PolicyValidationError(ValueError):
    """Raised when a policy request is missing required audit metadata."""


ALLOWED_METADATA_KEYS = frozenset(
    {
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
        "sessionId",
    }
)


@dataclass(frozen=True, slots=True)
class PolicyRequest:
    tenant_id: str
    user_id: str
    request_id: str
    correlation_id: str
    subject_kind: PolicySubjectKind
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PolicyDecisionRecord:
    decision_id: str
    decision: PolicyDecision
    reason_code: str
    policy_mode: PolicyMode
    created_at: str
    tenant_id: str
    user_id: str
    request_id: str
    correlation_id: str
    subject_kind: PolicySubjectKind
    metadata: dict[str, str | int | float | bool | None]

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "decisionId": self.decision_id,
            "decision": self.decision.value,
            "reasonCode": self.reason_code,
            "policyMode": self.policy_mode.value,
            "createdAt": self.created_at,
            "tenantId": self.tenant_id,
            "userId": self.user_id,
            "requestId": self.request_id,
            "correlationId": self.correlation_id,
            "subjectKind": self.subject_kind.value,
            "metadata": dict(self.metadata),
        }


Clock = Callable[[], datetime]
IdGenerator = Callable[[str], str]
ScalarMetadata = str | int | float | bool | None


class PolicyService:
    def __init__(
        self,
        *,
        mode: PolicyMode | str | None = None,
        trusted_principals: Collection[str] | None = None,
        clock: Clock | None = None,
        id_generator: IdGenerator | None = None,
    ) -> None:
        if mode is None:
            raise PolicyConfigurationError("mode must be explicitly configured")
        self._mode = _coerce_policy_mode(mode)
        self._trusted_principals = _validate_trusted_principals(trusted_principals)
        self._clock = clock or _default_clock
        self._id_generator = id_generator or _default_id_generator
        if not callable(self._clock):
            raise PolicyConfigurationError("clock must be callable")
        if not callable(self._id_generator):
            raise PolicyConfigurationError("id_generator must be callable")

    def evaluate(self, request: PolicyRequest | Mapping[str, Any]) -> PolicyDecisionRecord:
        normalized = normalize_request(request)
        created_at = _format_created_at(self._clock())
        decision_id = _non_empty_generated_id(self._id_generator("policy_decision"))

        if self._mode is not PolicyMode.TRUSTED_USER:
            return _safe_decision(
                decision_id=decision_id,
                decision=PolicyDecision.BLOCK,
                reason_code="PUBLIC_POLICY_NOT_CONFIGURED",
                policy_mode=self._mode,
                created_at=created_at,
                request=normalized,
            )

        if trusted_principal_key(normalized) not in self._trusted_principals:
            return _safe_decision(
                decision_id=decision_id,
                decision=PolicyDecision.BLOCK,
                reason_code="TENANT_USER_NOT_TRUSTED",
                policy_mode=self._mode,
                created_at=created_at,
                request=normalized,
            )

        return _safe_decision(
            decision_id=decision_id,
            decision=PolicyDecision.ALLOW,
            reason_code="TRUSTED_USER_MODE",
            policy_mode=self._mode,
            created_at=created_at,
            request=normalized,
        )


def create_policy_service(
    *,
    mode: PolicyMode | str | None = None,
    trusted_principals: Collection[str] | None = None,
    clock: Clock | None = None,
    id_generator: IdGenerator | None = None,
) -> PolicyService:
    return PolicyService(
        mode=mode,
        trusted_principals=trusted_principals,
        clock=clock,
        id_generator=id_generator,
    )


def normalize_request(request: PolicyRequest | Mapping[str, Any]) -> PolicyRequest:
    if isinstance(request, PolicyRequest):
        values = {
            "tenant_id": request.tenant_id,
            "user_id": request.user_id,
            "request_id": request.request_id,
            "correlation_id": request.correlation_id,
            "subject_kind": request.subject_kind,
            "metadata": request.metadata,
        }
    elif isinstance(request, Mapping):
        values = {
            "tenant_id": request.get("tenantId", request.get("tenant_id")),
            "user_id": request.get("userId", request.get("user_id")),
            "request_id": request.get("requestId", request.get("request_id")),
            "correlation_id": request.get("correlationId", request.get("correlation_id")),
            "subject_kind": request.get("subjectKind", request.get("subject_kind")),
            "metadata": request.get("metadata", {}),
        }
    else:
        raise PolicyValidationError("request must be a mapping or PolicyRequest")

    return PolicyRequest(
        tenant_id=_required_non_empty_string(values["tenant_id"], "tenantId"),
        user_id=_required_non_empty_string(values["user_id"], "userId"),
        request_id=_required_non_empty_string(values["request_id"], "requestId"),
        correlation_id=_required_non_empty_string(values["correlation_id"], "correlationId"),
        subject_kind=_coerce_subject_kind(_required_non_empty_string(values["subject_kind"], "subjectKind")),
        metadata=strip_raw_content(values["metadata"]),
    )


def strip_raw_content(metadata: Mapping[str, Any]) -> dict[str, ScalarMetadata]:
    if not isinstance(metadata, Mapping):
        raise PolicyValidationError("metadata must be a mapping when provided")

    return {
        key: value
        for key, value in metadata.items()
        if key in ALLOWED_METADATA_KEYS and _is_safe_metadata_value(value)
    }


def trusted_principal_key(request: PolicyRequest | Mapping[str, Any]) -> str:
    normalized = normalize_request(request) if not isinstance(request, PolicyRequest) else request
    return f"{normalized.tenant_id}:{normalized.user_id}"


def _safe_decision(
    *,
    decision_id: str,
    decision: PolicyDecision,
    reason_code: str,
    policy_mode: PolicyMode,
    created_at: str,
    request: PolicyRequest,
) -> PolicyDecisionRecord:
    return PolicyDecisionRecord(
        decision_id=decision_id,
        decision=decision,
        reason_code=reason_code,
        policy_mode=policy_mode,
        created_at=created_at,
        tenant_id=request.tenant_id,
        user_id=request.user_id,
        request_id=request.request_id,
        correlation_id=request.correlation_id,
        subject_kind=request.subject_kind,
        metadata=strip_raw_content(request.metadata),
    )


def _coerce_policy_mode(mode: PolicyMode | str) -> PolicyMode:
    try:
        return PolicyMode(mode)
    except ValueError as exc:
        raise PolicyConfigurationError("mode must be a supported policy mode") from exc


def _coerce_subject_kind(subject_kind: PolicySubjectKind | str) -> PolicySubjectKind:
    try:
        return PolicySubjectKind(subject_kind)
    except ValueError as exc:
        raise PolicyValidationError("subjectKind must be a supported policy subject kind") from exc


def _validate_trusted_principals(trusted_principals: Collection[str] | None) -> frozenset[str]:
    if trusted_principals is None:
        return frozenset()
    if isinstance(trusted_principals, str) or not isinstance(trusted_principals, Collection):
        raise PolicyConfigurationError("trusted_principals must be a collection of strings")
    if not all(isinstance(principal, str) and principal.strip() for principal in trusted_principals):
        raise PolicyConfigurationError("trusted_principals must contain only non-empty strings")
    return frozenset(trusted_principals)


def _required_non_empty_string(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyValidationError(f"{field_name} must be a non-empty string")
    return value


def _is_safe_metadata_value(value: Any) -> bool:
    if value is None or isinstance(value, str | bool):
        return True
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return isfinite(value)
    return False


def _format_created_at(value: datetime) -> str:
    if not isinstance(value, datetime):
        raise PolicyConfigurationError("clock must return a datetime")
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _non_empty_generated_id(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyConfigurationError("id_generator must return a non-empty string")
    return value


def _default_clock() -> datetime:
    return datetime.now(UTC)


def _default_id_generator(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex}"
