from __future__ import annotations

import json
import math
import unittest
from datetime import UTC, datetime

from ai_assist_policy_service import (  # noqa: E402
    PolicyConfigurationError,
    PolicyDecision,
    PolicyMode,
    PolicyRequest,
    PolicySubjectKind,
    PolicyValidationError,
    create_policy_service,
    strip_raw_content,
    trusted_principal_key,
)


NOW = datetime(2026, 5, 29, tzinfo=UTC)


class PolicyServiceTest(unittest.TestCase):
    def test_allows_trusted_users_in_trusted_user_mode_with_metadata_only_output(self) -> None:
        service = create_policy_service(
            mode=PolicyMode.TRUSTED_USER,
            trusted_principals={"tenant_001:user_001"},
            clock=lambda: NOW,
            id_generator=lambda _prefix: "policy_001",
        )

        decision = service.evaluate(
            {
                "tenantId": "tenant_001",
                "userId": "user_001",
                "requestId": "req_001",
                "correlationId": "corr_001",
                "subjectKind": "assistant_command",
                "prompt": "do not retain this",
                "metadata": {
                    "sessionId": "session_001",
                    "provider": "openai",
                    "documentText": "do not retain this either",
                    "context": {"text": "drop nested content"},
                },
            }
        )

        self.assertEqual(decision.decision, PolicyDecision.ALLOW)
        self.assertEqual(decision.reason_code, "TRUSTED_USER_MODE")
        self.assertEqual(
            decision.to_audit_dict(),
            {
                "decisionId": "policy_001",
                "decision": "ALLOW",
                "reasonCode": "TRUSTED_USER_MODE",
                "policyMode": "TRUSTED_USER",
                "createdAt": "2026-05-29T00:00:00Z",
                "tenantId": "tenant_001",
                "userId": "user_001",
                "requestId": "req_001",
                "correlationId": "corr_001",
                "subjectKind": "assistant_command",
                "metadata": {"sessionId": "session_001", "provider": "openai"},
            },
        )
        self.assertNotIn("do not retain", json.dumps(decision.to_audit_dict()))

    def test_blocks_users_outside_the_trusted_allow_list(self) -> None:
        service = create_policy_service(
            mode=PolicyMode.TRUSTED_USER,
            trusted_principals={"tenant_001:user_001"},
            clock=lambda: NOW,
            id_generator=lambda _prefix: "policy_002",
        )

        decision = service.evaluate(
            {
                "tenantId": "tenant_001",
                "userId": "user_002",
                "requestId": "req_002",
                "correlationId": "corr_002",
                "subjectKind": "assistant_command",
            }
        )

        self.assertEqual(decision.decision, PolicyDecision.BLOCK)
        self.assertEqual(decision.reason_code, "TENANT_USER_NOT_TRUSTED")

    def test_trusted_principals_are_scoped_by_tenant_and_user(self) -> None:
        service = create_policy_service(
            mode=PolicyMode.TRUSTED_USER,
            trusted_principals={trusted_principal_key(_request())},
            clock=lambda: NOW,
            id_generator=lambda _prefix: "policy_002b",
        )

        decision = service.evaluate(
            {
                "tenantId": "tenant_002",
                "userId": "user_001",
                "requestId": "req_002b",
                "correlationId": "corr_002b",
                "subjectKind": "assistant_command",
            }
        )

        self.assertEqual(decision.decision, PolicyDecision.BLOCK)
        self.assertEqual(decision.reason_code, "TENANT_USER_NOT_TRUSTED")

    def test_trusted_user_mode_requires_explicit_mode_and_empty_allow_list_blocks(self) -> None:
        with self.assertRaisesRegex(PolicyConfigurationError, "mode"):
            create_policy_service(trusted_principals={"tenant_001:user_001"})

        service = create_policy_service(
            mode=PolicyMode.TRUSTED_USER,
            clock=lambda: NOW,
            id_generator=lambda _prefix: "policy_002c",
        )

        decision = service.evaluate(_request())

        self.assertEqual(decision.decision, PolicyDecision.BLOCK)
        self.assertEqual(decision.reason_code, "TENANT_USER_NOT_TRUSTED")

    def test_blocks_public_or_untrusted_mode_until_real_policy_checks_exist(self) -> None:
        service = create_policy_service(
            mode=PolicyMode.PUBLIC_UNTRUSTED,
            trusted_principals={"tenant_001:user_001"},
            clock=lambda: NOW,
            id_generator=lambda _prefix: "policy_003",
        )

        decision = service.evaluate(_request())

        self.assertEqual(decision.decision, PolicyDecision.BLOCK)
        self.assertEqual(decision.reason_code, "PUBLIC_POLICY_NOT_CONFIGURED")

    def test_accepts_policy_request_dataclass(self) -> None:
        service = create_policy_service(
            mode=PolicyMode.TRUSTED_USER,
            trusted_principals={"tenant_001:user_001"},
            clock=lambda: NOW,
            id_generator=lambda _prefix: "policy_004",
        )

        decision = service.evaluate(
            PolicyRequest(
                tenant_id="tenant_001",
                user_id="user_001",
                request_id="req_004",
                correlation_id="corr_004",
                subject_kind=PolicySubjectKind.ASSISTANT_COMMAND,
                metadata={"operation": "ask", "rawPrompt": "drop"},
            )
        )

        self.assertEqual(decision.decision, PolicyDecision.ALLOW)
        self.assertEqual(decision.metadata, {"operation": "ask"})

    def test_allowlists_scalar_metadata_and_drops_raw_unknown_or_nested_content_fields(self) -> None:
        self.assertEqual(
            strip_raw_content(
                {
                    "sessionId": "session_001",
                    "resourceId": "doc_001",
                    "provider": "openai",
                    "tokenUsage": 20,
                    "context": {"text": "remove me"},
                    "messages": [{"content": "remove me too"}],
                    "selectedText": "remove me also",
                    "model": math.nan,
                }
            ),
            {
                "sessionId": "session_001",
                "resourceId": "doc_001",
                "provider": "openai",
            },
        )

    def test_rejects_non_mapping_metadata_and_invalid_dependency_configuration(self) -> None:
        with self.assertRaisesRegex(PolicyValidationError, "metadata"):
            strip_raw_content("raw text")  # type: ignore[arg-type]
        with self.assertRaisesRegex(PolicyConfigurationError, "trusted_principals"):
            create_policy_service(mode=PolicyMode.TRUSTED_USER, trusted_principals="tenant_001:user_001")  # type: ignore[arg-type]
        with self.assertRaisesRegex(PolicyConfigurationError, "clock"):
            create_policy_service(mode=PolicyMode.TRUSTED_USER, clock="not a clock")  # type: ignore[arg-type]
        with self.assertRaisesRegex(PolicyConfigurationError, "id_generator"):
            create_policy_service(mode=PolicyMode.TRUSTED_USER, id_generator="not a generator")  # type: ignore[arg-type]
        with self.assertRaisesRegex(PolicyConfigurationError, "mode"):
            create_policy_service(mode="PERMISSIVE")  # type: ignore[arg-type]

    def test_requires_metadata_needed_for_audit_decisions(self) -> None:
        service = create_policy_service(mode=PolicyMode.TRUSTED_USER)

        with self.assertRaisesRegex(PolicyValidationError, "userId"):
            service.evaluate(
                {
                    "tenantId": "tenant_001",
                    "userId": " ",
                    "requestId": "req_005",
                    "correlationId": "corr_005",
                    "subjectKind": "assistant_command",
                }
            )

        with self.assertRaisesRegex(PolicyValidationError, "subjectKind"):
            service.evaluate(
                {
                    "tenantId": "tenant_001",
                    "userId": "user_001",
                    "requestId": "req_006",
                    "correlationId": "corr_006",
                    "subjectKind": "document_text_not_a_policy_category",
                }
            )

    def test_rejects_dependency_outputs_that_would_make_audit_records_invalid(self) -> None:
        with self.assertRaisesRegex(PolicyConfigurationError, "datetime"):
            create_policy_service(mode=PolicyMode.TRUSTED_USER, clock=lambda: "not a datetime").evaluate(_request())  # type: ignore[return-value]

        with self.assertRaisesRegex(PolicyConfigurationError, "id_generator"):
            create_policy_service(mode=PolicyMode.TRUSTED_USER, id_generator=lambda _prefix: " ").evaluate(_request())


def _request() -> dict[str, str]:
    return {
        "tenantId": "tenant_001",
        "userId": "user_001",
        "requestId": "req_001",
        "correlationId": "corr_001",
        "subjectKind": "assistant_command",
    }


if __name__ == "__main__":
    unittest.main()
