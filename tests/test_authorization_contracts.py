from datetime import UTC, datetime
from pathlib import Path

import pytest
from perennial_authorization_contracts import ActionEnvelope, ActionReceipt, ApprovalDecision, content_digest
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]


def tool_action():
    return ActionEnvelope.model_validate_json(
        (ROOT / "packages/contracts/examples/tool_action.json").read_text()
    )


def test_pending_has_no_terminal_decision():
    item = tool_action()
    dec = ApprovalDecision(
        decision_id="d1",
        request_id=item.request_id,
        action_sha256=content_digest(item),
        state="approved",
        decided_by="human_demo",
        decided_at=datetime.now(UTC),
        reason="reviewed",
    )
    with pytest.raises(ValidationError):
        ActionReceipt(
            request_id=item.request_id,
            action_sha256=content_digest(item),
            revision=1,
            state="pending",
            decision=dec,
        )


def test_terminal_requires_matching_decision():
    item = tool_action()
    with pytest.raises(ValidationError):
        ActionReceipt(
            request_id=item.request_id, action_sha256=content_digest(item), revision=2, state="approved"
        )


def test_pinned_aap_requires_finite_review_and_consume():
    text = (ROOT / "src/perennial_authorization/providers/aap_openapi.yaml").read_text()
    assert "required: [tool, arguments, timeout]" in text
    assert "/v1/requests/{id}/consume:" in text
    assert "expires_at" in text
