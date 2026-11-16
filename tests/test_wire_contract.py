import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from continuum_authorization_contracts import (
    ActionEnvelope,
    ApprovalDecision,
    canonical_bytes,
    content_digest,
    verify_decision_binding,
)
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]


def action():
    return ActionEnvelope.model_validate_json(
        (ROOT / "packages/contracts/examples/action.json").read_text(encoding="utf-8")
    )


def decision(item, **changes):
    values = dict(
        decision_id="decision_demo",
        request_id=item.request_id,
        action_sha256=content_digest(item),
        state="approved",
        decided_by="human_demo",
        decided_at=datetime(2026, 11, 15, tzinfo=UTC),
        reason="Reviewed exact artifact",
    )
    values.update(changes)
    return ApprovalDecision(**values)


def test_golden_bytes_and_digest():
    item = action()
    golden = json.loads((ROOT / "packages/contracts/examples/wire_golden.json").read_text(encoding="utf-8"))
    assert canonical_bytes(item).decode() == golden["canonical_utf8"]
    assert content_digest(item) == golden["sha256"]


def test_default_review_is_nonexpiring():
    assert action().review_deadline is None


def test_exact_approval_binding():
    item = action()
    verify_decision_binding(item, decision(item))


def test_changed_candidate_invalidates_approval():
    item = action()
    changed = ActionEnvelope.model_validate({**item.model_dump(), "candidate_sha256": "b" * 64})
    with pytest.raises(ValueError):
        verify_decision_binding(changed, decision(item))


def test_denial_never_becomes_permission():
    item = action()
    with pytest.raises(PermissionError):
        verify_decision_binding(item, decision(item, state="denied"))


def test_promotion_requires_evidence():
    item = action()
    with pytest.raises(ValidationError):
        ActionEnvelope.model_validate({**item.model_dump(), "evidence": []})


def test_unknown_contract_field_rejected():
    with pytest.raises(ValidationError):
        ActionEnvelope.model_validate({**action().model_dump(), "auto_approve": True})


def test_naive_review_deadline_rejected():
    with pytest.raises(ValidationError):
        ActionEnvelope.model_validate({**action().model_dump(), "review_deadline": datetime(2026, 1, 1)})


def test_late_decision_rejected():
    item = ActionEnvelope.model_validate(
        {**action().model_dump(), "review_deadline": datetime(2026, 11, 14, tzinfo=UTC)}
    )
    with pytest.raises(PermissionError):
        verify_decision_binding(item, decision(item))


def test_nonfinite_json_rejected_by_canonicalizer():
    with pytest.raises(ValueError):
        canonical_bytes({"invalid": float("nan")})


def test_nested_argument_change_changes_digest():
    item = action()
    values = item.model_dump()
    values["payload"]["release"] = "different"
    assert content_digest(ActionEnvelope.model_validate(values)) != content_digest(item)
