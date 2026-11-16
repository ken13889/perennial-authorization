"""Executable reviewer-queue concurrency coverage (R2-002).

The real ``ui/app.js`` runs in Node's VM with a minimal DOM and individually
controlled fetch completions. String searches cannot verify request ownership.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests/js/review_queue_harness.cjs"
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is required for the UI behavior harness")


def run_harness() -> dict[str, dict]:
    completed = subprocess.run(
        [NODE, str(HARNESS)], capture_output=True, text=True, timeout=120, check=False
    )
    assert completed.returncode == 0, completed.stderr
    return {item["scenario"]: item for item in json.loads(completed.stdout)}


def test_stale_request_cannot_release_the_active_continuation_lock():
    result = run_harness()["duplicateContinuation"]
    # One continuation request while it is pending, and still one after the stale
    # refresh resolves: its cleanup must not clear the newer request's lock.
    assert result["cursorRequestsWhileOnePending"] == 1
    assert result["cursorRequestsAfterStaleResolution"] == 1
    assert result["totalRequests"] == 3
    assert result["renderedReviewIds"] == ["review-b", "review-c"]
    assert result["moreVisibleAfterExhaustion"] is False


def test_stale_response_cannot_append_or_change_continuation_state():
    result = run_harness()["staleSuccess"]
    assert result["renderedReviewIds"] == ["review-b"]
    assert "more reviews may follow" in result["status"]
    assert result["moreVisible"] is True


def test_disconnect_and_reconnect_reset_bounded_navigation():
    result = run_harness()["disconnectReset"]
    assert result["afterDisconnect"] == {"moreVisible": False, "renderedReviewIds": []}
    assert result["reconnectUrl"] == "/v1/reviews?limit=100"


def test_stale_connect_failure_cannot_clear_a_newer_login():
    result = run_harness()["staleConnectFailure"]
    assert result["renderedReviewIds"] == ["review-b"]
    assert result["statusAfterStaleFailure"] == (
        "1 pending review loaded; more reviews may follow."
    )
    assert result["continuationRequested"] is True


def test_request_failing_after_reconnect_cannot_touch_the_new_session():
    result = run_harness()["failureAfterReconnect"]
    assert result["renderedReviewIds"] == ["review-b"]
    assert "stale" not in result["statusAfterStaleFailure"]
    assert "pending review loaded" in result["statusAfterStaleFailure"]


def test_stale_continuation_failure_cannot_change_cursor_or_status():
    result = run_harness()["staleContinuationFailure"]
    assert result["cursorRequestsWhilePending"] == 1
    assert result["statusAfterStaleFailure"] == (
        "1 pending review loaded; more reviews may follow."
    )
    assert result["renderedReviewIds"] == ["review-b", "review-c"]
    assert result["moreVisibleAfterExhaustion"] is False


def test_current_request_failure_stays_visible():
    result = run_harness()["currentFailureVisible"]
    assert result["status"] == "current refresh failed"
