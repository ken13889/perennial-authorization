import httpx
import pytest
from typer.testing import CliRunner

from perennial_authorization.cli import main


@pytest.mark.parametrize(
    "command,arguments,suffix",
    [
        ("detail", [], "detail"),
        ("cancel", ["--revision", "1", "--reason", "Withdrawn"], "cancel"),
        ("approve", ["--revision", "1", "--digest", "a" * 64, "--reason", "Reviewed"], "decision"),
        ("deny", ["--revision", "1", "--digest", "a" * 64, "--reason", "Rejected"], "decision"),
    ],
)
def test_cli_preserves_opaque_identifier_and_inspected_revision(monkeypatch, command, arguments, suffix):
    calls = []

    def request(method, path, **kwargs):
        calls.append((method, path, kwargs))
        return {"ok": True}

    monkeypatch.setattr(main, "_request", request)
    result = CliRunner().invoke(main.app, [command, "action/../another", *arguments])
    assert result.exit_code == 0, result.output
    assert calls[0][1] == f"/v1/actions/action%2F..%2Fanother/{suffix}"
    assert str(httpx.Request("GET", "https://example.invalid" + calls[0][1]).url).endswith(calls[0][1])
    if suffix in {"decision", "cancel"}:
        assert calls[0][2]["body"]["expected_revision"] == 1
    assert len(calls) == 1


def test_cli_approval_requires_exact_digest_and_revision():
    result = CliRunner().invoke(main.app, ["approve", "action", "--reason", "Reviewed"])
    assert result.exit_code != 0
