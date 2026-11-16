"""Regenerate the frozen JSON Schemas from the authoritative contract models.

Run from the project root::

    python scripts/export_schemas.py

The output is deterministic (sorted keys, two-space indent, trailing newline) so
``scripts/verify_release.py`` can compare packaged schema bytes with source.
Every schema resolves its references locally through inlined ``$defs``; no
network access, sibling checkout or source path is required to consume them.
"""

from __future__ import annotations

import json
from pathlib import Path

import continuum_authorization_contracts as contracts

SCHEMAS = Path(__file__).resolve().parents[1] / "packages/contracts/schemas"

MODELS = {
    name: getattr(contracts, name)
    for name in (
        "ActionEnvelope",
        "ActionPage",
        "ActionReceipt",
        "Actor",
        "ApprovalDecision",
        "ArtifactRef",
        "ClaimReceipt",
        "ClaimRequest",
        "DispatchStartReceipt",
        "ErrorResponse",
        "ExecutionReceipt",
        "OperationContext",
        "OperationReceipt",
        "ProviderCapabilities",
        "ReviewCommand",
        "RunLink",
        "StrictModel",
    )
}


def render(model: type) -> str:
    return json.dumps(model.model_json_schema(), indent=2, sort_keys=True) + "\n"


def main() -> None:
    SCHEMAS.mkdir(parents=True, exist_ok=True)
    written = []
    for name, model in MODELS.items():
        path = SCHEMAS / f"{name}.schema.json"
        path.write_text(render(model))
        written.append(str(path))
    print(json.dumps({"schemas": written}, indent=2))


if __name__ == "__main__":
    main()
