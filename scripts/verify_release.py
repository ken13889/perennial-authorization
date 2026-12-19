"""Verify frozen contracts and the distributable package resources, without network."""

from __future__ import annotations

import hashlib
import json
import sys
import tomllib
import zipfile
from pathlib import Path

from perennial_authorization_contracts import ActionEnvelope, canonical_bytes, content_digest

ROOT = Path(__file__).resolve().parents[1]

# The baseline keys are the shared handoff paths. They intentionally differ from
# the namespaced wheel layout; every declared entry must still be verified.
BASELINE_SOURCES = {
    "INTEGRATION.md": ROOT / "docs/INTEGRATION.md",
    "contracts/interop_v1.py": ROOT / "packages/contracts/src/perennial_authorization_contracts/interop_v1.py",
    "contracts/authorization_api_v1.py": (
        ROOT / "packages/contracts/src/perennial_authorization_contracts/authorization_api_v1.py"
    ),
    "examples/action.json": ROOT / "packages/contracts/examples/action.json",
    "examples/wire_golden.json": ROOT / "packages/contracts/examples/wire_golden.json",
}


def project_version(path: Path) -> str:
    return str(tomllib.loads(path.read_text())["project"]["version"])


def main() -> None:
    contracts = ROOT / "packages/contracts"
    baseline = json.loads((contracts / "INTEROP_BASELINE.json").read_text())
    assert set(BASELINE_SOURCES) == set(baseline), "Baseline entries and verifier paths must match exactly"
    for name, path in BASELINE_SOURCES.items():
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert digest == baseline[name], (
            f"Frozen baseline drift: {name} is {digest}, expected {baseline[name]}"
        )
    action = ActionEnvelope.model_validate_json((contracts / "examples/action.json").read_bytes())
    golden = json.loads((contracts / "examples/wire_golden.json").read_text())
    assert canonical_bytes(action).decode() == golden["canonical_utf8"]
    assert content_digest(action) == golden["sha256"]
    core_version = project_version(ROOT / "pyproject.toml")
    contracts_version = project_version(contracts / "pyproject.toml")
    dependency = f"perennial-authorization-contracts=={contracts_version}"
    assert dependency in (ROOT / "pyproject.toml").read_text(), "Core must pin the built contracts version"
    required = {
        "perennial_authorization": {
            "perennial_authorization/ui/index.html",
            "perennial_authorization/ui/app.js",
            "perennial_authorization/ui/style.css",
            "perennial_authorization/providers/aap_openapi.yaml",
            "perennial_authorization/providers/AAP-LICENSE.txt",
            "perennial_authorization/persistence/migrations/schema_v1.py",
            "perennial_authorization/persistence/migrations/versions/0001_initial.py",
            "perennial_authorization/persistence/migrations/versions/0002_worker_indexes.py",
        },
        "perennial_authorization_contracts": {
            "perennial_authorization_contracts/interop_v1.py",
            "perennial_authorization_contracts/authorization_api_v1.py",
            "perennial_authorization_contracts/schemas/ActionEnvelope.schema.json",
            "perennial_authorization_contracts/schemas/ActionPage.schema.json",
            "perennial_authorization_contracts/schemas/DispatchStartReceipt.schema.json",
            "perennial_authorization_contracts/examples/wire_golden.json",
            "perennial_authorization_contracts/INTEROP_BASELINE.json",
            "perennial_authorization_contracts/BASELINE_AMENDMENTS.md",
        },
    }
    versions = {"perennial_authorization": core_version, "perennial_authorization_contracts": contracts_version}
    # Packaged content must match the exact sources whose hashes were verified above.
    packaged = {
        "perennial_authorization_contracts": {
            "perennial_authorization_contracts/interop_v1.py": contracts
            / "src/perennial_authorization_contracts/interop_v1.py",
            "perennial_authorization_contracts/authorization_api_v1.py": contracts
            / "src/perennial_authorization_contracts/authorization_api_v1.py",
            "perennial_authorization_contracts/examples/wire_golden.json": contracts
            / "examples/wire_golden.json",
            "perennial_authorization_contracts/INTEROP_BASELINE.json": contracts / "INTEROP_BASELINE.json",
        },
    }
    for schema in (contracts / "schemas").glob("*.json"):
        packaged["perennial_authorization_contracts"][
            f"perennial_authorization_contracts/schemas/{schema.name}"
        ] = schema
    for relative, source in {
        "perennial_authorization/ui/index.html": ROOT / "src/perennial_authorization/ui/index.html",
        "perennial_authorization/ui/app.js": ROOT / "src/perennial_authorization/ui/app.js",
        "perennial_authorization/persistence/migrations/versions/0001_initial.py": ROOT
        / "src/perennial_authorization/persistence/migrations/versions/0001_initial.py",
    }.items():
        packaged.setdefault("perennial_authorization", {})[relative] = source
    inspected = []
    metadata = {}
    for package, expected in required.items():
        search = ROOT / "dist" if package == "perennial_authorization" else contracts / "dist"
        wheels = list(search.glob(f"{package}-{versions[package]}-*.whl"))
        assert len(wheels) == 1, f"Build exactly one {package} {versions[package]} wheel before verification"
        with zipfile.ZipFile(wheels[0]) as archive:
            names = set(archive.namelist())
            assert expected.issubset(names), f"Missing wheel resources: {expected - names}"
            assert not any("__pycache__" in name or "/references/perennial-sdk/" in name for name in names)
            for name, source in packaged.get(package, {}).items():
                assert name in names, f"Packaged resource missing: {name}"
                assert archive.read(name) == source.read_bytes(), (
                    f"Packaged bytes do not match verified source: {name}"
                )
            if package == "perennial_authorization_contracts":
                # One authoritative namespaced artifact: no competing top-level modules.
                assert "interop_v1.py" not in names and "authorization_api_v1.py" not in names
            info = next(name for name in names if name.endswith(".dist-info/METADATA"))
            metadata[package] = archive.read(info).decode("utf-8")
        inspected.append(wheels[0].name)
    assert "Requires-Python: >=3.12" in metadata["perennial_authorization_contracts"]
    assert f"Requires-Dist: perennial-authorization-contracts=={contracts_version}" in metadata[
        "perennial_authorization"
    ], "Core wheel metadata must depend on the built contracts version"
    # Every shipped schema must equal the model's current exported schema.
    sys.path.insert(0, str(ROOT / "scripts"))
    from export_schemas import MODELS, render

    for name, model in MODELS.items():
        path = contracts / "schemas" / f"{name}.schema.json"
        assert path.read_text() == render(model), f"Schema drift: {name}"
    source = "\n".join(path.read_text() for path in (ROOT / "src").rglob("*.py"))
    assert "parse_" + "args(" not in source
    assert "from references." not in source and "import references." not in source
    print(
        json.dumps(
            {
                "frozen_baseline": "all entries verified",
                "golden_wire": "passed",
                "wheels": inspected,
                "required_resources": "present",
                "reference_source_dependency": False,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
