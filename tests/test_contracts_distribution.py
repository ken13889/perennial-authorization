"""AUTH-001/CONT-004: one authoritative namespaced contracts distribution.

Two independent facts are tracked deliberately:

* ``HAS_SOURCE`` — the checkout's frozen source artifacts exist and can be inspected
  for layout, baseline hashes and declared versions. True in any checkout.
* ``IMPORTED_FROM_SOURCE`` — the *active* import resolves to that checkout. True only
  for an editable install, so an installed wheel tested from the same checkout is not
  wrongly treated as editable.

Installed-resource and schema checks therefore run for both cases and resolve
resources relative to the imported package, never to a guessed repository path.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import tomllib
from pathlib import Path

import jsonschema
import pytest
from perennial_authorization_contracts import (
    ActionPage,
    DispatchStartReceipt,
    EffectExecutionProvider,
    ReconciliationProvider,
)

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "packages/contracts"
SOURCE = CONTRACTS / "src/perennial_authorization_contracts"
# Source artifacts are inspectable whenever the checkout is present …
HAS_SOURCE = SOURCE.is_dir()


# … but that says nothing about where the imported package actually lives.
def imported_from_source() -> bool:
    if not HAS_SOURCE:
        return False
    import perennial_authorization_contracts as contracts

    return Path(contracts.__file__).resolve().parent == SOURCE.resolve()


IMPORTED_FROM_SOURCE = imported_from_source()


@pytest.mark.skipif(not HAS_SOURCE, reason="source checkout layout check")
def test_source_layout_is_namespaced_without_importing_it():
    """Layout of the source artifacts; independent of which package is imported."""
    assert (SOURCE / "interop_v1.py").is_file()
    assert (SOURCE / "authorization_api_v1.py").is_file()
    assert not (CONTRACTS / "src/interop_v1.py").exists()
    assert not (CONTRACTS / "src/authorization_api_v1.py").exists()


@pytest.mark.skipif(not IMPORTED_FROM_SOURCE, reason="only an editable install imports source")
def test_editable_import_resolves_to_the_source_package():
    import perennial_authorization_contracts as contracts

    assert Path(contracts.__file__).resolve().parent == SOURCE.resolve()


@pytest.mark.skipif(not HAS_SOURCE, reason="frozen baseline is a source artifact")
def test_every_declared_baseline_entry_is_verified():
    sources = {
        "INTEGRATION.md": ROOT / "docs/INTEGRATION.md",
        "contracts/interop_v1.py": SOURCE / "interop_v1.py",
        "contracts/authorization_api_v1.py": SOURCE / "authorization_api_v1.py",
        "examples/action.json": CONTRACTS / "examples/action.json",
        "examples/wire_golden.json": CONTRACTS / "examples/wire_golden.json",
    }
    baseline = json.loads((CONTRACTS / "INTEROP_BASELINE.json").read_text())
    assert set(baseline) == set(sources)
    for name, path in sources.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == baseline[name], name


@pytest.mark.skipif(not HAS_SOURCE, reason="source checkout version check")
def test_corrected_contracts_version_is_pinned():
    core = tomllib.loads((ROOT / "pyproject.toml").read_text())
    package = tomllib.loads((CONTRACTS / "pyproject.toml").read_text())
    version = package["project"]["version"]
    assert version == "1.2.0"
    assert f"perennial-authorization-contracts=={version}" in core["project"]["dependencies"]


def _resource(*parts: str) -> Path:
    """Locate a packaged resource for either installation layout.

    A wheel always carries everything under the imported package. An editable
    checkout keeps JSON schemas and fixtures beside the project (they are
    force-included at build time), so the checkout layout is the second source.
    Wheel *inclusion* is enforced separately by ``scripts/verify_release.py``.
    """
    import perennial_authorization_contracts as contracts

    package = Path(contracts.__file__).resolve().parent
    candidates = [package.joinpath(*parts)]
    if IMPORTED_FROM_SOURCE:
        candidates.append(CONTRACTS.joinpath(*parts))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise AssertionError(f"packaged resource is unavailable: {'/'.join(parts)}")


def _schema(name: str) -> dict:
    return json.loads(_resource("schemas", f"{name}.schema.json").read_text())


def test_imported_package_exposes_only_namespaced_resources():
    """Always true for source and wheel installs: the active import is authoritative."""
    import perennial_authorization_contracts as contracts

    package = Path(contracts.__file__).resolve().parent
    assert package.name == "perennial_authorization_contracts"
    for module in ("interop_v1.py", "authorization_api_v1.py"):
        assert (package / module).is_file(), module
    # No competing top-level modules may be importable beside the namespace.
    assert not (package.parent / "interop_v1.py").exists()
    assert not (package.parent / "authorization_api_v1.py").exists()
    assert importlib.util.find_spec("interop_v1") is None
    assert importlib.util.find_spec("authorization_api_v1") is None


@pytest.mark.skipif(IMPORTED_FROM_SOURCE, reason="wheel self-containedness check")
def test_installed_wheel_carries_its_own_schemas_and_fixtures():
    """A wheel must not depend on the checkout for contract resources."""
    import perennial_authorization_contracts as contracts

    package = Path(contracts.__file__).resolve().parent
    for relative in (
        "schemas/DispatchStartReceipt.schema.json",
        "schemas/ActionPage.schema.json",
        "examples/wire_golden.json",
        "INTEROP_BASELINE.json",
        "BASELINE_AMENDMENTS.md",
    ):
        assert (package / relative).is_file(), relative


def test_packaged_dispatch_schema_resolves_and_validates():
    schema = _schema("DispatchStartReceipt")
    assert schema["additionalProperties"] is False
    assert schema["required"] == [
        "request_id",
        "execution_id",
        "action_sha256",
        "dispatch_fence",
        "started_at",
    ]
    jsonschema.Draft202012Validator.check_schema(schema)
    valid = DispatchStartReceipt(
        request_id="approval_demo",
        execution_id="execution:1",
        action_sha256="a" * 64,
        dispatch_fence="fence:1",
        started_at="2026-11-15T00:00:00Z",
    ).model_dump(mode="json")
    jsonschema.validate(valid, schema)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({**valid, "dispatch_fence": ""}, schema)


def test_packaged_page_schema_resolves_and_validates():
    schema = _schema("ActionPage")
    jsonschema.Draft202012Validator.check_schema(schema)
    # Every $ref must resolve inside this document: no network/source dependency.
    def refs(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "$ref":
                    assert value.startswith("#/"), value
                    yield value
                else:
                    yield from refs(value)
        elif isinstance(node, list):
            for item in node:
                yield from refs(item)

    for reference in refs(schema):
        resolved = schema
        for part in reference[2:].split("/"):
            resolved = resolved[part]
        assert isinstance(resolved, dict)
    jsonschema.validate({"items": [], "next_cursor": None, "scanned": 0}, schema)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({"items": [], "next_cursor": None}, schema)


def test_public_execution_and_recovery_protocols_exist():
    for method in ("claim", "prepare_execution", "start_dispatch", "report_execution"):
        assert hasattr(EffectExecutionProvider, method)
    assert hasattr(ReconciliationProvider, "reconcile_execution")
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        ActionPage(items=[], next_cursor=None, scanned=-1)
