"""Create a deterministic clean source/release archive and its file-hash manifest."""

from __future__ import annotations

import hashlib
import json
import shutil
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = str(tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"])
EXCLUDED = {
    ".git",
    ".venv",
    ".demo",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "build",
    ".coverage",
    "install-check-env",
    "node_modules",
}
# A virtualenv nested under audit evidence is disposable tooling, never release input.
EXCLUDED_FILES = {"pyvenv.cfg", "CACHEDIR.TAG", ".python-version", "activate", "activate_this.py"}


def release_files() -> list[Path]:
    selected = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT)
        if any(
            part in EXCLUDED or part.endswith(".egg-info") or part.startswith("pytest-of-")
            for part in relative.parts
        ):
            continue
        if relative.parts[:3] == ("packages", "contracts", "dist"):
            continue
        if relative.parts[:2] == ("audit", "install-check-env"):
            continue
        if path.suffix in {".pyc", ".db", ".sqlite", ".sqlite3"} or path.name in {
            ".env",
            "credentials.json",
            "environment.sh",
        } | EXCLUDED_FILES:
            continue
        selected.append(path)
    return sorted(selected)


def main() -> None:
    for artifact in (ROOT / "packages/contracts/dist").glob("*"):
        if artifact.is_file():
            shutil.copy2(artifact, ROOT / "dist" / artifact.name)
    files = [path for path in release_files() if path.name != "RELEASE_MANIFEST.json"]
    manifest = {
        "project": "continuum-authorization",
        "version": VERSION,
        "contract_version": "1.0",
        "files": {
            str(path.relative_to(ROOT)): {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bytes": path.stat().st_size,
            }
            for path in files
        },
    }
    (ROOT / "RELEASE_MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    output = ROOT.parent / f"continuum-authorization-{VERSION}.zip"
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in release_files():
            info = zipfile.ZipInfo(
                f"continuum-authorization/{path.relative_to(ROOT)}", date_time=(2026, 11, 15, 0, 0, 0)
            )
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())
    print(
        json.dumps(
            {
                "file": str(output),
                "bytes": output.stat().st_size,
                "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                "files": len(release_files()),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
