"""Create a deterministic clean source/release archive and its file-hash manifest."""

from __future__ import annotations

import hashlib
import json
import os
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
    "audit",
    "build",
    ".coverage",
    "install-check-env",
    "node_modules",
}
# A virtualenv nested under audit evidence is disposable tooling, never release input.
EXCLUDED_FILES = {"pyvenv.cfg", "CACHEDIR.TAG", ".python-version", "activate", "activate_this.py"}


def release_files() -> list[Path]:
    selected = []
    contracts_version = tomllib.loads((ROOT / "packages/contracts/pyproject.toml").read_text())["project"]["version"]
    artifacts = {f"{name}-{version}{suffix}" for name, version in (
        ("perennial_authorization", VERSION), ("perennial_authorization_contracts", contracts_version)
    ) for suffix in ("-py3-none-any.whl", ".tar.gz")}
    for directory, subdirs, filenames in os.walk(ROOT):
        base = Path(directory)
        subdirs[:] = sorted(name for name in subdirs
                            if name not in EXCLUDED and not name.endswith(".egg-info")
                            and not name.startswith("pytest-of-")
                            and not (base / name / "pyvenv.cfg").is_file())
        for name in filenames:
            path = base / name
            relative = path.relative_to(ROOT)
            if relative.parts[:3] == ("packages", "contracts", "dist"):
                continue
            if relative.parts[0] == "dist" and name not in artifacts:
                continue
            if path.suffix in {".pyc", ".db", ".sqlite", ".sqlite3"} or name in {
                ".env", "credentials.json", "environment.sh",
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
        "project": "perennial-authorization",
        "version": VERSION,
        "contract_version": "1.0",
        "files": {
            path.relative_to(ROOT).as_posix(): {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bytes": path.stat().st_size,
            }
            for path in files
        },
    }
    (ROOT / "RELEASE_MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    output = ROOT.parent / f"perennial-authorization-{VERSION}.zip"
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in release_files():
            info = zipfile.ZipInfo(
                f"perennial-authorization/{path.relative_to(ROOT).as_posix()}", date_time=(2026, 11, 15, 0, 0, 0)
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
