#!/usr/bin/env python3
"""Render the Scoop and winget manifests for one release (issue #1178).

    python3 packaging/render-windows-manifests.py VERSION ZIP_URL SHA256 OUT_DIR

Writes OUT_DIR/scoop/soroban-guard.json and
OUT_DIR/winget/manifests/s/SorobanGuard/SorobanGuard/VERSION/*.yaml, the layout
winget-pkgs expects. Uses only the standard library.
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    version, url, sha256, out = sys.argv[1:]
    version = version.lstrip("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", version):
        print(f"not a semver version: {version}", file=sys.stderr)
        return 2
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        print("sha256 must be 64 hex characters", file=sys.stderr)
        return 2
    out = Path(out)

    scoop = json.loads((HERE / "scoop" / "soroban-guard.json").read_text())
    scoop["version"] = version
    scoop["architecture"]["64bit"]["url"] = url
    scoop["architecture"]["64bit"]["hash"] = sha256.lower()
    (out / "scoop").mkdir(parents=True, exist_ok=True)
    (out / "scoop" / "soroban-guard.json").write_text(json.dumps(scoop, indent=4) + "\n")

    winget_dir = out / "winget" / "manifests" / "s" / "SorobanGuard" / "SorobanGuard" / version
    winget_dir.mkdir(parents=True, exist_ok=True)
    for template in sorted((HERE / "winget").glob("*.yaml.tmpl")):
        text = template.read_text().format(version=version, url=url, sha256=sha256.upper())
        (winget_dir / template.name.removesuffix(".tmpl")).write_text(text)

    print(f"rendered manifests for {version} into {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
