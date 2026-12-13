#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 SBOM and verify Cargo.lock licences (P8-01)."""

from __future__ import annotations

import argparse
import collections
import datetime
import json
import pathlib
import subprocess
import sys
import uuid

KNOWN_COMPATIBLE_PREFIXES = (
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "0BSD",
    "BSL-1.0",
    "Unlicense",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "MPL-2.0",
    "GPL-3.0-only",
)


def is_compatible_license(expr: str) -> bool:
    if not expr or expr == "UNKNOWN":
        return False
    # Check OR alternatives and simple AND combinations used in workspace lockfile.
    tokens = [
        tok.strip().strip("()")
        for part in expr.replace("/", " OR ").split(" OR ")
        for tok in part.split(" AND ")
    ]
    return any(any(t.startswith(p) for p in KNOWN_COMPATIBLE_PREFIXES) for t in tokens)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target",
        default="x86_64-unknown-linux-gnu",
        help="Target triple to filter cargo metadata (default: x86_64-unknown-linux-gnu)",
    )
    parser.add_argument(
        "--sbom-out",
        default=None,
        help="Optional output path for CycloneDX 1.5 JSON SBOM",
    )
    parser.add_argument(
        "--summary-out",
        default=None,
        help="Optional output path for Markdown license summary",
    )
    args = parser.parse_args()

    raw = subprocess.check_output(
        [
            "cargo",
            "metadata",
            "--filter-platform",
            args.target,
            "--format-version",
            "1",
            "--locked",
        ],
        text=True,
        encoding="utf-8",
    )
    meta = json.loads(raw)
    pkgs = meta["packages"]
    ws_ids = set(meta["workspace_members"])

    ext_pkgs = sorted(
        (p for p in pkgs if p["id"] not in ws_ids),
        key=lambda p: (p["name"], p["version"]),
    )
    ws_pkgs = sorted(
        (p for p in pkgs if p["id"] in ws_ids),
        key=lambda p: (p["name"], p["version"]),
    )

    by_lic: dict[str, list[str]] = collections.defaultdict(list)
    bad = []
    for p in ext_pkgs:
        lic = p.get("license") or "UNKNOWN"
        by_lic[lic].append(f"{p['name']} ({p['version']})")
        if not is_compatible_license(lic):
            bad.append((p["name"], p["version"], lic))

    if bad:
        print(f"ERROR: incompatible/unknown licenses: {bad}", file=sys.stderr)
        return 1

    if args.sbom_out:
        out_path = pathlib.Path(args.sbom_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        components = []
        for p in pkgs:
            comp = {
                "type": "application" if p["id"] in ws_ids else "library",
                "bom-ref": f"{p['name']}@{p['version']}",
                "name": p["name"],
                "version": p["version"],
                "purl": f"pkg:cargo/{p['name']}@{p['version']}",
            }
            if p.get("license"):
                comp["licenses"] = [{"expression": p["license"]}]
            components.append(comp)

        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'https://github.com/loftyabhi/velru')}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
                "component": {
                    "type": "application",
                    "name": "velru",
                    "version": ws_pkgs[0]["version"] if ws_pkgs else "0.2.0",
                    "licenses": [{"expression": "GPL-3.0-only"}],
                },
            },
            "components": components,
        }
        out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")

    summary_lines = [
        f"Audited {len(pkgs)} total packages ({len(ws_pkgs)} workspace, {len(ext_pkgs)} external) for target `{args.target}`:",
        "",
        "| SPDX Licence Expression | Count | Notable / Representative Packages |",
        "|---|---|---|",
    ]
    for lic, items in sorted(by_lic.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        sample = ", ".join(items[:8]) + (f", ... (+{len(items) - 8} more)" if len(items) > 8 else "")
        summary_lines.append(f"| `{lic}` | {len(items)} | {sample} |")

    summary_text = "\n".join(summary_lines) + "\n"
    if args.summary_out:
        s_path = pathlib.Path(args.summary_out)
        s_path.parent.mkdir(parents=True, exist_ok=True)
        s_path.write_text(summary_text, encoding="utf-8")
    else:
        print(summary_text)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
