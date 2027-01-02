# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Measure in-process /scan latency or compare API and SDK results on the evaluation corpus."""

import argparse
import json
import os
import statistics
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient


def measure(client: TestClient, directory: Path) -> dict:
    wall_ms = []
    core_ms = []
    for _ in range(6):
        start = time.perf_counter()
        response = client.post("/scan", json={"skill_directory": str(directory)})
        wall_ms.append((time.perf_counter() - start) * 1000)
        response.raise_for_status()
        core_ms.append(response.json()["scan_duration_seconds"] * 1000)
    return {
        "first_request_ms": round(wall_ms[0], 2),
        "warm_median_ms": round(statistics.median(wall_ms[1:]), 2),
        "warm_core_median_ms": round(statistics.median(core_ms[1:]), 2),
        "warm_requests_ms": [round(ms, 2) for ms in wall_ms[1:]],
    }


def check_parity() -> None:
    """Exercise the API's shared rules against the SDK's independently compiled rules."""
    root = Path("evals/skills").resolve()
    fixtures = sorted(path.parent for path in root.rglob("_expected.json"))
    if not fixtures:
        raise SystemExit("No evaluation fixtures found. Run from the repository root.")

    os.environ["SKILL_SCANNER_ALLOWED_ROOTS"] = str(root)
    from skill_scanner.api.api import app
    from skill_scanner.core.scanner import SkillScanner

    fields = ("findings", "findings_count", "is_safe", "max_severity", "scan_metadata")
    with TestClient(app) as client, SkillScanner() as sdk:
        for directory in fixtures:
            response = client.post("/scan", json={"skill_directory": str(directory)})
            response.raise_for_status()
            actual = response.json()
            expected = sdk.scan_skill(directory).to_dict()
            for result in (actual, expected):
                for timing in ("elapsed_ms", "projection_ms", "evaluation_ms"):
                    (result["scan_metadata"] or {}).get("cel", {}).pop(timing, None)
            differences = [key for key in fields if actual[key] != expected[key]]
            if differences:
                raise SystemExit(f"{directory.relative_to(root)} differs in {', '.join(differences)}")
    print(json.dumps({"skills_compared": len(fixtures), "mismatches": 0}))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-parity", action="store_true", help="Compare /scan and SDK results on evals/skills")
    if parser.parse_args().check_parity:
        check_parity()
        return

    with tempfile.TemporaryDirectory() as root:
        # The API resolves allowed roots at import. Only expose these generated fixtures.
        os.environ["SKILL_SCANNER_ALLOWED_ROOTS"] = root
        from skill_scanner.api.api import app

        start = time.perf_counter()
        with TestClient(app) as client:
            print(json.dumps({"lifespan_startup_ms": round((time.perf_counter() - start) * 1000, 2)}))
            for count in (0, 20):
                directory = Path(root) / f"notes{count}"
                directory.mkdir()
                (directory / "SKILL.md").write_text(
                    f"---\nname: {directory.name}\ndescription: Summarize the supplied notes in a short paragraph.\n"
                    "---\n# Notes\nSummarize the provided meeting notes.\n",
                    encoding="utf-8",
                )
                for index in range(count):
                    (directory / f"note{index}.txt").write_text("The workshop starts at noon.\n" * 35, encoding="utf-8")
                print(json.dumps({"extra_files": count, **measure(client, directory)}))


if __name__ == "__main__":
    main()
