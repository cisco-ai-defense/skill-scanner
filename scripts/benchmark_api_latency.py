# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Measure in-process REST startup and sequential /scan requests on two local fixtures."""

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


def main() -> None:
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
