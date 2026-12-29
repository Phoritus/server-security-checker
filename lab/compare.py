"""Compare a scan report with the expected results. Usage: compare.py EXPECTED REPORT"""

import json
import sys
from pathlib import Path

FIELDS = ("id", "target", "status", "severity")


def main(expected_path: str, report_path: str) -> int:
    expected = {
        (r["id"], r["target"]): r for r in json.loads(Path(expected_path).read_text("utf-8"))
    }
    report = json.loads(Path(report_path).read_text("utf-8"))
    actual = {(r["id"], r["target"]): {f: r[f] for f in FIELDS} for r in report["results"]}

    problems = [f"tool error: {error}" for error in report["errors"]]
    for key in sorted(expected.keys() | actual.keys()):
        want, got = expected.get(key), actual.get(key)
        if want != got:
            problems.append(f"{' '.join(key)}: expected {_show(want)}, got {_show(got)}")

    for problem in problems:
        print(f"  DIFFERENT {problem}")
    if not problems:
        print(f"  OK: all {len(expected)} results are as expected")
    return 1 if problems else 0


def _show(result: dict[str, str] | None) -> str:
    return f"{result['status']} {result['severity']}" if result else "no result"


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
