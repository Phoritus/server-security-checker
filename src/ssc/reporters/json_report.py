"""Write a scan as JSON."""

import json
from importlib.metadata import version

from ssc.models import ScanResult


def render_json(scan: ScanResult) -> str:
    report = {
        "tool": "ssc",
        "version": version("server-security-checker"),
        "summary": {
            "findings": len(scan.findings),
            "passed": len(scan.passed),
            "skipped": len(scan.skipped),
        },
        **scan.model_dump(mode="json"),
    }
    return json.dumps(report, indent=2)
