"""A short summary for the terminal."""

from ssc.models import ScanResult
from ssc.reporters.text import printable


def render_summary(scan: ScanResult) -> str:
    count = len(scan.findings)
    lines = [
        f"{count} finding{'' if count == 1 else 's'}, "
        f"{len(scan.passed)} passed, {len(scan.skipped)} skipped"
    ]
    lines += [f"  FAIL {r.severity} {r.id} {r.target}: {r.title}" for r in scan.findings]
    lines += [f"  SKIPPED {r.id} {r.target}: {' '.join(r.evidence)}" for r in scan.skipped]
    lines += [f"  NOTE {note}" for note in scan.notes]
    lines += [f"  ERROR {error}" for error in scan.errors]
    return "\n".join(printable(line) for line in lines)
