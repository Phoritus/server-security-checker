"""A short summary for the terminal."""

from ssc.models import ScanResult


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
    return "\n".join(_printable(line) for line in lines)


def _printable(text: str) -> str:
    """Replace control characters, so scanned data cannot change the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)
