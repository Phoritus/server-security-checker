"""What every check has in common."""

from dataclasses import dataclass

from ssc.models import Result, Severity, Status


@dataclass(frozen=True)
class CheckInfo:
    """The fixed text and severity of one check."""

    id: str
    title: str
    severity: Severity
    why_it_matters: str
    how_to_fix: str
    reference: str

    def result(
        self, status: Status, target: str, *evidence: str, severity: Severity | None = None
    ) -> Result:
        """Build a Result, using this check's severity unless another is given."""
        return Result(
            id=self.id,
            title=self.title,
            status=status,
            severity=severity or self.severity,
            target=target,
            evidence=evidence,
            why_it_matters=self.why_it_matters,
            how_to_fix=self.how_to_fix,
            reference=self.reference,
        )
