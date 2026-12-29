"""Data shared by collectors, checks and reporters."""

from enum import IntEnum, StrEnum

from pydantic import BaseModel, ConfigDict


class Status(StrEnum):
    PASS = "PASS"  # noqa: S105  # nosec B105 - a status, not a password
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Position in the order LOW to CRITICAL, for comparisons."""
        return list(Severity).index(self)


class ExitCode(IntEnum):
    OK = 0
    FINDINGS = 1
    ERROR = 2


class Result(BaseModel):
    """The outcome of one check on one target."""

    model_config = ConfigDict(frozen=True)

    id: str
    title: str
    status: Status
    severity: Severity
    target: str
    evidence: tuple[str, ...]
    why_it_matters: str
    how_to_fix: str
    reference: str


class ScanResult(BaseModel):
    """Every Result from one run, any errors in the tool itself, and notes for the reader."""

    model_config = ConfigDict(frozen=True)

    results: tuple[Result, ...]
    errors: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def findings(self) -> tuple[Result, ...]:
        return tuple(r for r in self.results if r.status is Status.FAIL)

    @property
    def passed(self) -> tuple[Result, ...]:
        return tuple(r for r in self.results if r.status is Status.PASS)

    @property
    def skipped(self) -> tuple[Result, ...]:
        return tuple(r for r in self.results if r.status is Status.SKIPPED)

    def exit_code(self, fail_on: Severity) -> ExitCode:
        """Choose the exit code. A scan that checked nothing is an error, not a success."""
        if self.errors or len(self.skipped) == len(self.results):
            return ExitCode.ERROR
        if any(r.severity.rank >= fail_on.rank for r in self.findings):
            return ExitCode.FINDINGS
        return ExitCode.OK
