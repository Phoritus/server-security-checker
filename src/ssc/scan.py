"""Collect data, run the checks and gather their Results."""

import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from ssc.checks.base import CheckInfo
from ssc.checks.ssh import (
    LNX_001,
    LNX_002,
    LNX_003,
    check_empty_passwords,
    check_password_login,
    check_root_login,
)
from ssc.collectors.ssh import SshConfig, Unavailable, collect_ssh, find_sshd
from ssc.models import Result, ScanResult, Status


@dataclass(frozen=True)
class HostData:
    ssh: SshConfig | Unavailable


@dataclass(frozen=True)
class HostCheck:
    info: CheckInfo
    run: Callable[[HostData], Result]


def run_host_checks(checks: Sequence[HostCheck], data: HostData) -> ScanResult:
    """Run every check. One that crashes is skipped, so it cannot stop the others."""
    results: list[Result] = []
    errors: list[str] = []
    for check in checks:
        try:
            results.append(check.run(data))
        except Exception as error:
            # Name only the error type: its message could contain scanned data.
            message = f"{check.info.id} stopped with an internal error ({type(error).__name__})."
            errors.append(message)
            results.append(check.info.result(Status.SKIPPED, "host", message))
    return ScanResult(results=tuple(results), errors=tuple(errors))


HOST_CHECKS = (
    HostCheck(LNX_001, lambda data: check_root_login(data.ssh)),
    HostCheck(LNX_002, lambda data: check_password_login(data.ssh)),
    HostCheck(LNX_003, lambda data: check_empty_passwords(data.ssh)),
)


def scan_host() -> ScanResult:
    data = HostData(ssh=collect_ssh(find_sshd(), is_root=os.geteuid() == 0))
    return run_host_checks(HOST_CHECKS, data)
