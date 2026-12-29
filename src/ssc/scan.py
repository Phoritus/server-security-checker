"""Collect data, run the checks and gather their Results."""

import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ssc.checks.accounts import LNX_004, check_extra_root_accounts
from ssc.checks.base import CheckInfo
from ssc.checks.files import LNX_005, LNX_006, check_shadow_permissions, check_world_writable
from ssc.checks.network import LNX_007, check_exposed_services
from ssc.checks.ssh import (
    LNX_001,
    LNX_002,
    LNX_003,
    check_empty_passwords,
    check_password_login,
    check_root_login,
)
from ssc.collectors.accounts import Accounts, collect_accounts
from ssc.collectors.base import Unavailable
from ssc.collectors.files import (
    FilePermissions,
    WritableSearch,
    collect_permissions,
    find_world_writable,
)
from ssc.collectors.network import Listeners, Port, collect_listeners
from ssc.collectors.ssh import SshConfig, collect_ssh, find_sshd
from ssc.models import Result, ScanResult, Status


@dataclass(frozen=True)
class HostData:
    ssh: SshConfig | Unavailable
    accounts: Accounts | Unavailable
    shadow: FilePermissions | Unavailable
    etc: WritableSearch
    listeners: Listeners | Unavailable
    allowed_ports: frozenset[Port]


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
    HostCheck(LNX_004, lambda data: check_extra_root_accounts(data.accounts)),
    HostCheck(LNX_005, lambda data: check_shadow_permissions(data.shadow)),
    HostCheck(LNX_006, lambda data: check_world_writable(data.etc)),
    HostCheck(LNX_007, lambda data: check_exposed_services(data.listeners, data.allowed_ports)),
)


def scan_host(allowed_ports: frozenset[Port]) -> ScanResult:
    data = HostData(
        ssh=collect_ssh(find_sshd(), is_root=os.geteuid() == 0),
        accounts=collect_accounts(),
        shadow=collect_permissions(Path("/etc/shadow")),
        etc=find_world_writable(Path("/etc")),
        listeners=collect_listeners(),
        allowed_ports=allowed_ports,
    )
    return run_host_checks(HOST_CHECKS, data)
