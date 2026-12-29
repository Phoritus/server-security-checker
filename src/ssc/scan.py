"""Collect data, run the checks and gather their Results."""

import os
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ssc.checks.accounts import (
    LNX_004,
    LNX_008,
    check_empty_account_passwords,
    check_extra_root_accounts,
)
from ssc.checks.base import CheckInfo
from ssc.checks.container_access import (
    DKR_001,
    DKR_002,
    DKR_003,
    DKR_004,
    DKR_006,
    DKR_009,
    DKR_010,
    DKR_011,
    check_capabilities,
    check_docker_socket,
    check_host_folders,
    check_host_network,
    check_host_processes,
    check_privileged,
    check_root_user,
    check_security_filters,
)
from ssc.checks.container_exposure import (
    DKR_005,
    DKR_007,
    DKR_008,
    check_memory_limit,
    check_published_ports,
    check_secret_variables,
)
from ssc.checks.docker_api import LNX_009, check_docker_api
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
from ssc.collectors.accounts import (
    Accounts,
    EmptyPasswords,
    collect_accounts,
    collect_empty_passwords,
)
from ssc.collectors.base import Unavailable
from ssc.collectors.docker import Container, DockerError, collect_containers, find_docker
from ssc.collectors.docker_api import DockerApi, collect_docker_api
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
    empty_passwords: EmptyPasswords | Unavailable
    shadow: FilePermissions | Unavailable
    etc: WritableSearch
    listeners: Listeners | Unavailable
    docker_api: DockerApi
    allowed_ports: frozenset[Port]


@dataclass(frozen=True)
class Check[Data]:
    info: CheckInfo
    run: Callable[[Data], Result]


def run_checks[Data](checks: Sequence[Check[Data]], data: Data, target: str) -> ScanResult:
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
            results.append(check.info.result(Status.SKIPPED, target, message))
    return ScanResult(results=tuple(results), errors=tuple(errors))


def combine(scans: Iterable[ScanResult]) -> ScanResult:
    scans = tuple(scans)
    return ScanResult(
        results=tuple(result for scan in scans for result in scan.results),
        errors=tuple(error for scan in scans for error in scan.errors),
        notes=tuple(note for scan in scans for note in scan.notes),
    )


HOST_CHECKS: tuple[Check[HostData], ...] = (
    Check(LNX_001, lambda data: check_root_login(data.ssh)),
    Check(LNX_002, lambda data: check_password_login(data.ssh)),
    Check(LNX_003, lambda data: check_empty_passwords(data.ssh)),
    Check(LNX_004, lambda data: check_extra_root_accounts(data.accounts)),
    Check(LNX_005, lambda data: check_shadow_permissions(data.shadow)),
    Check(LNX_006, lambda data: check_world_writable(data.etc)),
    Check(LNX_007, lambda data: check_exposed_services(data.listeners, data.allowed_ports)),
    Check(LNX_008, lambda data: check_empty_account_passwords(data.empty_passwords)),
    Check(LNX_009, lambda data: check_docker_api(data.docker_api, data.listeners)),
)


DOCKER_CHECKS: tuple[Check[Container], ...] = (
    Check(DKR_001, check_root_user),
    Check(DKR_002, check_privileged),
    Check(DKR_003, check_docker_socket),
    Check(DKR_004, check_host_network),
    Check(DKR_005, check_published_ports),
    Check(DKR_006, check_capabilities),
    Check(DKR_007, check_secret_variables),
    Check(DKR_008, check_memory_limit),
    Check(DKR_009, check_host_processes),
    Check(DKR_010, check_security_filters),
    Check(DKR_011, check_host_folders),
)


def scan_host(allowed_ports: frozenset[Port]) -> ScanResult:
    data = HostData(
        ssh=collect_ssh(find_sshd(), is_root=os.geteuid() == 0),
        accounts=collect_accounts(),
        empty_passwords=collect_empty_passwords(),
        shadow=collect_permissions(Path("/etc/shadow")),
        etc=find_world_writable(Path("/etc")),
        listeners=collect_listeners(),
        docker_api=collect_docker_api(),
        allowed_ports=allowed_ports,
    )
    return run_checks(HOST_CHECKS, data, "host")


def scan_docker(include_stopped: bool, projects: Sequence[str]) -> ScanResult:
    try:
        found = collect_containers(find_docker(), include_stopped, projects)
    except DockerError as error:
        return ScanResult(results=(), errors=(str(error),))
    scans = [run_checks(DOCKER_CHECKS, item, item.target) for item in found.containers]
    return combine([*scans, ScanResult(results=(), errors=found.errors, notes=found.notes)])
