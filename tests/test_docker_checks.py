"""The rules for DKR-001 to DKR-008."""

from collections.abc import Callable
from typing import Any

import pytest

from docker_data import container, empty_container
from ssc.checks.container_access import (
    check_capabilities,
    check_docker_socket,
    check_host_network,
    check_privileged,
    check_root_user,
)
from ssc.collectors.docker import Container
from ssc.models import Result, Severity, Status

ACCESS_CHECKS: list[tuple[str, Severity, Callable[[Container], Result]]] = [
    ("DKR-001", Severity.MEDIUM, check_root_user),
    ("DKR-002", Severity.CRITICAL, check_privileged),
    ("DKR-003", Severity.CRITICAL, check_docker_socket),
    ("DKR-004", Severity.MEDIUM, check_host_network),
    ("DKR-006", Severity.HIGH, check_capabilities),
]


@pytest.mark.parametrize(("check_id", "severity", "check"), ACCESS_CHECKS)
def test_access_check_basics(
    check_id: str, severity: Severity, check: Callable[[Container], Result]
) -> None:
    safe = check(container())
    assert (safe.id, safe.severity, safe.status) == (check_id, severity, Status.PASS)
    assert safe.target == "app (running)"
    unknown = check(empty_container())
    assert unknown.status is Status.SKIPPED
    assert unknown.evidence


@pytest.mark.parametrize("user", ["", "root", "0", "00", "0:0", "root:root", "0:root", "0:1000"])
def test_root_users_fail(user: str) -> None:
    assert check_root_user(container(User=user)).status is Status.FAIL


@pytest.mark.parametrize("user", ["1000", "1000:0", "app", "app:root", "rooty"])
def test_other_users_pass(user: str) -> None:
    assert check_root_user(container(User=user)).status is Status.PASS


def test_privileged_fails() -> None:
    assert check_privileged(container(Privileged=True)).status is Status.FAIL


def bind(source: str, destination: str = "/data") -> list[dict[str, Any]]:
    return [{"Type": "bind", "Source": source, "Destination": destination, "RW": False}]


@pytest.mark.parametrize(
    "source",
    [
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/run/user/1000/docker.sock",
        "/run/user/1000",
        "/run/user",
        "/run/",
        "/var/run",
        "/var",
        "/",
        "/run/../run/docker.sock",
        "//run//docker.sock",
    ],
)
def test_the_docker_socket_or_a_folder_above_it_fails(source: str) -> None:
    result = check_docker_socket(container(Mounts=bind(source)))
    assert result.status is Status.FAIL


def test_a_socket_from_an_unusual_place_is_found_by_where_it_is_mounted() -> None:
    mounts = bind("/custom.sock", "/var/run/docker.sock")
    assert check_docker_socket(container(Mounts=mounts)).status is Status.FAIL


@pytest.mark.parametrize("source", ["/srv/run", "/var/log", "/run/docker", "/running", "/home/me"])
def test_other_mounts_pass(source: str) -> None:
    assert check_docker_socket(container(Mounts=bind(source))).status is Status.PASS


def test_host_network_fails() -> None:
    assert check_host_network(container(NetworkMode="host")).status is Status.FAIL


@pytest.mark.parametrize("name", ["ALL", "SYS_ADMIN", "CAP_SYS_ADMIN", "cap_net_admin", "BPF"])
def test_risky_capabilities_fail(name: str) -> None:
    assert check_capabilities(container(CapAdd=[name])).status is Status.FAIL


def test_other_capabilities_are_shown_but_pass() -> None:
    result = check_capabilities(container(CapAdd=["CAP_CHOWN"]))
    assert result.status is Status.PASS
    assert "CHOWN" in " ".join(result.evidence)
