"""The rules for DKR-001 to DKR-011."""

from collections.abc import Callable
from typing import Any

import pytest

from docker_data import container, empty_container
from ssc.checks.container_access import (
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
    check_memory_limit,
    check_published_ports,
    check_secret_variables,
)
from ssc.collectors.docker import Container
from ssc.models import Result, Severity, Status

CHECKS: list[tuple[str, Severity, Callable[[Container], Result]]] = [
    ("DKR-001", Severity.MEDIUM, check_root_user),
    ("DKR-002", Severity.CRITICAL, check_privileged),
    ("DKR-003", Severity.CRITICAL, check_docker_socket),
    ("DKR-004", Severity.MEDIUM, check_host_network),
    ("DKR-005", Severity.MEDIUM, check_published_ports),
    ("DKR-006", Severity.HIGH, check_capabilities),
    ("DKR-007", Severity.MEDIUM, check_secret_variables),
    ("DKR-008", Severity.LOW, check_memory_limit),
    ("DKR-009", Severity.HIGH, check_host_processes),
    ("DKR-010", Severity.MEDIUM, check_security_filters),
    ("DKR-011", Severity.HIGH, check_host_folders),
]


@pytest.mark.parametrize(("check_id", "severity", "check"), CHECKS)
def test_a_safe_container_passes_and_an_unknown_one_is_skipped(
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


def publish(address: str) -> dict[str, list[dict[str, str]]]:
    return {"80/tcp": [{"HostIp": address, "HostPort": "8080"}]}


@pytest.mark.parametrize("address", ["", "0.0.0.0", "::"])
def test_a_port_on_every_interface_fails(address: str) -> None:
    result = check_published_ports(container(PortBindings=publish(address)))
    assert result.status is Status.FAIL
    assert "8080" in result.evidence[0]


def test_an_active_port_that_was_not_configured_fails() -> None:
    assert check_published_ports(container(Ports=publish("0.0.0.0"))).status is Status.FAIL


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "192.168.1.5"])
def test_a_port_on_one_address_is_shown_but_passes(address: str) -> None:
    result = check_published_ports(container(PortBindings=publish(address)))
    assert result.status is Status.PASS
    assert address in " ".join(result.evidence)


@pytest.mark.parametrize(
    "name",
    [
        "DB_PASSWORD",
        "db_password",
        "PGPASSWD",
        "CLIENT_SECRET",
        "API_KEY",
        "MYAPIKEY",
        "AWS_SECRET_ACCESS_KEY",
        "PRIVATE_KEY",
        "GOOGLE_CREDENTIALS",
        "HF_TOKEN",
        "TOKEN",
        "GITHUB_TOKEN_READ",
        "DB_PASS",
        "DATABASE_PASS",
        "ORACLE_PWD",
        "CB_ENCRYPTION_KEY",
        "TV_PW",
        "APP_KEY",
        "WIREGUARD_PRESHARED_KEY",
    ],
)
def test_names_that_suggest_a_secret_fail(name: str) -> None:
    result = check_secret_variables(container(Env=[f"{name}=hunter2"]))
    assert result.status is Status.FAIL
    assert name in " ".join(result.evidence)
    assert "hunter2" not in result.model_dump_json()


@pytest.mark.parametrize(
    "variable",
    [
        "MAX_TOKENS=5",
        "TOKENIZERS_PARALLELISM=false",
        "DB_PASSWORD_FILE=/run/secrets/db",
        "db_password_file=/run/secrets/db",
        "DB_PASSWORD=",
        "DB_PASSWORD",
        "PATH=/bin",
        "PWD=/app",
        "OLDPWD=/",
        "PASS=1",
        "BYPASS_CACHE=1",
        "DATABASE_URL=postgres://db/app",
    ],
)
def test_other_variables_pass(variable: str) -> None:
    assert check_secret_variables(container(Env=[variable])).status is Status.PASS


def test_no_memory_limit_fails() -> None:
    assert check_memory_limit(container(Memory=0)).status is Status.FAIL


def test_a_password_inside_an_address_fails() -> None:
    result = check_secret_variables(container(Env=["DATABASE_URL=postgres://app:hunter2@db/app"]))
    assert result.status is Status.FAIL
    assert "DATABASE_URL" in " ".join(result.evidence)
    assert "hunter2" not in result.model_dump_json()


def test_sharing_the_process_list_of_the_host_fails() -> None:
    assert check_host_processes(container(PidMode="host")).status is Status.FAIL


@pytest.mark.parametrize("mode", ["", "private", "container:abc"])
def test_other_process_lists_pass(mode: str) -> None:
    assert check_host_processes(container(PidMode=mode)).status is Status.PASS


@pytest.mark.parametrize(
    "option",
    [
        "seccomp=unconfined",
        "seccomp:unconfined",  # The old way to write it
        "apparmor=unconfined",
        "apparmor:unconfined",
    ],
)
def test_a_security_filter_that_is_off_fails(option: str) -> None:
    result = check_security_filters(container(SecurityOpt=["no-new-privileges", option]))
    assert result.status is Status.FAIL
    assert "no-new-privileges" not in " ".join(result.evidence)


@pytest.mark.parametrize("option", ["no-new-privileges", "seccomp={}", "apparmor=my-profile"])
def test_other_security_options_pass(option: str) -> None:
    assert check_security_filters(container(SecurityOpt=[option])).status is Status.PASS


@pytest.mark.parametrize("option", ["label=disable", "label:disable"])
def test_selinux_that_is_off_is_shown_without_a_failure(option: str) -> None:
    """Docker adds this option itself to privileged and '--pid host' containers."""
    result = check_security_filters(container(SecurityOpt=[option]))
    assert result.status is Status.PASS
    assert "SELinux" in " ".join(result.evidence)


@pytest.mark.parametrize(
    "source",
    [
        "/",
        "/etc",
        "/etc/",
        "//etc",
        "/etc/shadow",
        "/root",
        "/root/.ssh",
        "/home",
        "/home/me",
        "/home/me/.ssh/id_ed25519",
        "/home/me/.aws",
        "/proc",
        "/var",
        "/var/lib/docker",
        "/var/lib/docker/containers",
        "/run/containerd/containerd.sock",
        "/var/run/podman/podman.sock",
        "/run/user/1000/podman/podman.sock",
        "/var/run/user/1000/podman/podman.sock",
        "/etc/ssl/private/site.key",
    ],
)
def test_host_paths_with_secrets_fail_even_when_read_only(source: str) -> None:
    mounts = bind(source)
    read_only = check_host_folders(container(Mounts=mounts))
    assert (read_only.status, read_only.severity) == (Status.FAIL, Severity.MEDIUM)
    mounts[0]["RW"] = True
    writable = check_host_folders(container(Mounts=mounts))
    assert (writable.status, writable.severity) == (Status.FAIL, Severity.HIGH)


@pytest.mark.parametrize(
    "source",
    [
        "/boot",
        "/dev",
        "/sys",
        "/sys/fs/cgroup",
        "/usr",
        "/usr/local/bin",
        "/lib",
        "/lib/modules",
        "/usr/lib64",
        "/usr/bin/docker",
        "/boot/grub",
        "/proc/sys/kernel",
        "/etc/cron.d",
    ],
)
def test_system_folders_fail_only_when_writable(source: str) -> None:
    mounts = bind(source)
    assert check_host_folders(container(Mounts=mounts)).status is Status.PASS
    mounts[0]["RW"] = True
    result = check_host_folders(container(Mounts=mounts))
    assert (result.status, result.severity) == (Status.FAIL, Severity.HIGH)


@pytest.mark.parametrize(
    "source",
    [
        "/etc/localtime",
        "/etc/nginx/conf.d",
        "/home/me/project",
        "/var/lib/docker/volumes/data/_data",
        "/var/log",
        "/var/www",
        "/srv/etc",
        "/rooty",
        "/dev/fuse",
        "",
    ],
)
def test_ordinary_host_paths_pass(source: str) -> None:
    mounts = bind(source)
    mounts[0]["RW"] = True
    assert check_host_folders(container(Mounts=mounts)).status is Status.PASS


def test_a_mount_that_does_not_say_read_only_counts_as_writable() -> None:
    mounts = bind("/etc")
    del mounts[0]["RW"]
    result = check_host_folders(container(Mounts=mounts))
    assert (result.status, result.severity) == (Status.FAIL, Severity.HIGH)
