"""The rules for LNX-009."""

import json
import os
from pathlib import Path

import pytest

from ssc.checks.docker_api import check_docker_api
from ssc.collectors.base import Unavailable
from ssc.collectors.docker_api import DockerApi, collect_docker_api, default_config
from ssc.collectors.network import Listener, Listeners, Port
from ssc.models import Severity, Status


def daemon(folder: Path, *args: str, config: object = None, name: str = "/usr/bin/dockerd") -> Path:
    """A fake /proc with one Docker daemon, and a daemon.json file next to it."""
    for pid, command in (("1", ["/sbin/init"]), ("42", [name, *args]), ("50", [])):
        (folder / pid).mkdir()
        (folder / pid / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in command))
    (folder / "self").mkdir()
    if config is not None:
        (folder / "daemon.json").write_text(
            config if isinstance(config, str) else json.dumps(config)
        )
    return folder


def collect(folder: Path) -> DockerApi:
    return collect_docker_api(folder, lambda user: folder / "daemon.json")


def open_ports(folder: Path) -> set[Port]:
    data = collect(folder)
    assert data.incomplete == ()
    return set(data.unprotected_ports)


def tcp(number: int) -> set[Port]:
    return {Port(number, "tcp")}


@pytest.mark.parametrize(
    "args",
    [
        ["-H", "tcp://0.0.0.0:2375"],
        ["-H=tcp://0.0.0.0:2375"],
        ["-Htcp://0.0.0.0:2375"],
        ["-DH", "tcp://0.0.0.0:2375"],
        ["--host", "tcp://0.0.0.0:2375"],
        ["--host=tcp://[::]:2375"],
        ["-H", "0.0.0.0:2375"],
        ["-H", "tcp://0.0.0.0"],
        ["-H", "fd://", "-H", "tcp://0.0.0.0:2375"],
        ["-H", "tcp://0.0.0.0:2375", "--tls"],
        ["-H", "tcp://0.0.0.0:2375", "--tlsverify=false"],
        ["-H", "tcp://0.0.0.0:2375", "--tlsverify", "--tlsverify=false"],  # The last one wins
    ],
)
def test_an_open_port_is_read_from_the_command(tmp_path: Path, args: list[str]) -> None:
    assert open_ports(daemon(tmp_path, *args)) == tcp(2375)


def test_the_default_port_changes_with_encryption(tmp_path: Path) -> None:
    assert open_ports(daemon(tmp_path, "--tls", "-H", "tcp://0.0.0.0")) == tcp(2376)


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["-H", "fd://", "--containerd=/run/containerd/containerd.sock"],
        ["-H", "unix:///var/run/docker.sock"],
        ["-H", "tcp://0.0.0.0:2376", "--tlsverify"],
        ["-H", "tcp://0.0.0.0:2376", "--tlsverify=true"],
        ["-H", "tcp://0.0.0.0:2376", "--tlsverify=false", "--tlsverify"],
        ["-H"],
    ],
)
def test_a_protected_or_local_daemon_has_no_open_port(tmp_path: Path, args: list[str]) -> None:
    assert open_ports(daemon(tmp_path, *args)) == set()


def test_the_configuration_file_is_read(tmp_path: Path) -> None:
    config = {"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:4243"]}
    assert open_ports(daemon(tmp_path, config=config)) == tcp(4243)


def test_the_configuration_file_can_protect_the_port(tmp_path: Path) -> None:
    assert open_ports(daemon(tmp_path, config={"hosts": ["tcp://:2376"], "tlsverify": True})) == (
        set()
    )


def test_another_configuration_file_is_followed(tmp_path: Path) -> None:
    other = tmp_path / "other.json"
    other.write_text('{"hosts": ["tcp://0.0.0.0:2375"]}')
    assert open_ports(daemon(tmp_path, "--config-file", str(other))) == tcp(2375)


@pytest.mark.parametrize("config", ["{broken", "[]", {"hosts": "tcp://0.0.0.0:2375"}])
def test_a_configuration_that_cannot_be_understood_is_never_a_pass(
    tmp_path: Path, config: object
) -> None:
    data = collect(daemon(tmp_path, config=config))
    assert data.incomplete
    assert check_docker_api(data, Listeners((), ())).status is Status.SKIPPED


def test_without_a_daemon_its_configuration_does_not_matter(tmp_path: Path) -> None:
    config = {"hosts": ["tcp://0.0.0.0:2375"]}
    assert open_ports(daemon(tmp_path, config=config, name="/usr/bin/docker")) == set()


def test_hidden_programs_are_never_a_pass(tmp_path: Path) -> None:
    (tmp_path / "99").mkdir()  # Linux can hide the programs of other users, such as number 1
    data = collect(tmp_path)
    assert check_docker_api(data, Listeners((), ())).status is Status.SKIPPED


API = DockerApi(frozenset({Port(2375, "tcp")}), ())


def listening(address: str, port: int = 2375, incomplete: tuple[str, ...] = ()) -> Listeners:
    return Listeners((Listener(address, Port(port, "tcp")),), incomplete)


@pytest.mark.parametrize("address", ["0.0.0.0", "::", "10.0.0.5"])
def test_a_port_that_the_network_can_reach_fails(address: str) -> None:
    result = check_docker_api(API, listening(address))
    assert (result.id, result.status, result.severity) == (
        "LNX-009",
        Status.FAIL,
        Severity.CRITICAL,
    )
    assert "2375/tcp" in " ".join(result.evidence)


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
def test_a_port_for_this_system_only_passes(address: str) -> None:
    result = check_docker_api(API, listening(address))
    assert result.status is Status.PASS
    assert "2375/tcp" in " ".join(result.evidence)


def test_a_port_that_nobody_listens_on_passes() -> None:
    """For example the port of a daemon that runs inside a container."""
    assert check_docker_api(API, listening("0.0.0.0", 22)).status is Status.PASS


@pytest.mark.parametrize(
    "listeners", [Unavailable("no list"), listening("127.0.0.1", incomplete=("tcp6 is broken",))]
)
def test_an_unknown_list_of_services_is_never_a_pass(listeners: Listeners | Unavailable) -> None:
    assert check_docker_api(API, listeners).status is Status.SKIPPED


def test_a_daemon_without_a_network_port_passes() -> None:
    data = DockerApi(frozenset(), ())
    assert check_docker_api(data, Unavailable("no list")).status is Status.PASS


def test_the_last_configuration_file_wins(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text("{}")
    (tmp_path / "b.json").write_text('{"hosts": ["tcp://0.0.0.0:2375"]}')
    args = [f"--config-file={tmp_path / name}" for name in ("a.json", "b.json")]
    assert open_ports(daemon(tmp_path, *args)) == tcp(2375)


def test_a_relative_configuration_file_is_read_from_the_folder_of_the_daemon(
    tmp_path: Path,
) -> None:
    folder = daemon(tmp_path, "--config-file", "my.json")
    (folder / "42" / "cwd").mkdir()  # In a real system, a link to the folder of the program
    (folder / "42" / "cwd" / "my.json").write_text('{"hosts": ["tcp://0.0.0.0:2375"]}')
    assert open_ports(folder) == tcp(2375)


def test_a_named_configuration_file_that_is_missing_is_never_a_pass(tmp_path: Path) -> None:
    data = collect(daemon(tmp_path, "--config-file", "/missing/daemon.json"))
    assert check_docker_api(data, Listeners((), ())).status is Status.SKIPPED


def test_a_configuration_that_could_protect_the_port_is_not_a_failure(tmp_path: Path) -> None:
    """The unreadable file may contain tlsverify, so the answer is not known."""
    data = collect(daemon(tmp_path, "-H", "tcp://0.0.0.0:2375", config="{broken"))
    assert check_docker_api(data, listening("0.0.0.0")).status is Status.SKIPPED


def test_a_port_that_docker_picks_itself_is_never_a_pass(tmp_path: Path) -> None:
    data = collect(daemon(tmp_path, "-H", "tcp://0.0.0.0:0"))
    assert check_docker_api(data, listening("0.0.0.0", 40000)).status is Status.SKIPPED


def test_a_system_without_proc_is_skipped(tmp_path: Path) -> None:
    data = collect(tmp_path / "missing")
    assert check_docker_api(data, Unavailable("no list")).status is Status.SKIPPED


def test_a_daemon_of_a_normal_user_has_its_own_configuration() -> None:
    assert default_config(0) == Path("/etc/docker/daemon.json")
    if os.getuid():
        assert default_config(os.getuid()) == Path.home() / ".config/docker/daemon.json"


def test_the_configuration_of_the_owner_of_the_daemon_is_used(tmp_path: Path) -> None:
    asked: list[int] = []

    def config_for(user: int) -> Path:
        asked.append(user)
        return tmp_path / "missing.json"

    collect_docker_api(daemon(tmp_path), config_for)
    assert asked == [(tmp_path / "42").stat().st_uid]
