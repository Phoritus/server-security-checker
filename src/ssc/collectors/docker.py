"""Read container settings with the docker command.

The output of `docker inspect` contains the values of environment variables, which can be
secrets. Never store, log or report that output. `parse_container` keeps only what checks need.
"""

import json
import re
import shutil
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from ssc.collectors.command import CommandError, CommandOutput, run_command

CommandRunner = Callable[[Sequence[str]], CommandOutput]

EVERY_ADDRESS = ("", "0.0.0.0", "::")  # noqa: S104  # nosec B104 - compared, never opened

# One command has a length limit, about 32,000 characters on Windows, and each ID has 64
MAX_IDS_PER_COMMAND = 100

NOT_SECRET = frozenset({"", "yes", "no", "true", "false", "on", "off"})
URL_PASSWORD = re.compile(r"://[^/\s:@]*:[^/\s@]+@")


class DockerError(Exception):
    """Docker could not be asked. The message is safe to show in a report."""


@dataclass(frozen=True)
class Mount:
    kind: str
    source: str
    destination: str
    read_only: bool


@dataclass(frozen=True)
class PublishedPort:
    """A container port opened on the host. An empty address means every interface."""

    host_address: str
    host_port: str
    container_port: str


@dataclass(frozen=True)
class Variable:
    """What is known about an environment variable. Its value is never kept."""

    could_be_secret: bool  # False for no value and for a plain on/off switch
    has_url_password: bool = False  # Such as postgres://user:password@host


@dataclass(frozen=True)
class Container:
    """The settings of one container. None means that Docker did not report the setting."""

    name: str
    state: str
    user: str | None
    privileged: bool | None
    network_mode: str | None
    pid_mode: str | None
    security_options: tuple[str, ...] | None
    memory_limit: int | None
    added_capabilities: tuple[str, ...] | None
    mounts: tuple[Mount, ...] | None
    ports: tuple[PublishedPort, ...] | None
    environment: dict[str, Variable] | None

    @property
    def target(self) -> str:
        return f"{self.name} ({self.state})"


@dataclass(frozen=True)
class Containers:
    containers: tuple[Container, ...]
    errors: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


def find_docker() -> str | None:
    """Find docker on PATH, because its folder differs between Linux, macOS and WSL."""
    return shutil.which("docker")


def run_docker(args: Sequence[str]) -> CommandOutput:
    return run_command(args, timeout=30)  # Slower than local commands on Docker Desktop


def collect_containers(
    docker: str | None,
    include_stopped: bool = False,
    projects: Sequence[str] = (),
    run: CommandRunner = run_docker,
) -> Containers:
    if docker is None:
        raise DockerError("The docker command was not found.")

    def list_ids(everything: bool, project: str | None = None) -> list[str]:
        args = [docker, "ps", "--no-trunc", "--format", "{{.ID}}"]
        if everything:
            args.append("--all")
        if project is not None:
            args += ["--filter", f"label=com.docker.compose.project={project}"]
        return _ask(run, args).split()

    errors: list[str] = []
    notes: list[str] = []
    ids: list[str] = []
    if projects:
        for project in dict.fromkeys(projects):
            found = list_ids(include_stopped, project)
            ids += found
            if found:
                continue
            if not include_stopped and list_ids(True, project):
                errors.append(
                    f"The Compose project '{project}' has no running containers. "
                    "Add --include-stopped to check the others."
                )
            else:
                errors.append(f"No containers belong to the Compose project '{project}'.")
    else:
        ids = list_ids(include_stopped)
        if not ids:
            hint = "" if include_stopped else " Add --include-stopped to check the others."
            kind = "" if include_stopped else "running "
            notes.append(f"No {kind}containers were found.{hint}")

    containers: list[Container] = []
    for start in range(0, len(ids), MAX_IDS_PER_COMMAND):
        containers += _inspect(run, docker, ids[start : start + MAX_IDS_PER_COMMAND])
    return Containers(tuple(containers), tuple(errors), tuple(notes))


def _inspect(run: CommandRunner, docker: str, ids: Sequence[str]) -> tuple[Container, ...]:
    text = _ask(run, [docker, "inspect", "--type", "container", *ids], allow_missing=True)
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        # "from None" also keeps the raw output out of any error report
        raise DockerError("The output of docker inspect could not be understood.") from None
    return tuple(parse_container(item) for item in data)


def _ask(run: CommandRunner, args: Sequence[str], allow_missing: bool = False) -> str:
    """Run docker. Its own messages can contain personal paths, so they are not repeated."""
    try:
        output = run(args)
    except CommandError as error:
        raise DockerError("The docker command did not start or took too long.") from error
    if output.returncode == 0:
        return output.stdout
    problems = output.stderr.strip().splitlines()
    if allow_missing and problems and all("no such container" in p.lower() for p in problems):
        return output.stdout  # A container was removed after it was listed
    if "permission denied" in output.stderr.lower():
        raise DockerError("This user does not have permission to use Docker.")
    raise DockerError("Docker could not be reached. Check that it is running.")


def parse_container(data: dict[str, Any]) -> Container:
    name = _read(data, str, "Name")
    return Container(
        name=(name or "unknown").removeprefix("/"),
        state=_read(data, str, "State", "Status") or "unknown state",
        user=_read(data, str, "Config", "User"),
        privileged=_read(data, bool, "HostConfig", "Privileged"),
        network_mode=_read(data, str, "HostConfig", "NetworkMode"),
        pid_mode=_read(data, str, "HostConfig", "PidMode"),
        security_options=_strings(data, "HostConfig", "SecurityOpt"),
        memory_limit=_read(data, int, "HostConfig", "Memory"),
        added_capabilities=_strings(data, "HostConfig", "CapAdd"),
        mounts=_mounts(data),
        ports=_ports(data),
        environment=_environment(data),
    )


def _read[T](data: dict[str, Any], kind: type[T], *path: str, if_null: T | None = None) -> T | None:
    """Get a value, or None when it is missing or has the wrong type."""
    value: Any = data
    for key in path:
        if not isinstance(value, dict) or key not in value:
            return None
        value = value[key]
    if value is None:
        return if_null
    return value if isinstance(value, kind) else None


def _strings(data: dict[str, Any], *path: str) -> tuple[str, ...] | None:
    # Docker writes null for an empty list
    values = _read(data, list, *path, if_null=[])
    if values is None or not all(isinstance(value, str) for value in values):
        return None
    return tuple(values)


def _environment(data: dict[str, Any]) -> dict[str, Variable] | None:
    variables = _strings(data, "Config", "Env")
    if variables is None:
        return None
    parts = (variable.partition("=") for variable in variables)
    return {
        name: Variable(
            could_be_secret=value.lower() not in NOT_SECRET,
            has_url_password=bool(URL_PASSWORD.search(value)),
        )
        for name, _, value in parts
    }


def _mounts(data: dict[str, Any]) -> tuple[Mount, ...] | None:
    values = _read(data, list, "Mounts", if_null=[])
    if values is None or not all(isinstance(value, dict) for value in values):
        return None
    return tuple(
        Mount(
            kind=str(value.get("Type", "")),
            source=str(value.get("Source", "")),
            destination=str(value.get("Destination", "")),
            read_only=value.get("RW") is False,
        )
        for value in values
    )


def _ports(data: dict[str, Any]) -> tuple[PublishedPort, ...] | None:
    """Join the configured ports with the active ones.

    A container that never started has only configured ports. `docker run -P` has only active
    ones.
    """
    configured = _read(data, dict, "HostConfig", "PortBindings", if_null={})
    active = _read(data, dict, "NetworkSettings", "Ports", if_null={})
    if configured is None or active is None:
        return None
    ports: dict[PublishedPort, None] = {}  # Keeps the order and drops duplicates
    for source in (configured, active):
        for container_port, bindings in source.items():
            if bindings is None:  # The port is not published
                continue
            if not isinstance(bindings, list) or not all(isinstance(b, dict) for b in bindings):
                return None
            for binding in bindings:
                address = str(binding.get("HostIp", ""))
                if address in EVERY_ADDRESS:
                    address = ""
                number = str(binding.get("HostPort", ""))
                ports[PublishedPort(address, number, container_port)] = None
    # Leave out "any free port" when the port that Docker picked is known
    numbered = {port.container_port for port in ports if port.host_port}
    return tuple(p for p in ports if p.host_port or p.container_port not in numbered)
