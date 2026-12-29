"""Read how the Docker daemon on this system offers its API to the network."""

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from ssc.collectors.network import Port

HOST_OPTION = re.compile(r"-D?H=?(.*)|--host(?:=(.*))?")
TRUE = {"1", "t", "true"}


@dataclass(frozen=True)
class DockerApi:
    """Ports that ask no caller for a certificate, and a reason for each unread part.

    The address of a port is not kept. Docker has its own rules for a missing address, so the
    list of open ports is the better source.
    """

    unprotected_ports: frozenset[Port]
    incomplete: tuple[str, ...]


def collect_docker_api(
    proc: Path = Path("/proc"), config: Path = Path("/etc/docker/daemon.json")
) -> DockerApi:
    ports: set[Port] = set()
    incomplete: dict[str, None] = {}  # Keeps the order and drops duplicates
    # Program 1 always runs. If it cannot be seen, others may be hidden too.
    numbers = {"1", *(folder.name for folder in proc.iterdir() if folder.name.isdecimal())}
    for number in numbers:
        try:
            command = (proc / number / "cmdline").read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            if number == "1":
                incomplete["the programs of other users are hidden"] = None
            continue  # The program has ended
        except OSError:
            incomplete["the programs of other users are hidden"] = None
            continue
        name, *args = command.decode(errors="replace").removesuffix("\0").split("\0")
        if name.rpartition("/")[2] != "dockerd":
            continue
        path = Path(_option(args, "--config-file") or config)
        try:
            ports |= _unprotected_ports(args, _read_config(path))
        except (OSError, ValueError) as error:
            # Name only the error type: its message could contain part of the file.
            incomplete[f"{path} could not be read ({type(error).__name__})"] = None
            ports |= _unprotected_ports(args, {})
    return DockerApi(frozenset(ports), tuple(incomplete))


def _read_config(path: Path) -> dict[str, object]:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(config, dict) or not isinstance(config.get("hosts", []), list):
        raise ValueError
    return config


def _option(args: Sequence[str], name: str) -> str | None:
    for i, arg in enumerate(args):
        if arg.startswith(f"{name}="):
            return arg.partition("=")[2]
        if arg == name:
            return args[i + 1] if i + 1 < len(args) else None
    return None


def _is_on(args: Sequence[str], config: dict[str, object], name: str) -> bool:
    for arg in args:
        option, _, value = arg.partition("=")
        if option == f"--{name}":
            return value.lower() in TRUE or option == arg
    return config.get(name) is True


def _unprotected_ports(args: Sequence[str], config: dict[str, object]) -> set[Port]:
    if _is_on(args, config, "tlsverify"):  # Only callers with a certificate are accepted
        return set()
    hosts = config.get("hosts", [])
    addresses = [str(host) for host in hosts] if isinstance(hosts, list) else []
    for i, arg in enumerate(args):
        if match := HOST_OPTION.fullmatch(arg):
            addresses.append(match[1] or match[2] or "".join(args[i + 1 : i + 2]))

    default = 2376 if _is_on(args, config, "tls") else 2375
    ports = set()
    for address in addresses:
        scheme, separator, rest = address.rpartition("://")
        if not address or (separator and scheme != "tcp"):  # Such as unix:// and fd://
            continue
        number = rest.partition("/")[0].rpartition(":")[2]
        ports.add(Port(int(number) if number.isdecimal() else default, "tcp"))
    return ports
