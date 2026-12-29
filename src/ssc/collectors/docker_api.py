"""Read how the Docker daemon on this system offers its API to the network."""

import json
import pwd
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ssc.collectors.network import Port

HOST_OPTION = re.compile(r"-D?H=?(.*)|--host(?:=(.*))?")
TRUE = {"1", "t", "true"}
HIDDEN = "the programs of other users are hidden"


@dataclass(frozen=True)
class DockerApi:
    """Ports that ask no caller for a certificate, and a reason for each unread part.

    The address of a port is not kept. Docker has its own rules for a missing address, so the
    list of open ports is the better source.
    """

    unprotected_ports: frozenset[Port]
    incomplete: tuple[str, ...]


def default_config(user: int) -> Path:
    """The configuration file of a daemon that runs as this user ID."""
    if user == 0:
        return Path("/etc/docker/daemon.json")
    return Path(pwd.getpwuid(user).pw_dir, ".config/docker/daemon.json")


def collect_docker_api(
    proc: Path = Path("/proc"), config_for: Callable[[int], Path] = default_config
) -> DockerApi:
    ports: set[Port] = set()
    incomplete: dict[str, None] = {}  # Keeps the order and drops duplicates
    try:
        numbers = [folder.name for folder in proc.iterdir() if folder.name.isdecimal()]
    except OSError as error:
        return DockerApi(frozenset(), (f"{proc} could not be read ({error.strerror})",))
    if "1" not in numbers:  # Program 1 always runs. If it is hidden, others may be too.
        incomplete[HIDDEN] = None
    for number in numbers:
        try:
            command = (proc / number / "cmdline").read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            continue  # The program has ended
        except OSError:
            incomplete[HIDDEN] = None
            continue
        name, *args = command.decode(errors="replace").removesuffix("\0").split("\0")
        if name.rpartition("/")[2] != "dockerd":
            continue
        try:
            config = _read_config(proc / number, args, config_for)
        except (OSError, ValueError, KeyError) as error:
            # Name only the error type: its message could contain part of the file.
            reason = f"the settings of a Docker daemon could not be read ({type(error).__name__})"
            incomplete[reason] = None
            continue  # The settings may protect the port, so nothing is known about it
        ports |= _unprotected_ports(args, config)
    if any(port.number == 0 for port in ports):
        incomplete["a Docker daemon chose its port by itself"] = None
    return DockerApi(frozenset(port for port in ports if port.number), tuple(incomplete))


def _read_config(
    process: Path, args: Sequence[str], config_for: Callable[[int], Path]
) -> dict[str, object]:
    if named := _option(args, "config-file"):
        # A relative path starts at the folder of the daemon, not at the folder of ssc
        text = (process / "cwd" / named).read_text(encoding="utf-8")
    else:
        try:
            text = config_for(process.stat().st_uid).read_text(encoding="utf-8")
        except FileNotFoundError:  # The default file does not have to exist
            return {}
    config = json.loads(text)
    if not isinstance(config, dict) or not isinstance(config.get("hosts", []), list):
        raise ValueError
    return config


def _option(args: Sequence[str], name: str) -> str | None:
    """The value of an option. Like Docker, use the last one if it is given twice."""
    value = None
    for i, arg in enumerate(args):
        if arg.startswith(f"--{name}="):
            value = arg.partition("=")[2]
        elif arg == f"--{name}" and i + 1 < len(args):
            value = args[i + 1]
    return value


def _is_on(args: Sequence[str], config: dict[str, object], name: str) -> bool:
    is_on = config.get(name) is True
    for arg in args:
        option, separator, value = arg.partition("=")
        if option == f"--{name}":
            is_on = not separator or value.lower() in TRUE
    return is_on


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
