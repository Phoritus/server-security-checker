"""Read which services are waiting for network connections."""

import ipaddress
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Self

from ssc.collectors.base import Unavailable

# The state column in /proc/net: LISTEN for TCP, and "no connection" for UDP, which has no
# listening state.
WAITING = {"tcp": "0A", "udp": "07"}


@dataclass(frozen=True, order=True)
class Port:
    number: int
    protocol: str

    @classmethod
    def parse(cls, text: str) -> Self:
        number, _, protocol = text.lower().partition("/")
        if number.isdecimal() and 1 <= int(number) <= 65535 and protocol in WAITING:
            return cls(int(number), protocol)
        raise ValueError(f"'{text}' is not a port. Use a form like 22/tcp or 53/udp.")

    def __str__(self) -> str:
        return f"{self.number}/{self.protocol}"


@dataclass(frozen=True)
class Listener:
    address: str
    port: Port


@dataclass(frozen=True)
class Listeners:
    """Every service found, and a reason for each part that could not be read."""

    items: tuple[Listener, ...]
    incomplete: tuple[str, ...]


def collect_listeners(folder: Path = Path("/proc/net")) -> Listeners | Unavailable:
    """Read the kernel's own tables, so no other program is needed."""
    items: dict[Listener, None] = {}  # Keeps the order and drops duplicates
    incomplete: list[str] = []
    files_read = 0
    for name in ("tcp", "tcp6", "udp", "udp6"):
        path = folder / name
        try:
            lines = path.read_text(encoding="ascii", errors="replace").splitlines()[1:]
        except FileNotFoundError:
            if not name.endswith("6"):  # Without IPv6 the kernel has no such file
                incomplete.append(f"{path} does not exist")
            continue
        except OSError as error:
            incomplete.append(f"{path} could not be read ({error.strerror})")
            continue
        files_read += 1
        protocol = name.removesuffix("6")
        broken = 0
        for line in lines:
            try:
                _, local, _, state = line.split()[:4]
                address, port = local.split(":")
                listener = Listener(_address(address), Port(int(port, 16), protocol))
            except (ValueError, OverflowError):
                broken += 1
                continue
            if state == WAITING[protocol]:
                items[listener] = None
        if broken:
            incomplete.append(f"{path} has {broken} line(s) that could not be understood")
    if not files_read:
        return Unavailable(f"The list of network services could not be read from {folder}.")
    return Listeners(tuple(items), tuple(incomplete))


def _address(text: str) -> str:
    """Turn the kernel's hexadecimal address into the usual form.

    The kernel writes each group of four bytes as one number, in the processor's byte order.
    """
    groups = [text[i : i + 8] for i in range(0, len(text), 8)]
    raw = b"".join(int(group, 16).to_bytes(4, sys.byteorder) for group in groups)
    address = ipaddress.ip_address(raw)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)
