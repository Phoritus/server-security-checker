"""The rules for LNX-007."""

from pathlib import Path

import pytest

from ssc.checks.network import check_exposed_services
from ssc.collectors.base import Unavailable
from ssc.collectors.network import Listener, Listeners, Port, collect_listeners
from ssc.models import Severity, Status

HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
ANY_V6 = "0" * 32
LOOPBACK_V6 = "0" * 24 + "01000000"
MAPPED_ANY = "0000000000000000FFFF000000000000"
MAPPED_LOOPBACK = "0000000000000000FFFF00000100007F"
NONE: frozenset[Port] = frozenset()


def line(address: str, port: int, state: str) -> str:
    zero = "0" * len(address)
    return f"   0: {address}:{port:04X} {zero}:0000 {state} 00000000:00000000 00:00000000 0 0\n"


def proc(folder: Path, **files: str) -> Path:
    for name in ("tcp", "udp"):
        (folder / name).write_text(HEADER + files.pop(name, ""))
    for name, text in files.items():
        (folder / name).write_text(HEADER + text)
    return folder


def listeners(*items: tuple[str, int, str], incomplete: tuple[str, ...] = ()) -> Listeners:
    return Listeners(tuple(Listener(a, Port(n, p)) for a, n, p in items), incomplete)


def read(folder: Path) -> Listeners:
    data = collect_listeners(folder)
    assert isinstance(data, Listeners)
    return data


def test_reads_tcp_and_udp_addresses(tmp_path: Path) -> None:
    data = read(
        proc(
            tmp_path,
            tcp=line("00000000", 22, "0A") + line("0100007F", 5432, "0A"),
            udp=line("0100A8C0", 53, "07"),
            tcp6=line(ANY_V6, 80, "0A") + line(LOOPBACK_V6, 81, "0A"),
        )
    )
    assert set(data.items) == set(
        listeners(
            ("0.0.0.0", 22, "tcp"),
            ("127.0.0.1", 5432, "tcp"),
            ("192.168.0.1", 53, "udp"),
            ("::", 80, "tcp"),
            ("::1", 81, "tcp"),
        ).items
    )


def test_connections_are_not_listeners(tmp_path: Path) -> None:
    text = line("00000000", 22, "01")
    assert read(proc(tmp_path, tcp=text, udp=text)).items == ()


def test_ipv4_inside_ipv6_is_read_as_ipv4(tmp_path: Path) -> None:
    data = read(proc(tmp_path, tcp6=line(MAPPED_ANY, 1, "0A") + line(MAPPED_LOOPBACK, 2, "0A")))
    assert [item.address for item in data.items] == ["0.0.0.0", "127.0.0.1"]


def test_a_system_without_ipv6_is_complete(tmp_path: Path) -> None:
    assert read(proc(tmp_path)).incomplete == ()


def test_a_missing_ipv4_file_or_a_broken_line_is_incomplete(tmp_path: Path) -> None:
    proc(tmp_path, tcp="rubbish\n")
    (tmp_path / "udp").unlink()
    data = read(tmp_path)
    assert len(data.incomplete) == 2
    assert check_exposed_services(data, NONE).status is Status.SKIPPED


def test_no_network_data_at_all_is_unavailable(tmp_path: Path) -> None:
    data = collect_listeners(tmp_path)
    assert isinstance(data, Unavailable)
    assert check_exposed_services(data, NONE).status is Status.SKIPPED


@pytest.mark.parametrize("address", ["0.0.0.0", "::"])
@pytest.mark.parametrize("protocol", ["tcp", "udp"])
def test_listening_everywhere_fails(address: str, protocol: str) -> None:
    result = check_exposed_services(listeners((address, 80, protocol)), NONE)
    assert (result.id, result.status, result.severity) == (
        "LNX-007",
        Status.FAIL,
        Severity.MEDIUM,
    )
    assert f"80/{protocol}" in result.evidence[0]


@pytest.mark.parametrize("address", ["127.0.0.1", "127.0.0.53", "::1"])
def test_loopback_passes(address: str) -> None:
    assert check_exposed_services(listeners((address, 80, "tcp")), NONE).status is Status.PASS


def test_nothing_listening_passes() -> None:
    assert check_exposed_services(listeners(), NONE).status is Status.PASS


def test_an_allowed_port_passes_but_is_still_shown() -> None:
    data = listeners(("0.0.0.0", 22, "tcp"), ("::", 22, "tcp"))
    result = check_exposed_services(data, frozenset({Port(22, "tcp")}))
    assert result.status is Status.PASS
    assert "22/tcp" in " ".join(result.evidence)


def test_allowing_tcp_does_not_allow_udp() -> None:
    data = listeners(("0.0.0.0", 53, "udp"))
    assert check_exposed_services(data, frozenset({Port(53, "tcp")})).status is Status.FAIL


def test_a_specific_address_is_shown_but_does_not_fail() -> None:
    result = check_exposed_services(listeners(("192.168.0.1", 80, "tcp")), NONE)
    assert result.status is Status.PASS
    assert "192.168.0.1" in " ".join(result.evidence)


def test_a_finding_with_missing_data_says_so() -> None:
    data = listeners(("0.0.0.0", 80, "tcp"), incomplete=("udp could not be read",))
    result = check_exposed_services(data, NONE)
    assert result.status is Status.FAIL
    assert "udp could not be read" in " ".join(result.evidence)


@pytest.mark.parametrize("text", ["22/tcp", "22/TCP"])
def test_a_port_is_read_from_text(text: str) -> None:
    assert Port.parse(text) == Port(22, "tcp")


@pytest.mark.parametrize("text", ["22", "0/tcp", "65536/tcp", "x/tcp", "22/icmp", "-1/udp", ""])
def test_a_bad_port_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match="22/tcp"):
        Port.parse(text)


def test_one_broken_line_does_not_hide_the_others(tmp_path: Path) -> None:
    data = read(proc(tmp_path, tcp="rubbish\n" + line("00000000", 80, "0A")))
    assert check_exposed_services(data, NONE).status is Status.FAIL
