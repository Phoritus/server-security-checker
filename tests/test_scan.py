import pytest

from docker_data import container
from ssc import scan
from ssc.checks.base import CheckInfo
from ssc.collectors.base import Unavailable
from ssc.collectors.docker import Containers, DockerError
from ssc.collectors.docker_api import DockerApi
from ssc.collectors.files import WritableSearch
from ssc.models import Result, ScanResult, Severity, Status
from ssc.scan import Check, HostData, combine, run_checks

INFO = CheckInfo("TST-001", "Test", Severity.HIGH, "why", "fix", "ref")
NOTHING = Unavailable("test")
DATA = HostData(
    ssh=NOTHING,
    accounts=NOTHING,
    empty_passwords=NOTHING,
    shadow=NOTHING,
    etc=WritableSearch((), 0),
    listeners=NOTHING,
    docker_api=DockerApi(frozenset(), ()),
    allowed_ports=frozenset(),
)


def passes(data: HostData) -> Result:
    return INFO.result(Status.PASS, "host", "fine")


def crashes(data: HostData) -> Result:
    raise RuntimeError("private detail")


def test_every_check_gives_a_result() -> None:
    outcome = run_checks([Check(INFO, passes), Check(INFO, passes)], DATA, "host")
    assert [r.status for r in outcome.results] == [Status.PASS, Status.PASS]
    assert outcome.errors == ()


def test_a_crashing_check_is_skipped_and_the_others_still_run() -> None:
    outcome = run_checks([Check(INFO, crashes), Check(INFO, passes)], DATA, "host")
    assert [r.status for r in outcome.results] == [Status.SKIPPED, Status.PASS]
    assert outcome.errors == ("TST-001 stopped with an internal error (RuntimeError).",)


def test_a_crash_message_does_not_reach_the_report() -> None:
    outcome = run_checks([Check(INFO, crashes)], DATA, "host")
    assert "private detail" not in outcome.model_dump_json()


def test_combining_scans_keeps_everything() -> None:
    result = INFO.result(Status.PASS, "host", "fine")
    one = ScanResult(results=(result,), errors=("e1",), notes=("n1",))
    two = ScanResult(results=(result,), errors=("e2",), notes=("n2",))
    assert combine([one, two]) == ScanResult(
        results=(result, result), errors=("e1", "e2"), notes=("n1", "n2")
    )


def test_every_container_gets_every_check(monkeypatch: pytest.MonkeyPatch) -> None:
    found = Containers((container(Name="/a"), container(Name="/b")), errors=("e",), notes=("n",))
    monkeypatch.setattr(scan, "collect_containers", lambda *args: found)
    result = scan.scan_docker(include_stopped=False, projects=[])
    assert len(result.results) == 2 * len(scan.DOCKER_CHECKS)
    assert {r.target for r in result.results} == {"a (running)", "b (running)"}
    assert (result.errors, result.notes) == (("e",), ("n",))


def test_docker_that_cannot_be_reached_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object) -> Containers:
        raise DockerError("Docker could not be reached.")

    monkeypatch.setattr(scan, "collect_containers", fail)
    result = scan.scan_docker(include_stopped=False, projects=[])
    assert (result.results, result.errors) == ((), ("Docker could not be reached.",))
