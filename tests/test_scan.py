from ssc.checks.base import CheckInfo
from ssc.collectors.base import Unavailable
from ssc.collectors.files import WritableSearch
from ssc.models import Result, Severity, Status
from ssc.scan import HostCheck, HostData, run_host_checks

INFO = CheckInfo("TST-001", "Test", Severity.HIGH, "why", "fix", "ref")
NOTHING = Unavailable("test")
DATA = HostData(
    ssh=NOTHING,
    accounts=NOTHING,
    shadow=NOTHING,
    etc=WritableSearch((), 0),
    listeners=NOTHING,
    allowed_ports=frozenset(),
)


def passes(data: HostData) -> Result:
    return INFO.result(Status.PASS, "host", "fine")


def crashes(data: HostData) -> Result:
    raise RuntimeError("private detail")


def test_every_check_gives_a_result() -> None:
    scan = run_host_checks([HostCheck(INFO, passes), HostCheck(INFO, passes)], DATA)
    assert [r.status for r in scan.results] == [Status.PASS, Status.PASS]
    assert scan.errors == ()


def test_a_crashing_check_is_skipped_and_the_others_still_run() -> None:
    scan = run_host_checks([HostCheck(INFO, crashes), HostCheck(INFO, passes)], DATA)
    assert [r.status for r in scan.results] == [Status.SKIPPED, Status.PASS]
    assert scan.errors == ("TST-001 stopped with an internal error (RuntimeError).",)


def test_a_crash_message_does_not_reach_the_report() -> None:
    scan = run_host_checks([HostCheck(INFO, crashes)], DATA)
    assert "private detail" not in scan.model_dump_json()
