import sys

import pytest

from ssc.collectors.command import CommandError, run_command


def test_returns_output_and_exit_status() -> None:
    code = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"
    output = run_command([sys.executable, "-c", code])
    assert (output.returncode, output.stdout, output.stderr) == (3, "out\n", "err\n")


def test_shell_characters_are_passed_as_plain_text() -> None:
    output = run_command([sys.executable, "-c", "import sys; print(sys.argv[1])", "$(id); ls"])
    assert output.stdout == "$(id); ls\n"


def test_a_slow_command_is_stopped() -> None:
    with pytest.raises(CommandError, match="timed out"):
        run_command([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.2)


def test_a_missing_command_is_reported() -> None:
    with pytest.raises(CommandError, match="could not run"):
        run_command(["/nonexistent/command"])


def test_output_that_is_not_utf8_does_not_crash() -> None:
    code = "import sys; sys.stdout.buffer.write(b'\\xff')"
    assert run_command([sys.executable, "-c", code]).stdout == "\ufffd"
