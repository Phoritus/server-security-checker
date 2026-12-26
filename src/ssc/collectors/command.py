"""Run a system command safely: argument list, timeout, no shell."""

import os
import subprocess  # nosec B404
from collections.abc import Sequence
from dataclasses import dataclass


class CommandError(Exception):
    """The command could not be started or took too long."""


@dataclass(frozen=True)
class CommandOutput:
    returncode: int
    stdout: str
    stderr: str


def run_command(args: Sequence[str], timeout: float = 10) -> CommandOutput:
    try:
        done = subprocess.run(  # noqa: S603  # nosec B603
            list(args),
            capture_output=True,
            timeout=timeout,
            check=False,
            stdin=subprocess.DEVNULL,
            env={**os.environ, "LC_ALL": "C"},
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired as error:
        raise CommandError(f"{args[0]} timed out after {timeout:g} seconds") from error
    except OSError as error:
        raise CommandError(f"{args[0]} could not run ({error.strerror})") from error
    return CommandOutput(done.returncode, done.stdout, done.stderr)
