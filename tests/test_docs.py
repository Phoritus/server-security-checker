"""The documents must match the checks in the code."""

from pathlib import Path

import pytest

from ssc.checks.base import CheckInfo
from ssc.scan import DOCKER_CHECKS, HOST_CHECKS

ROOT = Path(__file__).parent.parent
CHECKS = [*(c.info for c in HOST_CHECKS), *(c.info for c in DOCKER_CHECKS)]


@pytest.mark.parametrize("info", CHECKS, ids=lambda info: info.id)
def test_each_check_is_documented_with_its_title_and_severity(info: CheckInfo) -> None:
    readme = (ROOT / "README.md").read_text("utf-8").replace("`", "")
    reference = (ROOT / "docs/checks.md").read_text("utf-8").replace("`", "")
    assert f"| {info.id} | {info.title} | {info.severity}" in readme
    assert f"### {info.id}: {info.title} ({info.severity}" in reference


def test_check_ids_are_unique() -> None:
    assert len({info.id for info in CHECKS}) == len(CHECKS) == 20
