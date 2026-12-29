"""What every collector has in common."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Unavailable:
    """Data that could not be read, and why."""

    reason: str
