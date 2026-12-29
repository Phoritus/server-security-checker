"""Read file permissions."""

import grp
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from ssc.collectors.base import Unavailable


@dataclass(frozen=True)
class FilePermissions:
    path: str
    uid: int
    group: str
    mode: int


@dataclass(frozen=True)
class WritableSearch:
    """Paths that any user can write to, and how many places could not be searched."""

    paths: tuple[str, ...]
    unreadable: int


def collect_permissions(path: Path) -> FilePermissions | Unavailable:
    try:
        info = path.stat()
    except OSError as error:
        return Unavailable(f"The permissions of {path} could not be read ({error.strerror}).")
    return FilePermissions(
        str(path), info.st_uid, _group_name(info.st_gid), stat.S_IMODE(info.st_mode)
    )


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:  # The group was deleted
        return str(gid)


def find_world_writable(top: Path) -> WritableSearch:
    """Search a folder without following symbolic links."""
    found: list[str] = []
    unreadable: list[OSError] = []

    def look_at(path: str) -> None:
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            if path == str(top):
                raise
            return  # Deleted during the search
        except OSError as error:
            unreadable.append(error)
            return
        if mode & stat.S_IWOTH and not stat.S_ISLNK(mode):
            # A file name can hold bytes that are not UTF-8, which a report cannot
            found.append(os.fsencode(path).decode("utf-8", "replace"))

    try:
        look_at(str(top))
    except FileNotFoundError as error:
        unreadable.append(error)
        return WritableSearch((), len(unreadable))
    for folder, folders, files in os.walk(top, onerror=unreadable.append):
        for name in (*folders, *files):
            look_at(os.path.join(folder, name))
    return WritableSearch(tuple(sorted(found)), len(unreadable))
