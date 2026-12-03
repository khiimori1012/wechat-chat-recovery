"""Validate offline file paths without following user-controlled links."""
from pathlib import Path
import sys


def checked_path(value, existing=True, *, error=ValueError):
    path = Path(value)
    link_error = "symlink_or_parent_traversal_not_allowed"
    if ".." in path.parts:
        raise error(link_error)
    path = path.absolute()

    if sys.platform == "darwin" and path.anchor == "/" and path.parts[1:2] in (("var",), ("tmp",)):
        root = Path("/", path.parts[1])
        if root.is_symlink():
            expected = Path("/private", root.name)
            if root.lstat().st_uid != 0 or Path("/") / root.readlink() != expected:
                raise error(link_error)
            path = expected.joinpath(*path.parts[2:])

    if any(part.is_symlink() for part in (*reversed(path.parents), path)):
        raise error(link_error)
    if existing and not path.is_file():
        raise error("input_not_regular_file")
    return path
