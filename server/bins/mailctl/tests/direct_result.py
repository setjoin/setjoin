"""Direct command reports include status, both streams and typed side effects."""

from typing import NamedTuple


class Report(NamedTuple):
    code: int = 0
    out: str = ""
    err: str = ""


def failure(reason, *, out="", prefix=""):
    return Report(1, out, prefix + "Error: " + reason + "\n")


def help_text(command, options):
    return f"Usage of {command}:\n" + "".join(
        f"  -{name}\n    \t{hint}\n" for name, hint in options
    )
