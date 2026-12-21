"""Resolve only completed server builds at an exact repository tag and head."""

import os
import re
import subprocess
import sys
from pathlib import Path

from inventory import calver
from trust import parse, read, require

WORKFLOW = ".github/workflows/server-build.yml"
REPO = "setjoin/setjoin"


def api(path):
    return parse(subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}"]))


def check(repo, run_id, version, head):
    calver(version)
    require(repo == REPO and re.fullmatch("[1-9][0-9]*", run_id), "invalid build run")
    require(re.fullmatch("[0-9a-f]{40}", head), "invalid build SHA")
    workflow = read(Path(__file__).resolve().parents[2] / WORKFLOW).decode()
    runners = re.findall(r"^\s*runs-on:\s*(.+)$", workflow, re.MULTILINE)
    require(runners == ["ubuntu-24.04"], "unexpected server build runner")
    run = api(f"actions/runs/{run_id}")
    tag = "v" + version
    require(
        str(run["id"]) == run_id
        and run["path"] == WORKFLOW
        and run["event"] == "push"
        and run["head_branch"] == tag
        and run["head_sha"] == head
        and run["head_repository"]["full_name"] == repo
        and run["repository"]["full_name"] == repo
        and run["status"] == "completed"
        and run["conclusion"] == "success",
        "build run does not match release",
    )
    ref = api(f"git/ref/tags/{tag}")
    require(ref["ref"] == f"refs/tags/{tag}", "wrong tag")
    for depth in range(8):
        target = ref["object"]
        sha = target["sha"]
        require(re.fullmatch("[0-9a-f]{40}", sha), "invalid tag SHA")
        if target["type"] == "commit":
            require(sha == head, "tag head mismatch")
            return
        require(target["type"] == "tag", "invalid tag object")
        require(depth < 7, "too many tag indirections")
        ref = api(f"git/tags/{sha}")


if __name__ == "__main__":
    version, head = sys.argv[1:]
    check(os.environ["GITHUB_REPOSITORY"], os.environ["BUILD_RUN_ID"], version, head)
