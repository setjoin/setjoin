"""Run the real mailctl against one deterministic loopback fixture at a time."""

import argparse
import base64
import http.server
import json
import os
import pty
import pwd
import re
import select
import shutil
import subprocess
import tempfile
import termios
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def observe(binary, case):
    requests = []
    responses = iter(case.get("responses", []))

    class Server(http.server.BaseHTTPRequestHandler):
        def handle_request(self):
            size = int(self.headers.get("Content-Length", 0))
            data = self.rfile.read(size)
            captured_body = (
                {"body_base64": base64.b64encode(data).decode()}
                if case.get("binary_requests")
                else {"body": data.decode()}
            )
            requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": {
                        k.lower(): v
                        for k, v in self.headers.items()
                        if k.lower()
                        not in {
                            "host",
                            "user-agent",
                            "connection",
                            "accept-encoding",
                            "content-length",
                            "accept",
                        }
                    },
                    **captured_body,
                }
            )
            response = next(responses, {"status": 599, "body": "unexpected request"})
            self.send_response(response.get("status", 200))
            for key, value in response.get("headers", {}).items():
                self.send_header(key, value)
            body = (
                base64.b64decode(response["body_base64"])
                if "body_base64" in response
                else (
                    response.get("body", "{}") + " " * response.get("padding", 0)
                ).encode()
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_PUT = do_DELETE = handle_request

        def log_message(self, *args):
            pass

    with (
        tempfile.TemporaryDirectory(prefix="setjoin-mailctl-", dir="/tmp") as home,
        http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server) as server,
    ):
        thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        thread.start()
        try:
            env = {
                k: v
                for k, v in os.environ.items()
                if k in {"PATH", "TZ", "LANG", "LLVM_PROFILE_FILE"}
            }
            env.update(
                HOME=home,
                USER="mailctl-test",
                MAILCTL_SERVER=f"http://127.0.0.1:{server.server_port}",
                MAILCTL_TOKEN="test-token",
            )
            server_url = f"http://127.0.0.1:{server.server_port}"
            env.update(
                {
                    k: v.replace("$SERVER", server_url).replace("$HOME", home)
                    for k, v in case.get("env", {}).items()
                }
            )
            for name, body in case.get("files", {}).items():
                path = Path(home, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body.replace("$SERVER", server_url))
                path.chmod(case.get("file_modes", {}).get(name, 0o600))
            for name, body in case.get("binary_files", {}).items():
                path = Path(home, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(base64.b64decode(body))
                path.chmod(case.get("file_modes", {}).get(name, 0o600))
            for name, size in case.get("file_sizes", {}).items():
                os.truncate(Path(home, name), size)
            for name, destination in case.get("symlinks", {}).items():
                Path(home, name).symlink_to(Path(home, destination))
            args = [
                s.replace("$HOME", home).replace("$SERVER", server_url)
                for s in case["args"]
            ]
            process_options = {}
            executable = binary
            if case.get("isolated_user"):
                assert os.geteuid() == 0, "private-account test requires root on Linux"
                try:
                    pwd.getpwuid(65532)
                except KeyError:
                    pass
                else:
                    raise AssertionError("test UID 65532 must have no passwd entry")
                executable = str(Path(home, "mailctl"))
                try:
                    os.link(binary, executable)
                except OSError:
                    shutil.copyfile(binary, executable)
                    Path(executable).chmod(0o755)
                for path in [Path(home), *Path(home).rglob("*")]:
                    if not path.is_symlink() and str(path) != executable:
                        os.chown(path, 65532, 65532)
                process_options = {
                    "user": 65532,
                    "group": 65532,
                    "extra_groups": [],
                }
                if "LLVM_PROFILE_FILE" in env:
                    # The no-passwd UID may not access the invoking runner's directory.
                    env["LLVM_PROFILE_FILE"] = str(Path(home, "mailctl-%p-%m.profraw"))
            if "umask" in case:
                process_options["umask"] = case["umask"]
            if case.get("pty_login"):
                master, slave = pty.openpty()
                child = None
                try:
                    child = subprocess.Popen(
                        [executable, *args],
                        stdin=slave,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=env,
                        **process_options,
                    )
                    os.write(master, (case["pty_login"]["email"] + "\n").encode())
                    prefix = b""
                    deadline = time.monotonic() + 10
                    while b"Password: " not in prefix:
                        assert time.monotonic() < deadline, (
                            "login did not prompt for password"
                        )
                        ready, _, _ = select.select([child.stdout], [], [], 0.1)
                        if ready:
                            chunk = os.read(child.stdout.fileno(), 4096)
                            if not chunk:
                                break
                            prefix += chunk
                    if b"Password: " in prefix:
                        while termios.tcgetattr(slave)[3] & termios.ECHO:
                            assert time.monotonic() < deadline, (
                                "login did not disable terminal echo"
                            )
                            time.sleep(0.001)
                        os.write(
                            master, (case["pty_login"]["password"] + "\n").encode()
                        )
                    stdout, stderr = child.communicate(timeout=10)
                    assert termios.tcgetattr(slave)[3] & termios.ECHO, (
                        "login must restore terminal echo"
                    )
                    result = subprocess.CompletedProcess(
                        args,
                        child.returncode,
                        (prefix + stdout).decode(),
                        stderr.decode(),
                    )
                finally:
                    if child is not None and child.poll() is None:
                        child.kill()
                        child.wait()
                    os.close(master)
                    os.close(slave)
            else:
                binary_stdin = "stdin_base64" in case
                result = subprocess.run(
                    [executable, *args],
                    input=base64.b64decode(case["stdin_base64"])
                    if binary_stdin
                    else case.get("stdin", ""),
                    capture_output=True,
                    check=False,
                    text=not binary_stdin,
                    env=env,
                    timeout=15,
                    **process_options,
                )
                if binary_stdin:
                    result.stdout = result.stdout.decode()
                    result.stderr = result.stderr.decode()
            if case.get("isolated_user") and "LLVM_PROFILE_FILE" in env:
                profile_dir = Path(os.environ["LLVM_PROFILE_FILE"]).parent
                for profile in Path(home).glob("mailctl-*.profraw"):
                    assert not profile.is_symlink() and profile.is_file()
                    with (
                        tempfile.NamedTemporaryFile(
                            prefix=profile.stem + "-",
                            suffix=".profraw",
                            dir=profile_dir,
                            delete=False,
                        ) as dest,
                        profile.open("rb") as src,
                    ):
                        shutil.copyfileobj(src, dest)

            def normalize(s):
                s = s.replace(home, "$HOME").replace(
                    f"127.0.0.1:{server.server_port}", "127.0.0.1:$PORT"
                )
                if case.get("artifact_temp_errors"):
                    s = re.sub(
                        r"\.mailctl-private-artifact-[^/\s:]+",
                        ".mailctl-private-artifact-$TEMP",
                        s,
                    )
                return s

            observation = {
                "requests": requests,
                "stdout": normalize(result.stdout),
                "stderr": normalize(result.stderr),
                "exit": result.returncode,
            }
            if case.get("generated_key"):
                keys = {
                    r["headers"]["idempotency-key"]
                    for r in requests
                    if "idempotency-key" in r["headers"]
                }
                assert keys or result.returncode != 0, (
                    "generated mutation must carry its key"
                )
                for key in keys:
                    parsed = uuid.UUID(key)
                    assert parsed.version == 4 and str(parsed) == key
                    for request in requests:
                        if (
                            not case.get("header_only_key")
                            and request["headers"].get("idempotency-key") == key
                            and request.get("body")
                            and request["headers"].get("content-type")
                            == "application/json"
                        ):
                            body = json.loads(request["body"])
                            assert body["idempotencyKey"] == key, (
                                "body/header key mismatch"
                            )
                    observation = json.loads(
                        json.dumps(observation).replace(key, "$UUID")
                    )
            if case.get("capture_files"):
                observation["files"] = {}
                for name in case["capture_files"]:
                    path = Path(home, name)
                    content = (
                        (
                            {
                                "body_base64": base64.b64encode(
                                    path.read_bytes()
                                ).decode()
                            }
                            if name in case.get("binary_capture", [])
                            else {"body": normalize(path.read_text())}
                        )
                        if path.is_file()
                        else None
                    )
                    observation["files"][name] = (
                        {**content, "mode": path.stat().st_mode & 0o777}
                        if content is not None
                        else None
                    )
            if case.get("no_artifact_temps"):
                assert not list(Path(home).rglob(".mailctl-private-artifact-*")), (
                    "private artifact temporary file leaked"
                )
            return observation
        finally:
            server.shutdown()
            thread.join()


def check_direct_flags(binary):
    from cli_contract import check, prompt
    from commands import HELP

    def run(*args):
        return observe(binary, {"args": args})

    for command, flags in (
        ("schema provision-roles", "config-dir json rotate-passwords write-dsns y yes"),
        ("search rebuild", "batch-size corpus index-dir json quiet s3-endpoint"),
        ("search verify", "allow-lag index-dir json quiet sample"),
    ):
        help_text = HELP[command]
        assert re.findall(r"^  -([\w-]+)", help_text, re.MULTILINE) == flags.split()
        check(run(*command.split(), "--help"), err=help_text)
        check(
            run(*command.split(), "--unknown"),
            code=2,
            err="flag provided but not defined: -unknown\n" + help_text,
        )
    for action in ("check", "provision-roles"):
        check(
            run("schema", action, "--json", "extra"),
            code=1,
            err=f"Error: schema {action} accepts flags only\n",
        )
    check(
        run("schema", "provision-roles", "--config-dir=", "--write-dsns"),
        code=1,
        err="Error: --config-dir must not be empty\n",
    )
    check(
        run("schema", "provision-roles", "--yes", "-y=false"),
        code=1,
        err=prompt("provision native-RLS roles and grants in PostgreSQL")
        + "Error: aborted\n",
    )
    check(
        run("schema", "apply", "--handoff", "-y", "--yes=false", "--package="),
        code=1,
        err="Error: --handoff requires --yes\n",
    )
    check(
        run("schema", "apply", "--package=", "--yes", "-y=false"),
        code=1,
        err="Error: package apply requires --yes\n",
    )
    for raw in ("", "+", "-", "0.1ns", "9223372036854775808ns"):
        check(
            run("scim", "create-token", "--expiry", raw),
            code=1,
            err=f'Error: invalid value "{raw}" for flag -expiry: parse error\n',
        )
    for action in ("inspect", "replay", "purge"):
        check(
            run("work", "dlq", action, "7", "--json", "8"),
            code=1,
            err="Error: unexpected extra positional argument\n",
        )
    check(
        run("workq", "dlq", "purge", "7", "--yes", "-y=false"),
        code=1,
        err=prompt("Purge dead-letter item #7") + "Error: cancelled\n",
    )
    check(
        run("work", "dlq", "replay", "--all", "-y", "--yes=false"),
        code=1,
        err=prompt("Replay up to 50 dead-letter item(s)") + "Error: cancelled\n",
    )


def load_cases():
    cases = []
    for name, count in [("cases", 274), ("cases-b", 984), ("cases-c", 31)]:
        group = json.loads((ROOT / (name + ".json")).read_text())
        assert len(group) == count, f"{name} fixture count"
        cases.extend(group)
    names = {case["name"] for case in cases}
    assert len(names) == len(cases) and all(names), "missing or duplicate command"
    return cases


def self_test(binary, cases):
    """A changed process boundary cannot pass the same contract."""
    import copy

    from commands import verify

    def ensure_rejected(case, got, mutate):
        changed = copy.deepcopy(got)
        mutate(changed)
        try:
            verify(case, changed)
        except AssertionError:
            return
        raise AssertionError("accepted a changed observation")

    def exercise(name, changes):
        case = next(c for c in cases if c["name"] == name)
        actual = observe(binary, case)
        verify(case, actual)
        for mutate in changes:
            ensure_rejected(case, actual, mutate)

    exercise(
        "domain-add",
        [
            lambda g: g["requests"][0].update(method="GET"),
            lambda g: g["requests"][0].update(path="/api/admin/users"),
            lambda g: g["requests"][0].update(body="{}"),
            lambda g: g["requests"][0]["headers"].pop("authorization"),
            lambda g: g["requests"].clear(),
            lambda g: g.update(stdout=""),
            lambda g: g.update(stderr="unexpected warning"),
            lambda g: g.update(exit=1),
        ],
    )
    exercise(
        "b-identity-export-restrictive-umask",
        [
            lambda g: g["files"]["preflight.json"].update(mode=0o644),
            lambda g: g["files"].clear(),
            lambda g: g["files"]["preflight.json"].update(body=""),
        ],
    )


def office_inspection(binary):
    import hashlib
    import io
    import zipfile

    mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    ns = "http://schemas.openxmlformats.org"
    for body, edit, expected, fallbacks in (
        ("<w:p/>", "allowed", "editable", []),
        ("<w:p/>", "denied", "read_only", ["view_read_only"]),
        ("<w:object/>", "allowed", "external_required", []),
        ("<w:fldSimple/>", "allowed", "external_required", []),
        ("<w:p>", "allowed", "blocked", []),
    ):
        buffer = io.BytesIO()
        parts = {
            "[Content_Types].xml": (
                f'<Types xmlns="{ns}/package/2006/content-types">'
                f'<Override PartName="/word/document.xml" ContentType="{mime}.main+xml"/></Types>'
            ),
            "_rels/.rels": (
                f'<Relationships xmlns="{ns}/package/2006/relationships">'
                f'<Relationship Id="r1" Type="{ns}/officeDocument/2006/relationships/officeDocument" '
                'Target="word/document.xml"/></Relationships>'
            ),
            "word/document.xml": (
                f'<w:document xmlns:w="{ns}/wordprocessingml/2006/main">'
                f"<w:body>{body}</w:body></w:document>"
            ),
        }
        with zipfile.ZipFile(buffer, "w") as package:
            for name, xml in parts.items():
                package.writestr(zipfile.ZipInfo(name), xml)
        data = buffer.getvalue()
        encoded = base64.b64encode(data).decode()
        facts = {
            "original": {
                "spaceId": 7,
                "nodeId": 42,
                "versionId": 9,
                "contentSha256": hashlib.sha256(data).hexdigest(),
            },
            "displayName": "synthetic.docx",
            "declaredMime": mime,
            "declaredSize": len(data),
            "permissions": {"read": "allowed", "edit": edit, "download": "denied"},
        }
        got = observe(
            binary,
            {
                "args": ["office", "inspect", "$HOME/facts.json", "$HOME/copy"],
                "files": {"facts.json": json.dumps(facts)},
                "binary_files": {"copy": encoded},
                "capture_files": ["copy"],
                "binary_capture": ["copy"],
            },
        )
        assert not got["requests"]
        assert got["files"]["copy"]["body_base64"] == encoded
        assert got["exit"] == (0 if expected == "editable" else 2), got
        report = json.loads(got["stdout"])
        assert report["original"] == facts["original"]
        assert report["outcome"] == expected
        assert report["fallbacks"] == fallbacks
        assert report["writeback"]["overwriteOriginal"] is False
        assert report["writeback"]["permitted"] == (expected == "editable")
        if expected == "editable":
            office_input_rejections(binary, json.dumps(facts), encoded)


def office_input_rejections(binary, facts, copy):
    inputs = {
        "files": {"facts.json": facts},
        "binary_files": {"copy": copy},
    }
    args = ["office", "inspect", "$HOME/facts.json", "$HOME/copy"]
    limits = ((2, "facts.json", 16 * 1024), (3, "copy", 20 * 1024 * 1024))
    for index, name, limit in limits:
        linked = args.copy()
        linked[index] = "$HOME/link"
        got = observe(binary, {**inputs, "args": linked, "symlinks": {"link": name}})
        assert got["exit"] == 1 and "expected a regular file" in got["stderr"], got
        assert not got["stdout"] and not got["requests"], got

        got = observe(binary, {**inputs, "args": args, "file_sizes": {name: limit + 1}})
        assert got["exit"] == 1 and "size limit exceeded" in got["stderr"], got
        assert not got["stdout"] and not got["requests"], got


def main():
    if not __debug__:
        raise SystemExit("mailctl process checks require Python assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("group", choices=("commands", "accounts", "wire", "self-test"))
    parser.add_argument("binary", type=lambda p: str(Path(p).resolve(strict=True)))
    args = parser.parse_args()
    cases = load_cases()
    if args.group == "wire":
        from exchange import check_inventory
        from wire_checks import check_wire

        check_wire(args.binary, observe, cases)
        check_inventory(args.binary, observe)
        office_inspection(args.binary)
        return
    if args.group == "self-test":
        self_test(args.binary, cases)
        return
    if args.group == "accounts":
        from accounts import verify

        cases = [case for case in cases if case.get("isolated_user")]
        assert len(cases) == 8
    else:
        from commands import verify

        cases = [case for case in cases if not case.get("isolated_user")]
        assert len(cases) == 1281
        assert not (
            Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".mailctl/config.yaml"
        ).exists(), "use an account without mailctl configuration"
        check_direct_flags(args.binary)
    completed = set()
    for case in cases:
        try:
            verify(case, observe(args.binary, case))
            if case["name"] == "c-exchange-a0-report":
                # Reuse the exact collector input and timestamp in a fresh output directory.
                localized_args = case["args"].copy()
                position = localized_args.index("--locale") + 1
                assert localized_args[position] == "en-US"
                localized_args[position] = "zh-CN"
                localized = {**case, "args": localized_args}
                verify(localized, observe(args.binary, localized))
        except Exception as exc:
            raise AssertionError(f"mailctl {case['name']} failed") from exc
        completed.add(case["name"])
    assert completed == {c["name"] for c in cases}
    print(f"mailctl {args.group}: {len(completed)} cases", flush=True)


if __name__ == "__main__":
    main()
