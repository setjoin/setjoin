"""Private unit registrations and a bounded loopback readiness peer."""

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer


class Readiness(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        data = {
            "/ready": {"status": "ready"},
            "/.well-known/jwks.json": {"keys": [{"kty": "EC"}]},
        }.get(self.path)
        if data is None:
            self.send_error(404)
            return
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@contextmanager
def registrations(root, fault=None):
    # The synthetic service manager reports the private fixture directory.
    # Tests never install or replace global registrations.
    units = root / "registration"
    units.mkdir()
    service = units / "setjoind.service"
    executable = root / "install/current/setjoind"
    projection = root / "setjoind.env"
    projection.write_text(
        "WORM_MODE=\nDB_DSN=postgres://setjoin_app@127.0.0.1:55452/fixture\n"
        "DB_WORKER_DSN=postgres://setjoin_worker@127.0.0.1:55452/fixture\n"
    )
    projection.chmod(0o600)
    service.write_text(
        f"[Unit]\nRequires=setjoind.socket\nConditionPathExists={executable}\n"
        f"[Service]\nType=notify\nExecStart={executable} --subsystems=all\n"
        f"EnvironmentFile={projection}\n"
    )
    with HTTPServer(("127.0.0.1", 0), Readiness) as server:
        (units / "setjoind.socket").write_text(
            f"[Unit]\nConditionPathExists={executable}\n[Socket]\n"
            f"ListenStream=127.0.0.1:{server.server_port}\n"
            "Service=setjoind.service\nFileDescriptorName=http\n"
        )
        command = root / "bin/systemctl"
        original = command.read_text()
        pid = units / "mainpid"
        pid.write_text("41\n")
        if fault == "stale-pid":
            transition = ":"
        else:
            transition = f"""n=$(cat '{pid}') || exit 2
echo $((n + 1)) > '{pid}'"""
        if fault == "changed-pid":
            transition += f"\ntouch '{units / 'change-next'}'"
        command.write_text(
            "#!/bin/sh\n"
            'if [ "$*" = "show --property=MainPID --value setjoind.service" ]; then\n'
            f"  cat '{pid}'\n"
            f"  if [ -f '{units / 'change-next'}' ]; then echo 99 > '{pid}'; fi\n"
            "  exit 0\nfi\n"
            'if [ "$*" = "show --property=FragmentPath --value setjoind.service" ]; then\n'
            f"  printf '%s\\n' '{service}'\n  exit 0\nfi\n"
            'if [ "$*" = "show --property=FragmentPath --value setjoind.socket" ]; then\n'
            f"  printf '%s\\n' '{units / 'setjoind.socket'}'\n  exit 0\nfi\n"
            + original
            + '\nif [ "$*" = "restart setjoind.service" ]; then\n'
            + transition
            + "\nfi\n"
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()
