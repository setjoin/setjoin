"""Loopback push and OAuth receiver for the worker tests.

The shared mailctl provider checks validate every signed request or encrypted
record. Device prefixes select the synthetic provider response. A gone device
is unregistered and a fail device gets a retryable error. No request leaves
the local test process.
"""

import base64
import json
import signal
import socket
import sys
import threading
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "../../../bins/mailctl/tests"))
from cli_contract import compact
from push_checks import apns, message, oauth, webpush
from push_service import Service


def token_of(path, raw):
    parsed = urllib.parse.urlparse(path)
    if parsed.path.startswith("/3/device/"):
        return parsed.path.rsplit("/", 1)[1]
    if parsed.path == "/webpush/capability":
        return urllib.parse.parse_qs(parsed.query).get("d", [""])[0]
    try:
        message = json.loads(raw)["message"]
    except (KeyError, ValueError, TypeError):
        return ""
    token = message.get("token", "")
    return token[0] if isinstance(token, list) else token


def delivery(row, token):
    path, body = row["path"], row["body"]
    if path in ("/oauth/fcm", "/oauth2/v3/token"):
        provider = "fcm" if path == "/oauth/fcm" else "hms"
        assert row == oauth(provider)
        return {"oauth": provider}
    if path == "/webpush/capability":
        payload = body["payload"]
        expected = webpush(payload)
    elif path.startswith("/3/device/"):
        payload = json.loads(base64.b64decode(body["data"], validate=True))
        expected = apns(
            {"env": {"APNS_BUNDLE_ID": "test.fixture.app"}},
            token,
            compact(payload).encode(),
        )
    else:
        provider = "hms" if path.startswith("/v3/") else "fcm"
        data = body["message"]["data"]
        encoded = data if provider == "hms" else data["data"]
        payload = json.loads(bytes.fromhex(encoded))
        expected = message(provider, token, compact(payload).encode())
    assert row == expected, (
        "provider headers, identity, signature, encoding or body differ"
    )
    return {"token": token, "payload": payload}


class Peer(Service):
    def __init__(self, log):
        super().__init__({})
        self.log = log
        self.lock = threading.Lock()

    def handle(self, headers, path, raw, client_cert):
        with self.lock:
            status, data = super().handle(headers, path, raw, client_cert)
            row = self.requests[-1]
            parsed = urllib.parse.urlparse(path)
            token = token_of(path, raw)
            send = parsed.path.endswith("messages:send") or parsed.path.startswith(
                ("/3/device/", "/webpush/")
            )
            if send and token.startswith(("gone", "fail")):
                gone = token.startswith("gone")
                if parsed.path.startswith("/3/device/"):
                    status, body = (
                        (410, {"reason": "Unregistered"})
                        if gone
                        else (500, {"reason": "InternalServerError"})
                    )
                elif parsed.path.startswith("/webpush/"):
                    status, body = (410 if gone else 500), {}
                elif parsed.path.startswith("/v3/"):
                    status, body = 200, {"code": "80300007" if gone else "80200001"}
                elif gone:
                    status, body = 404, {
                        "error": {
                            "code": 404,
                            "status": "NOT_FOUND",
                            "details": [
                                {
                                    "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError",
                                    "errorCode": "UNREGISTERED",
                                }
                            ],
                        }
                    }
                else:
                    status, body = 500, {}
                data = json.dumps(body, separators=(",", ":")).encode()
            try:
                row = delivery(row, token)
            except (AssertionError, KeyError, ValueError, TypeError) as exc:
                row = {"unexpected_provider_request": type(exc).__name__}
            if send:
                row["status"] = status
            with open(self.log, "a") as out:
                out.write(json.dumps(row, default=str) + "\n")
            # A single-use loopback barrier lets the test change a switch
            # after a verified delivery but before its response is acknowledged.
            barrier = self.log.with_name("pause-next")
            if send and barrier.exists():
                port = int(barrier.read_text())
                barrier.unlink()
                with socket.create_connection(("127.0.0.1", port), timeout=8) as conn:
                    if conn.recv(1) != b"1":
                        raise RuntimeError("dispatch barrier did not complete")
            return status, data


def main():
    state = Path(sys.argv[1])
    log = state / "requests.jsonl"
    log.write_text("")
    service = Peer(log)
    service.thread.start()
    (state / "ready.json").write_text(
        json.dumps({"url": service.url, "port": service.server.server_address[1]})
    )
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *a: done.set())
    signal.signal(signal.SIGINT, lambda *a: done.set())
    done.wait()
    service.finish()


main()
