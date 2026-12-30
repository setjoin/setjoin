"""Push providers communicate only with authenticated loopback peers."""

import base64
import hashlib
import ssl
from pathlib import Path

from cli_contract import compact, flag
from direct_result import Report, failure, help_text

PAYLOAD = {"body": "SetJoin mailctl push test", "type": "test"}
ENCODED = compact(PAYLOAD).encode()
FORM = "application/x-www-form-urlencoded"


def post(path, body, mime="application/json", auth="", **extra):
    return {
        "method": "POST",
        "path": path,
        "body": body,
        "content_type": mime,
        "authorization": auth,
        **extra,
    }


def oauth(provider):
    if provider == "hms":
        return post(
            "/oauth2/v3/token",
            {
                "grant_type": "client_credentials",
                "client_id": "fixture-app",
                "client_secret": "synthetic-secret",
            },
            FORM,
        )
    assert provider == "fcm"
    claims = {
        "aud": "{HTTP}/oauth/fcm",
        "iss": "synthetic@fixture.invalid",
        "iat": "{IAT}",
        "exp": "{EXPIRY}",
        "lifetime": 3600,
        "scope": "https://www.googleapis.com/auth/firebase.messaging",
    }
    assertion = {
        "claims": claims,
        "header": {"typ": "JWT", "alg": "RS256", "kid": "fixture-key"},
        "signature_verified": True,
    }
    return post(
        "/oauth/fcm",
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        },
        FORM,
    )


def message(provider, token, encoded=ENCODED):
    if provider == "hms":
        path = "/v3/fixture-app/messages:send"
        data = {"android": {"urgency": "HIGH"}, "data": encoded.hex(), "token": [token]}
    else:
        assert provider == "fcm"
        path = "/v1/projects/fixture-project/messages:send"
        data = {
            "android": {"priority": "high"},
            "data": {"data": encoded.hex()},
            "token": token,
        }
    return post(path, {"message": data}, auth="Bearer synthetic-access")


def apns(case, device, encoded=ENCODED):
    cert = Path(__file__).with_name("fixtures") / "smime-cert.pem"
    identity = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    notice = {"title": "SetJoin", "body": "You have a new notification"}
    data = {
        "aps": {"alert": notice, "content-available": 1, "mutable-content": 1},
        "data": base64.b64encode(encoded).decode(),
    }
    headers = {
        "apns-topic": case["env"]["APNS_BUNDLE_ID"],
        "apns-push-type": "alert",
        "apns-priority": "10",
        "apns-expiration": None,
    }
    options = {}
    if case.get("capture_connection"):
        options["connection"] = 1
    if case.get("capture_authority"):
        options["authority"] = (
            "api.push.apple.com"
            if case["production"] == "t"
            else "api.sandbox.push.apple.com"
        )
    return post(
        "/3/device/" + device,
        data,
        "application/json; charset=utf-8",
        headers=headers,
        client_certificate_sha256=identity,
        **options,
    )


def webpush(payload=PAYLOAD):
    fixture = Path(__file__).with_name("fixtures") / "push-web-public.der"
    public = fixture.read_bytes()[-65:]
    claims = {
        "aud": "{HTTP}",
        "exp": "{EXPIRY}",
        "sub": "mailto:admin@localhost",
    }
    vapid = {
        "header": {"typ": "JWT", "alg": "ES256"},
        "signature_verified": True,
        "claims": claims,
        "public_key": base64.urlsafe_b64encode(public).rstrip(b"=").decode("ascii"),
    }
    # Salt, size, uncompressed point length and key, final record marker, GCM tag.
    overhead = 16 + 4 + 1 + 65 + 1 + 16
    body = {
        "vapid": vapid,
        "payload": payload,
        "record_size": 4096,
        "body_length": 4096,
        "padding_length": 4096 - overhead - len(compact(payload).encode()),
    }
    return post(
        "/webpush/capability", body, "application/octet-stream", "{VERIFIED_VAPID}"
    )


def doctor(case, requests):
    name = case["name"]
    env = case["env"]
    errors = {
        "push-apns-1": "apns2 cert: pkcs12: decryption password incorrect",
        "push-apns-2": "apns2 cert: pkcs12: unknown digest algorithm: 2.16.840.1.101.3.4.2.1",
        "push-provider-0": "VAPID_PRIVATE_KEY is not valid base64url: illegal base64 data at input byte 1",
        "push-provider-1": "VAPID_PRIVATE_KEY must decode to the 32-byte P-256 private scalar; got 1 bytes",
        "push-provider-4": "apns2 cert: open /gofree-mctl3-missing-p12: no such file or directory",
        "push-provider-5": "fcm service account: unexpected end of JSON input",
        "push-provider-6": 'fcm service account: google: read JWT from JSON credentials: \'type\' field is "wrong" (expected "service_account")',
        "push-provider-7": "fcm service account: missing project_id",
    }
    providers = [
        (
            "webpush",
            "VAPID_PRIVATE_KEY",
            "VAPID subject " + env.get("VAPID_SUBJECT", "mailto:admin@localhost"),
        ),
        ("apns", "APNS_CERT_PATH", "bundle test.fixture.app"),
        ("fcm", "FCM_SERVICE_ACCOUNT_FILE", "project fixture-project"),
        ("hms", "HMS_APP_ID", "app fixture-app"),
    ]
    checks = []
    lines = []
    for provider, key, label in providers:
        if key not in env:
            icon, state = "..", "absent"
        elif name in errors:
            icon, state = "!!", "invalid — " + errors[name]
        else:
            icon, state = "OK", "configured — " + label
            if provider in {"hms", "fcm"}:
                checks.append(oauth(provider))
        lines.append(f"  [{icon}] {provider:<8} {state}\n")
    assert requests == checks, "only configured OAuth providers should request a token"
    out = "".join(lines)
    if name in errors:
        return failure("one or more push providers have INVALID config", out=out)
    return Report(out=out)


def invalid(case, requests):
    assert not requests
    number = int(case["name"].removeprefix("push-invalid-"))
    if number in {2, 3}:
        usage = help_text("push test", [("user string", "recipient email address")])
        bad_flag = "flag provided but not defined: -unknown"
        if number == 3:
            return failure(bad_flag, prefix=bad_flag + "\n" + usage)
        return failure("flag: help requested", prefix=usage)
    return failure(
        {
            0: "unknown push action: bogus (try: doctor, test)",
            1: "usage: mailctl push test --user <email>",
            4: "DB_ENCRYPTION_KEY is required to decrypt device tokens",
            5: "no push providers configured (run 'mailctl push doctor')",
            6: "DB_DSN environment variable is required",
        }[number]
    )


def push(case, requests):
    name = case["name"]
    if name.startswith("push-invalid-"):
        return invalid(case, requests)
    if case["args"][1] == "doctor":
        return doctor(case, requests)
    email = flag(case["args"], "user")
    diagnostic = ""
    if case.get("wrong_key") or case.get("corrupt_device"):
        skipped = 2 if case.get("wrong_key") else 1
        diagnostic = (
            "{LOG_TIME} ERROR push: push_devices rows could not be decrypted; tokens skipped user_id=9900201 "
            f'skipped_rows={skipped} consequence="those devices will not receive this dispatch; check app.encryption_key at the connection pooler"\n'
        )
    if name in {"push-empty-devices", "push-wrong-key", "push-missing-user"}:
        assert not requests
        if name == "push-missing-user":
            return failure(f'resolve user "{email}": no rows in result set')
        return failure(
            f'user "{email}" has no registered push devices', prefix=diagnostic
        )
    if name == "push-apns-invalid-bool":
        diagnostic = "{LOG_TIME} WARN envutil: invalid boolean value; substituting false raw=yes\n"

    # Only Alice's live devices qualify. A decrypt failure must still leave
    # later devices eligible, and sharing an access token must avoid a second POST.
    devices = []
    calls = []
    if case.get("apns_loopback"):
        devices = [(9900306, "apns")]
        calls = [apns(case, "fixture-device-apns")]
        if case.get("extra_apns"):
            devices.append((9900308, "apns"))
            calls.append(apns(case, "fixture-device-apns2"))
    elif case.get("webpush_device"):
        devices = [(9900305, "webpush")]
        if "MAILCTL_TEST_WEBPUSH_LOOPBACK" in case["env"]:
            calls.append(webpush())
    else:
        assert case["push_devices"]
        if not case.get("corrupt_device"):
            devices.append((9900301, "hms"))
        devices.append((9900302, "fcm"))
        if case.get("extra_fcm"):
            devices.append((9900307, "fcm"))
    configured = {
        "fcm": "FCM_SERVICE_ACCOUNT_FILE" in case["env"],
        "hms": "HMS_APP_ID" in case["env"],
    }
    dead = "push: device token no longer registered"
    errors = {
        "push-test-webpush-1": 'webpush send: Post "{HTTP}/[redacted]": URL is not allowed (must be http/https to a public host)',
        "push-fcm-dead": "fcm: HTTP 404: " + dead,
        "push-hms-dead": "hms rejected 80300007: " + dead,
        "push-hms-http-failure": 'hms: HTTP 503: {"code":"80000000"}',
    }
    lines = []
    sent = failed = 0
    for device, provider in devices:
        subject = f"device {device} ({provider})"
        if not configured.get(provider, True):
            lines.append(f"  SKIP {subject}: provider not configured here\n")
            continue
        if provider in configured:
            if not calls:
                calls.append(oauth(provider))
            token = (
                "fixture-device-alice-" + provider + ("2" if device == 9900307 else "")
            )
            calls.append(message(provider, token))
        if name in errors:
            failed += 1
            lines.append(f"  FAIL {subject}: {errors[name]}\n")
        else:
            sent += 1
            lines.append(f"  SENT {subject}\n")
    assert requests == calls, (
        "outbound providers, order, authentication, payload or peer connections"
    )
    out = "".join(lines) + f"Done: {sent} sent, {failed} failed\n"
    if not sent:
        return failure("no test push delivered", out=out, prefix=diagnostic)
    return Report(out=out, err=diagnostic)
