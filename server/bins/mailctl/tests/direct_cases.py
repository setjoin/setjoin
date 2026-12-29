"""Command inputs and isolated fixture settings for the direct database lane."""

import base64
import copy
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def cases():
    items = [
        {
            "name": "push-test-apns",
            "args": ["push", "test", "--user", "alice@gofree-mctl3.test"],
            "env": {
                "APNS_CERT_PATH": "{ROOT}/apns.p12",
                "APNS_CERT_PASSWORD": "synthetic",
                "APNS_BUNDLE_ID": "test.fixture.app",
                "DB_ENCRYPTION_KEY": "mctl3-fixture-encryption",
            },
            "service": True,
            "users": True,
            "apns_loopback": True,
            "files": {
                "apns.p12": {
                    "base64": base64.b64encode(
                        (HERE / "fixtures/push-apns.p12").read_bytes()
                    ).decode()
                }
            },
        },
        *[
            {
                "name": "push-test-webpush-" + str(i),
                "args": ["push", "test", "--user", "alice@gofree-mctl3.test"],
                "env": {
                    "VAPID_PRIVATE_KEY": json.loads(
                        (HERE / "fixtures/push-vapid.json").read_text()
                    )["private"],
                    "DB_ENCRYPTION_KEY": "mctl3-fixture-encryption",
                    **({"MAILCTL_TEST_WEBPUSH_LOOPBACK": "1"} if i == 0 else {}),
                },
                "service": True,
                "users": True,
                "webpush_device": True,
            }
            for i in range(2)
        ],
        {
            "name": "push-test-hms",
            "args": ["push", "test", "--user", "ALICE@gofree-mctl3.test"],
            "env": {
                "HMS_APP_ID": "fixture-app",
                "HMS_APP_SECRET": "synthetic-secret",
                "DB_ENCRYPTION_KEY": "mctl3-fixture-encryption",
            },
            "service": True,
            "users": True,
            "push_devices": True,
        },
        {
            "name": "push-test-fcm",
            "args": ["push", "test", "--user", "alice@gofree-mctl3.test"],
            "env": {
                "FCM_SERVICE_ACCOUNT_FILE": "{ROOT}/sa.json",
                "DB_ENCRYPTION_KEY": "mctl3-fixture-encryption",
            },
            "service": True,
            "users": True,
            "push_devices": True,
            "files": {
                "sa.json": json.dumps(
                    {
                        "type": "service_account",
                        "project_id": "fixture-project",
                        "client_email": "synthetic@fixture.invalid",
                        "private_key_id": "fixture-key",
                        "private_key": (HERE / "fixtures/smime-key.pem").read_text(),
                        "token_uri": "{HTTP}/oauth/fcm",
                    }
                )
            },
        },
        *[
            {
                "name": "push-apns-" + str(i),
                "args": ["push", "doctor"],
                "env": {
                    "APNS_CERT_PATH": "{ROOT}/apns.p12",
                    "APNS_CERT_PASSWORD": password,
                    "APNS_BUNDLE_ID": "test.fixture.app",
                },
                "files": {
                    "apns.p12": {
                        "base64": base64.b64encode(
                            (
                                HERE
                                / (
                                    "fixtures/push-apns-modern.p12"
                                    if i == 2
                                    else "fixtures/push-apns.p12"
                                )
                            ).read_bytes()
                        ).decode()
                    }
                },
            }
            for i, password in enumerate(["synthetic", "wrong", "synthetic"])
        ],
        {
            "name": "push-hms-doctor",
            "args": ["push", "doctor"],
            "env": {"HMS_APP_ID": "fixture-app", "HMS_APP_SECRET": "synthetic-secret"},
            "service": True,
        },
        {
            "name": "push-fcm-doctor",
            "args": ["push", "doctor"],
            "env": {"FCM_SERVICE_ACCOUNT_FILE": "{ROOT}/sa.json"},
            "service": True,
            "files": {
                "sa.json": json.dumps(
                    {
                        "type": "service_account",
                        "project_id": "fixture-project",
                        "client_email": "synthetic@fixture.invalid",
                        "private_key_id": "fixture-key",
                        "private_key": (HERE / "fixtures/smime-key.pem").read_text(),
                        "token_uri": "{HTTP}/oauth/fcm",
                    }
                )
            },
        },
        *[
            {
                "name": "push-provider-" + str(i),
                "args": ["push", "doctor"],
                "env": env,
                "files": files,
            }
            for i, (env, files) in enumerate(
                [
                    ({"VAPID_PRIVATE_KEY": "a?"}, {}),
                    ({"VAPID_PRIVATE_KEY": "AA"}, {}),
                    ({"VAPID_PRIVATE_KEY": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}, {}),
                    (
                        {
                            "VAPID_PRIVATE_KEY": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
                            "VAPID_SUBJECT": "mailto:synthetic@example.test",
                        },
                        {},
                    ),
                    ({"APNS_CERT_PATH": "/gofree-mctl3-missing-p12"}, {}),
                    ({"FCM_SERVICE_ACCOUNT_FILE": "{ROOT}/sa.json"}, {"sa.json": "{"}),
                    (
                        {"FCM_SERVICE_ACCOUNT_FILE": "{ROOT}/sa.json"},
                        {"sa.json": '{"type":"wrong"}'},
                    ),
                    (
                        {"FCM_SERVICE_ACCOUNT_FILE": "{ROOT}/sa.json"},
                        {"sa.json": '{"type":"service_account"}'},
                    ),
                ]
            )
        ],
        {
            "name": "push-doctor",
            "args": ["push", "doctor", "--json"],
            "env": {"DB_DSN": ""},
        },
        *[
            {
                "name": "smime-write-" + str(i),
                "args": ["smime", "import", "{ROOT}/manifest.csv", *flags],
                "env": {"DB_ENCRYPTION_KEY": "mctl3-fixture-encryption"},
                "users": True,
                "files": {
                    "manifest.csv": "email,cert_path,key_path,label\nalice@gofree-mctl3.test,{ROOT}/cert.pem,{ROOT}/key.pem,signing\n"
                    + (
                        "alice@gofree-mctl3.test,{ROOT}/cert.pem,{ROOT}/key.pem,signing\nmissing@gofree-mctl3.test,{ROOT}/cert.pem,{ROOT}/key.pem,signing\n"
                        if i == 1
                        else ""
                    ),
                    "cert.pem": (HERE / "fixtures/smime-cert.pem").read_text(),
                    "key.pem": (HERE / "fixtures/smime-key.pem").read_text(),
                },
                "smime_fault": i == 2,
            }
            for i, flags in enumerate([["--default"], [], ["--default"]])
        ],
        {
            "name": "smime-key-formats",
            "args": ["smime", "import", "--dry-run", "{ROOT}/manifest.csv"],
            "env": {"DB_DSN": ""},
            "files": {
                "manifest.csv": "email,cert_path,key_path,label\n# comment\n\nalice@gofree-mctl3.test,{ROOT}/cert.pem,{ROOT}/rsa.pem,pkcs1\nbob@gofree-mctl3.test,{ROOT}/cert.pem,{ROOT}/ec.pem,sec1\nalice@gofree-mctl3.test,{ROOT}/missing.pem,{ROOT}/rsa.pem\nalice@gofree-mctl3.test,{ROOT}/cert.pem,{ROOT}/bad.pem\n",
                "cert.pem": (HERE / "fixtures/smime-cert.pem").read_text(),
                "rsa.pem": (HERE / "fixtures/smime-rsa.pem").read_text(),
                "ec.pem": (HERE / "fixtures/smime-ec.pem").read_text(),
                "bad.pem": "not a private key",
            },
        },
        *[
            {
                "name": "smime-invalid-" + str(i),
                "args": ["smime", "import", *argv],
                "env": {"DB_DSN": ""},
                "files": {"manifest.csv": manifest, "cert.pem": cert, "key.pem": key},
            }
            for i, (argv, manifest, cert, key) in enumerate(
                [
                    (
                        ["{ROOT}/manifest.csv", "--dry-run"],
                        "email,cert_path,key_path\n",
                        "",
                        "",
                    ),
                    (["{ROOT}/manifest.csv", "--dry-run"], "a,b\n", "", ""),
                    (["{ROOT}/manifest.csv", "--dry-run"], "a,,key\n", "", ""),
                    (
                        ["{ROOT}/manifest.csv", "--dry-run"],
                        "alice,{ROOT}/cert.pem,{ROOT}/key.pem\n",
                        "bad certificate",
                        "bad key",
                    ),
                    (
                        ["{ROOT}/manifest.csv", "--dry-run"],
                        "alice,{ROOT}/cert.pem,{ROOT}/key.pem\n",
                        (HERE / "fixtures/smime-cert.pem").read_text(),
                        (HERE / "fixtures/smime-encrypted.pem").read_text(),
                    ),
                    (["--unknown"], "", "", ""),
                    (["--help"], "", "", ""),
                    ([], "", "", ""),
                    (["{ROOT}/manifest.csv"], "email,cert_path,key_path\n", "", ""),
                ]
            )
        ],
        {
            "name": "smime-dry-run",
            "args": [
                "smime",
                "import",
                "{ROOT}/manifest.csv",
                "--dry-run",
                "--default",
            ],
            "env": {"DB_DSN": "", "DB_ENCRYPTION_KEY": ""},
            "files": {
                "manifest.csv": "email,cert_path,key_path,label\nalice@gofree-mctl3.test,{ROOT}/cert.pem,{ROOT}/key.pem,signing\n",
                "cert.pem": (HERE / "fixtures/smime-cert.pem").read_text(),
                "key.pem": (HERE / "fixtures/smime-key.pem").read_text(),
            },
        },
        *[
            {
                "name": "sources-profile-" + str(i),
                "args": ["sources", action, "--root", "{ROOT}", *argv],
                "env": {"DB_DSN": ""},
                "files": {"etc/os-release": "ID=ubuntu\nVERSION_ID=24.04\n"},
            }
            for i, (action, argv) in enumerate(
                [
                    ("doctor", ["--json", "--profile", "china"]),
                    (
                        "status",
                        [
                            "--profile",
                            "china",
                            "--china-registry",
                            "registry.example/code",
                        ],
                    ),
                    (
                        "doctor",
                        [
                            "--json",
                            "--profile",
                            "isolated",
                            "--isolated-registry",
                            "registry.lan/code",
                        ],
                    ),
                    (
                        "doctor",
                        [
                            "--json",
                            "--profile",
                            "isolated",
                            "--isolated-registry",
                            "registry.lan/code",
                            "--isolated-registry-approved",
                        ],
                    ),
                    (
                        "status",
                        [
                            "--json",
                            "--profile",
                            "custom",
                            "--custom-registry",
                            "registry.lan:5000/team/code/",
                        ],
                    ),
                    ("doctor", ["--json", "--profile", "unknown"]),
                    (
                        "doctor",
                        [
                            "--json",
                            "--collabora-registry",
                            "https://user:secret@host/code",
                        ],
                    ),
                    ("doctor", ["--json", "--collabora-registry", "host/code:latest"]),
                    ("status", ["--json", "--profile", "isolated"]),
                    ("status", ["--json", "--profile", "custom"]),
                    ("status", ["--unknown"]),
                    ("status", ["extra"]),
                ]
            )
        ],
        {
            "name": "sources-host",
            "args": ["sources", "status", "--json", "--root", "{ROOT}"],
            "env": {"DB_DSN": "", "SAFEBROWSING_API_KEY": "synthetic"},
            "files": {
                "etc/os-release": "ID=ubuntu\nVERSION_ID='22.04'\n",
                "etc/apt/sources.list": "deb [arch=amd64 signed-by=/key] https://archive.example/ubuntu noble main\n",
                "etc/apt/sources.list.d/setjoin-code.sources": "Types: deb\nURIs: https://user:secret@repo.example/path?token=secret https://other.example/code\nEnabled: no\n",
                "etc/docker/daemon.json": '{"registry-mirrors":["https://user:secret@mirror.example:5000/path?token=secret"]}',
            },
        },
        {
            "name": "sources-db",
            "args": ["sources", "status", "--json", "--root", "{ROOT}"],
            "files": {},
            "assist": True,
        },
        {
            "name": "sources-db-invalid",
            "args": ["sources", "doctor", "--root", "{ROOT}"],
            "files": {},
            "assist": "invalid",
        },
        {
            "name": "sources-missing-host",
            "args": ["sources", "status", "--root", "{ROOT}"],
            "files": {},
            "env": {"DB_DSN": "", "NETWORK_MODE": "manual"},
        },
        {
            "name": "sources-global",
            "args": ["sources", "status", "--json", "--root", "{ROOT}"],
            "env": {"DB_DSN": ""},
            "files": {
                "etc/os-release": "ID=ubuntu\nVERSION_ID=24.04\n",
                "etc/apt/sources.list": "deb https://user:secret@archive.example/ubuntu?token=secret noble main\n# deb https://old.example/ubuntu stable main\n",
            },
        },
        {
            "name": "bootstrap-smx",
            "args": [
                "bootstrap-admin",
                "--email",
                "operator@gofree-mctl3.test",
                "--password-stdin",
            ],
            "stdin": "Strong-Synthetic-123!\n",
            "bootstrap": True,
            "env": {"CRYPTO_PROFILE": "smx"},
        },
        *[
            {
                "name": "bootstrap-invalid-" + str(i),
                "args": ["bootstrap-admin", *argv],
                "stdin": "Strong-Synthetic-123!\n",
            }
            for i, argv in enumerate(
                [
                    ["--email", "not-an-address"],
                    ["--email", "Admin <admin@example.test>"],
                    ["--email", "a..b@example.test"],
                    ["--email", '"simple"@example.test'],
                    ["--email", "postmaster@example.test"],
                    ["--email", "admin@example.test", "extra"],
                    [
                        "--email",
                        "admin@example.test",
                        "--password-stdin",
                        "--password-file",
                        "secret",
                    ],
                    ["--unknown"],
                    ["--email"],
                    [
                        "--email",
                        "admin@example.test",
                        "--password-file",
                        "/gofree-mctl3-missing-password",
                    ],
                ]
            )
        ],
        *[
            {
                "name": "bootstrap-password-" + str(i),
                "args": [
                    "bootstrap-admin",
                    "--email",
                    "operator@gofree-mctl3.test",
                    "--password-stdin",
                ],
                "stdin": password,
            }
            for i, password in enumerate(
                [
                    "",
                    "short\n",
                    "a" * 73 + "\n",
                    "lowercase123!\n",
                    "UPPERCASE123!\n",
                    "NoNumbers-Here!\n",
                    "NoPunct123\n",
                    "Operator-123!\n",
                    "Aa1\u0301漢字漢字\n",
                ]
            )
        ],
        {
            "name": "bootstrap-create",
            "args": [
                "bootstrap-admin",
                "--email",
                "Operator@Gofree-Mctl3.Test",
                "--password-stdin",
            ],
            "stdin": "Strong-Synthetic-123!\n",
            "bootstrap": True,
        },
        {"name": "scim-list-empty", "args": ["scim", "list-tokens", "ignored"]},
        {"name": "scim-list", "args": ["scim", "list-tokens"], "token_seed": True},
        {
            "name": "scim-list-paused",
            "args": ["scim", "list-tokens"],
            "token_seed": True,
            "source_state": "paused",
        },
        {
            "name": "scim-create",
            "args": [
                "scim",
                "create-token",
                "--name",
                "fixture",
                "--source",
                "scim:gofree-mctl3",
            ],
        },
        {
            "name": "scim-expiry",
            "args": [
                "scim",
                "create-token",
                "--name",
                "fixture",
                "--source",
                "scim:gofree-mctl3",
                "--expiry",
                "1h30m",
                "--deletion-policy",
                "hard",
            ],
            "expiry": 5400,
        },
        {
            "name": "scim-missing-source",
            "args": [
                "scim",
                "create-token",
                "--name",
                "fixture",
                "--source",
                "scim:missing",
            ],
        },
        {
            "name": "scim-paused-source",
            "args": [
                "scim",
                "create-token",
                "--name",
                "fixture",
                "--source",
                "scim:gofree-mctl3",
            ],
            "source_state": "paused",
        },
        *[
            {"name": "scim-invalid-" + str(i), "args": ["scim", "create-token", *argv]}
            for i, argv in enumerate(
                [
                    [],
                    ["--name", " fixture "],
                    ["--name", "fixture"],
                    ["--name", "fixture", "--source", " padded "],
                    [
                        "--name",
                        "fixture",
                        "--source",
                        "scim:gofree-mctl3",
                        "--expiry",
                        "-1s",
                    ],
                    ["--expiry", "wat"],
                    ["--unknown"],
                    ["--help"],
                    ["arg"],
                    [
                        "--name",
                        "fixture",
                        "--source",
                        "scim:gofree-mctl3",
                        "--deletion-policy",
                        "x",
                    ],
                ]
            )
        ],
        {
            "name": "bootstrap-repeat",
            "args": [
                "bootstrap-admin",
                "--email",
                "operator@gofree-mctl3.test",
                "--password-stdin",
            ],
            "stdin": "Strong-Synthetic-123!\n",
            "bootstrap": True,
            "bootstrap_repeat": True,
        },
        {
            "name": "bootstrap-rollback",
            "args": [
                "bootstrap-admin",
                "--email",
                "operator@gofree-mctl3.test",
                "--password-stdin",
            ],
            "stdin": "Strong-Synthetic-123!\n",
            "bootstrap": True,
            "bootstrap_fault": True,
        },
        {
            "name": "bootstrap-utf8-limit",
            "args": [
                "bootstrap-admin",
                "--email",
                "operator@gofree-mctl3.test",
                "--password-stdin",
            ],
            "stdin": "a" * 73 + "漢\n",
        },
        {
            "name": "schema-rollback",
            "args": ["schema", "apply", "--yes"],
            "schema": "behind",
            "schema_fault": True,
            "snapshot": True,
        },
        {"name": "schema-current", "args": ["schema", "check", "--json"]},
        {"name": "schema-current-human", "args": ["schema", "check"]},
        {"name": "schema-apply-current", "args": ["schema", "apply", "--yes"]},
        {
            "name": "schema-behind",
            "args": ["schema", "check", "--json"],
            "schema": "behind",
        },
        {
            "name": "schema-apply",
            "args": ["schema", "apply", "--yes"],
            "schema": "behind",
        },
        {
            "name": "schema-cancel",
            "args": ["schema", "apply"],
            "schema": "behind",
            "stdin": "n\n",
        },
        {"name": "schema-yes", "args": ["schema", "apply", "-y"], "schema": "behind"},
        {
            "name": "schema-missing-baseline",
            "args": ["schema", "apply"],
            "schema": "empty",
        },
        {
            "name": "schema-unknown",
            "args": ["schema", "bogus"],
            "env": {"DB_DSN": "", "DB_DIRECT_DSN": ""},
        },
        {
            "name": "schema-owner-precedence",
            "args": ["schema", "check", "--json"],
            "env": {
                "DB_DIRECT_OWNER_DSN": "{DSN}",
                "DB_OWNER_DSN": "invalid",
                "DB_DIRECT_DSN": "invalid",
                "DB_DSN": "invalid",
            },
        },
    ]

    for name, base, changes in [
        ("push-fcm-dead", "push-test-fcm", {"push_status": 404}),
        ("push-hms-dead", "push-test-hms", {"hms_code": "80300007"}),
        ("push-hms-http-failure", "push-test-hms", {"push_status": 503}),
        ("push-fcm-cache", "push-test-fcm", {"extra_fcm": True}),
        (
            "push-missing-user",
            "push-test-hms",
            {"args": ["push", "test", "--user", "missing@gofree-mctl3.test"]},
        ),
        ("push-empty-devices", "push-test-hms", {"push_devices": False}),
        ("push-wrong-key", "push-test-hms", {"wrong_key": True}),
        ("push-corrupt-device", "push-test-hms", {"corrupt_device": True}),
        ("push-operator-dsn", "push-test-hms", {"dsn_sentinels": True}),
        (
            "push-apns-reuse",
            "push-test-apns",
            {"extra_apns": True, "capture_connection": True},
        ),
        (
            "push-apns-production",
            "push-test-apns",
            {"production": "t", "capture_authority": True},
        ),
        (
            "push-apns-invalid-bool",
            "push-test-apns",
            {"production": "yes", "capture_authority": True},
        ),
    ]:
        item = copy.deepcopy(next(c for c in items if c["name"] == base))
        item.update(changes)
        item["name"] = name
        if item.get("wrong_key"):
            item["env"]["DB_ENCRYPTION_KEY"] = "incorrect-key"
        if "production" in item:
            item["env"]["APNS_PRODUCTION"] = item["production"]
        if item.get("dsn_sentinels"):
            item["env"].update(
                {
                    k: "invalid"
                    for k in [
                        "DB_DIRECT_DSN",
                        "DB_OWNER_DSN",
                        "DB_DIRECT_OWNER_DSN",
                        "DB_WORKER_DSN",
                    ]
                }
            )
        items.append(item)
    items.extend(
        {"name": "push-invalid-" + str(i), "args": argv, "env": env}
        for i, (argv, env) in enumerate(
            [
                (["push", "bogus"], {"DB_DSN": ""}),
                (["push", "test"], {}),
                (["push", "test", "--help"], {}),
                (["push", "test", "--unknown"], {}),
                (["push", "test", "--user", "alice@example.test"], {}),
                (
                    ["push", "test", "--user", "alice@example.test"],
                    {"DB_ENCRYPTION_KEY": "synthetic"},
                ),
                (
                    ["push", "test", "--user", "alice@example.test"],
                    {
                        "DB_ENCRYPTION_KEY": "synthetic",
                        "VAPID_PRIVATE_KEY": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
                        "DB_DSN": "",
                    },
                ),
            ]
        )
    )
    return items
