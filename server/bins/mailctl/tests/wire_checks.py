"""ARCH-041 at the mailctl HTTP boundary."""

import base64
import json

from cli_contract import admin, api, check, flag, ordered, pretty, prompt


def check_query_targets(binary, observe):
    for args, error in (
        (
            ["domain", "delete", "--yes", "one.test", "two.test"],
            "usage: mailctl domain delete <name>",
        ),
        (
            ["storage", "migrate", "--target", "other"],
            "storage migrate requires STORAGE_PROVIDER and accepts no arguments",
        ),
    ):
        check(
            observe(binary, {"args": args, "env": {"STORAGE_PROVIDER": "s3"}}),
            code=1,
            err=f"Error: {error}\n",
        )
    for args, call in (
        (
            ["domain", "delete", "--yes", "one.test&name=two.test#x"],
            admin("DELETE", "domains?name=one.test%26name%3Dtwo.test%23x"),
        ),
        (["storage", "migrate"], admin("POST", "storage/migrate?target=s3%23other")),
    ):
        case = {
            "args": args,
            "env": {"STORAGE_PROVIDER": "s3#other"},
            "responses": [{"status": 400, "body": '{"detail":"invalid target"}'}],
        }
        check(
            observe(binary, case),
            calls=[call],
            code=1,
            err="Error: HTTP 400: invalid target\n",
        )


def check_migration_jobs(binary, observe):
    def run(*args, replies=()):
        return observe(binary, {"args": ["migration", *args], "responses": replies})

    check(run("list", "7"), code=1, err="Error: migration list accepts no arguments\n")
    for action in ("status", "cancel"):
        check(run(action), code=1, err="Error: job ID required\n")
        check(
            run(action, "7", "8"),
            code=1,
            err="Error: expected exactly one job ID\n",
        )
        for bad in ("", "0", "-1", "+1", "7/8", "7?x", "7#x", "9223372036854775808"):
            check(
                run(action, bad),
                code=1,
                err="Error: job ID must be a positive decimal identifier\n",
            )
    job_id = "9223372036854775807"
    check(
        run("cancel", "--json", job_id, replies=[{"status": 204, "body": ""}]),
        calls=[admin("POST", f"migration/jobs/{job_id}/cancel")],
    )
    for headers in ({}, {"Location": "/redirected"}):
        redirect = {
            "status": 307,
            "headers": headers,
            "body": '{"code":"MOVED","detail":"wrong endpoint"}',
        }
        check(
            run("cancel", "7", replies=[redirect, {"status": 204, "body": ""}]),
            calls=[admin("POST", "migration/jobs/7/cancel")],
            code=1,
            err="Error: HTTP 307 MOVED: wrong endpoint\n",
        )


def check_policy_apply(binary, observe):
    def apply(*args, reply=None):
        return observe(
            binary,
            {
                "args": ["eap", "apply", *args],
                "responses": [{"body": json.dumps(reply)}],
            },
        )

    for args in (["7"], ["--id", "7", "8"]):
        check(apply(*args), code=1, err="Error: usage: mailctl eap apply [--id <id>]\n")
    for target in ("0", "-1"):
        check(apply("--id", target), code=1, err="Error: --id must be positive\n")
    path = "email-address-policies/apply"
    check(
        apply(reply={"jobId": 7}),
        calls=[admin("POST", path, {"policyId": None})],
        out="Apply job enqueued: jobId=7\n",
    )
    for reply in ({}, {"jobId": 0}, {"jobId": "7"}):
        check(
            apply("--id", "7", reply=reply),
            calls=[admin("POST", path, {"policyId": 7})],
            code=1,
            err="Error: invalid job ID in policy apply response\n",
        )


def check_policy_responses(binary, observe):
    for status, code, detail, exit_code in (
        (500, "FAILED", "HTTP 403", 1),
        (400, "FAILED", "BZ087", 1),
        (409, "STALE", "HTTP 401", 4),
        (422, "BZ087", "conflict", 4),
        (403, "BZ087", "denied", 3),
    ):
        reply = {"status": status, "body": json.dumps({"code": code, "detail": detail})}
        check(
            observe(binary, {"args": ["ca", "migrate"], "responses": [reply]}),
            calls=[admin("POST", "conditional-access/migrate")],
            code=exit_code,
            err=f"Error: HTTP {status} {code}: {detail}\n",
        )
    for body in ("{}", '{"would_block":-1}', '{"would_block":"2"}'):
        case = {"args": ["ca", "promote", "--id", "7"], "responses": [{"body": body}]}
        check(
            observe(binary, case),
            calls=[admin("GET", "conditional-access/policies/7/impact")],
            code=1,
            err="Error: invalid would_block count in policy impact response\n",
        )
    case = {
        "args": ["ca", "promote", "--id", "7"],
        "responses": [{"body": '{"would_block":4,"distinct_users":2}'}],
    }
    check(
        observe(binary, case),
        calls=[admin("GET", "conditional-access/policies/7/impact")],
        code=1,
        err="Error: promote would block 4 sign-in(s) — add --yes to confirm\n",
    )
    receipt = {"state": "on", "would_block_users": 0}
    case = {
        "args": ["ca", "promote", "--id", "7"],
        "responses": [{"body": '{"would_block":0}'}, {"body": json.dumps(receipt)}],
    }
    check(
        observe(binary, case),
        calls=[
            admin("GET", "conditional-access/policies/7/impact"),
            admin("POST", "conditional-access/policies/7/promote", {"confirm": True}),
        ],
        out=pretty(receipt) + "Policy 7 promoted to enforced.\n",
    )
    for op in ("diff", "plan"):
        case = {
            "args": ["ca", op, "-f", "-"],
            "stdin": "{}",
            "responses": [{"body": '{"drift":"true"}'}],
        }
        check(
            observe(binary, case),
            calls=[admin("POST", "conditional-access/diff", {})],
            code=1,
            err="Error: invalid drift flag in policy diff response\n",
        )


def check_approval_documents(binary, observe):
    policy = {"name": "Review", "consumerType": "mail.external_send"}
    for op in ("apply", "diff"):
        args = ["approval", op, "-f", "-"]
        for doc, error in (
            (None, "expected an approval policy array"),
            ([policy, None], "approval policy requires consumerType and name"),
            ([policy, policy], "duplicate approval policy"),
        ):
            check(
                observe(binary, {"args": args, "stdin": json.dumps(doc)}),
                code=1,
                err=f"Error: {error}\n",
            )
        case = {
            "args": args,
            "stdin": json.dumps([policy]),
            "responses": [{"body": "{}"}],
        }
        check(
            observe(binary, case),
            calls=[admin("GET", "approval-policies")],
            code=1,
            err="Error: expected an approval policy array\n",
        )


def check_dane_bounds(binary, observe, cases):
    case = next(c for c in cases if c["name"] == "c-dane-spki")
    for name, value, error in (
        (
            "usage",
            "259",
            "invalid usage 259: must be 0-3 (PKIX-TA, PKIX-EE, DANE-TA, DANE-EE)",
        ),
        (
            "selector",
            "-255",
            "invalid selector -255: must be 0 (full cert) or 1 (SPKI)",
        ),
        (
            "matching",
            "256",
            "invalid matching type 256: must be 0 (exact), 1 (SHA-256), or 2 (SHA-512)",
        ),
    ):
        args = [*case["args"], "--" + name, value]
        check(observe(binary, dict(case, args=args)), code=1, err=f"Error: {error}\n")

    args = case["args"].copy()
    args[args.index("--hostname") + 1] = ".".join(["a" * 63] * 3 + ["b" * 53])
    check(
        observe(binary, dict(case, args=args)),
        code=1,
        err="Error: TLSA owner name exceeds 253 octets\n",
    )


def check_office_dependencies(binary, observe):
    def doctor(*extra):
        rows = [
            {"key": "feature.office_editing", "enabled": True},
            {"key": "feature.office_local_open", "enabled": False},
            *extra,
        ]
        return observe(
            binary,
            {
                "args": ["office", "doctor", "--quiet"],
                "responses": [{"body": json.dumps(rows)}],
            },
        )

    calls = [admin("GET", "features")]
    drive = {"key": "feature.drive", "enabled": True}
    check(doctor(drive), calls=calls)
    for got in (doctor(), doctor(dict(drive, gatewayEffective="false"))):
        check(
            got,
            calls=calls,
            code=1,
            err="Error: office doctor: server did not report 1 required Office/History feature flag(s)\n",
        )


def check_admin_mutations(binary, observe, cases):
    fixtures = {case["name"]: case for case in cases}
    for args in (
        ["domain", "add", "one.test", "two.test"],
        ["user", "bulk-create", "users.csv", "--dry-run"],
        ["webhook", "rotate-secret", "7", "8"],
        ["webhook", "delete", "--yes", "7", "8"],
        ["spam", "reset", "--yes", "7", "8"],
        ["spam", "reset", "--yes", " "],
    ):
        check(
            observe(binary, {"args": args}),
            code=1,
            err="Error: expected exactly one nonempty target\n",
        )
    for args in (
        ["user", "create", "--email", "ada@example.test"],
        ["webhook", "create", "--url", "https://example.test", "--events", "mail.new"],
        ["tls", "set", "--challenge", "dns-01"],
    ):
        check(
            observe(binary, {"args": [*args, "extra"]}),
            code=1,
            err=f"Error: {args[0]} {args[1]} accepts flags only\n",
        )
    for action in ("configure", "qualify", "activate"):
        args = fixtures[f"b-office-{action}"]["args"]
        for provider in ("", "..", "one/two", "one#two", "one?two", "%2e"):
            check(
                observe(binary, {"args": [*args, "--provider", provider]}),
                code=1,
                err="Error: --provider must be a single provider identifier\n",
            )
    activate = fixtures["b-office-activate"]["args"].copy()
    activate[activate.index("--scope") + 1] = "null"
    check(
        observe(binary, {"args": activate}),
        code=1,
        err="Error: --scope must be a JSON object: expected a JSON object, got null\n",
    )
    for directory in ("ad", "ldap"):
        check(
            observe(binary, {"args": [directory, "sync", "--dry-run"]}),
            code=1,
            err=f"Error: {directory} sync accepts no arguments\n",
        )
    for action in ("lock", "unlock", "wipe"):
        args = ["device", action, "--yes", "d1", "d2"]
        usage = f"usage: mailctl device {action} <device_id>"
        if action == "wipe":
            args.extend(["--level", "device"])
            usage += " [--level account|device]"
        check(observe(binary, {"args": args}), code=1, err=f"Error: {usage}\n")

    create = fixtures["b-role-create"]["args"]
    base = create[: create.index("--domain-scope")]
    for tail, error in (
        (
            ["--domain-scope", "-1"],
            "--domain-scope must be zero or a positive domain ID",
        ),
        (["extra", "--domain-scope", "7"], "role create accepts flags only"),
    ):
        check(observe(binary, {"args": base + tail}), code=1, err=f"Error: {error}\n")
    role = {
        "description": "",
        "name": flag(create, "name"),
        "permissions": [p.strip() for p in flag(create, "permissions").split(",")],
    }
    call = admin(
        "POST", "roles", role, headers={"x-audit-reason": flag(create, "reason")}
    )
    for body in ("{}", '{"id":0}', '{"id":"7"}'):
        check(
            observe(
                binary,
                {"args": base + ["--domain-scope", "0"], "responses": [{"body": body}]},
            ),
            calls=[call],
            code=1,
            err="Error: invalid role ID in creation response\n",
        )


def check_role_reconciliation(binary, observe):
    args = ["role", "apply", "-f", "-", "--reason", "operator request", "--prune"]
    headers = {"x-audit-reason": "operator request"}
    role = {"name": "Reader", "description": "", "permissions": ["mail.read"]}
    entry = dict(role, members=[])

    def run(doc, *responses):
        return observe(
            binary,
            {
                "args": args,
                "stdin": json.dumps(doc),
                "responses": [{"body": json.dumps(r)} for r in responses],
            },
        )

    for doc, error in (
        ({}, "role document must contain a roles array"),
        ({"roles": None}, "role document must contain a roles array"),
        ({"roles": [entry, entry]}, "role names must be nonempty and unique"),
        ({"roles": [role]}, "role members must be an array"),
        (
            {"roles": [dict(entry, members=[None])]},
            "role member emails must be nonempty and unique",
        ),
        (
            {"roles": [dict(entry, members=["a@example.test"] * 2)]},
            "role member emails must be nonempty and unique",
        ),
        ({"roles": [dict(entry, domainScope="7")]}, "invalid role domainScope"),
    ):
        check(run(doc), code=1, err=f"Error: {error}\n")

    reads = [admin("GET", path, headers=headers) for path in ("roles", "users")]
    check(
        run({"roles": [entry]}, [], [], {}),
        calls=[*reads, admin("POST", "roles", ordered(role), headers=headers)],
        code=1,
        err="Error: invalid role ID in creation response\n",
    )
    detail = admin("GET", "roles/7", headers=headers)
    scoped = {"domainScope": 9007199254740993}
    for live, error in (
        ({}, "invalid role list response"),
        (
            [dict(role, id=7), dict(role, id=8)],
            "invalid or ambiguous role in list response",
        ),
        (
            [dict(role, id=7) | scoped],
            'role "Reader": set domainScope to 0 to clear domain scope',
        ),
    ):
        check(
            run({"roles": [entry]}, live),
            calls=reads[:1],
            code=1,
            err=f"Error: {error}\n",
        )
    for current, target in (({}, scoped), (scoped, {})):
        desired = {"domainScope": target.get("domainScope", 0)}
        doc = {"roles": [entry | desired]}
        update = ordered(role | desired)
        check(
            run(doc, [dict(role, id=7) | current], [], {}, {"members": []}),
            calls=[*reads, admin("PUT", "roles/7", update, headers=headers), detail],
            out='~ updated role "Reader"\nApply complete.\n',
        )
        check(
            run(doc, [dict(role, id=7) | target], [], {"members": []}),
            calls=[*reads, detail],
            out="No changes; roles already match the document.\n",
        )


def check_identity_responses(binary, observe, cases):
    import identity
    from group_contract import Contract

    fixtures = {case["name"]: case for case in cases}

    def reject(name, error, *, first=False, **changes):
        case = fixtures[f"b-identity-{name}"]
        expected = Contract(case)
        identity.verify(expected)
        replies = case["responses"][:1] if first else case["responses"].copy()
        body = json.loads(replies[-1]["body"])
        replies[-1] = {"body": json.dumps(body | changes)}
        prefix = "" if first else expected.err
        check(
            observe(binary, {**case, "responses": replies}),
            calls=expected.calls[: len(replies)],
            code=1,
            err=f"{prefix}Error: {error}\n",
            files=dict.fromkeys(case.get("capture_files", [])) or None,
        )

    mismatch = "identity response sourceKey does not match the request"
    plan = fixtures["b-identity-source-plan"]
    result = json.loads(plan["responses"][0]["body"])
    result["sourceKey"] = "other"
    check(
        observe(binary, {**plan, "responses": [{"body": json.dumps(result)}]}),
        calls=[
            admin(
                "POST",
                "identity/v2/sources/plan",
                json.loads(plan["files"]["source.json"]),
            )
        ],
        code=1,
        err=f"Error: {mismatch}\n",
    )
    reject("source-pause", mismatch, first=True, sourceKey="other")
    reject("source-pause", mismatch, sourceKey="other", replayed=True)
    reject("source-apply", mismatch, sourceKey="other")
    reject(
        "source-set-secret",
        "identity response secretName does not match the request",
        secretName="other",
    )
    blocked = fixtures["b-identity-dry-run-blocked-empty"]["responses"][-1]
    reject(
        "source-pause",
        "unexpected identity source dry-run blocker",
        **json.loads(blocked["body"]),
    )
    for field in ("valid", "personWrites"):
        reject(
            "source-dry-run", "invalid identity source dry-run result", **{field: None}
        )

    other = "00000000-0000-4000-8000-000000000099"
    reject(
        "person-show", "identity response userId does not match the request", userId="8"
    )
    for op in ("conflict-show", "conflict-decide"):
        reject(op, "identity response id does not match the request", id=other)
    reject(
        "transition-export",
        "identity response id does not match the request",
        transition={"state": "completed", "id": other},
    )
    reject(
        "transition-authorize",
        "identity challenge has been invalidated",
        first=True,
        invalidated=True,
    )
    for field in ("consumed", "invalidated"):
        reject(
            "transition-authorize",
            "identity elevation has been consumed or invalidated",
            replayed=True,
            **{field: True},
        )


def check_identity_transitions(binary, observe, cases):
    fixtures = {case["name"]: case for case in cases}
    other = "00000000-0000-4000-8000-000000000099"
    start = fixtures["b-identity-transition-start"]["args"]
    preview = fixtures["b-identity-transition-preview"]["args"]
    for args in (start, preview):
        for key in ("", "00000000-0000-0000-0000-000000000000"):
            invalid = args.copy()
            invalid[invalid.index("--idempotency-key") + 1] = key
            check(
                observe(binary, {"args": invalid}),
                code=1,
                err="Error: --idempotency-key must be a UUID\n",
            )
    reason = flag(preview, "reason")
    check(
        observe(
            binary,
            {
                "args": preview[: preview.index("--idempotency-key")],
                "generated_key": True,
                "responses": [{"status": 409, "body": '{"detail":"stale preview"}'}],
            },
        ),
        calls=[
            admin(
                "POST",
                "identity/v2/transitions/preview",
                {
                    "idempotencyKey": "$UUID",
                    "reason": reason,
                    "userId": flag(preview, "person"),
                },
                headers={"idempotency-key": "$UUID", "x-audit-reason": reason},
            )
        ],
        code=4,
        err="Idempotency key: $UUID\nError: HTTP 409: stale preview\n",
    )
    check(
        observe(binary, {"args": [*start, "--id", other]}),
        code=1,
        err="Error: identity transition request accepts one transition UUID and flags only\n",
    )
    zero = start.copy()
    zero[zero.index("--approval-request") + 1] = "0"
    check(
        observe(binary, {"args": zero}),
        code=1,
        err="Error: --approval-request must be a positive decimal id\n",
    )

    watch = fixtures["b-identity-transition-watch"]
    detail = json.loads(watch["responses"][-1]["body"])
    target = detail["transitionId"]
    request = admin("GET", f"identity/v2/transitions/{target}")
    for state in ("failed_precommit", "failed_recoverable"):
        failed = dict(detail, state=state)
        for mode in ("--json", "--quiet"):
            case = {
                "args": [*watch["args"], mode],
                "responses": [{"body": json.dumps(failed)}],
            }
            check(
                observe(binary, case),
                calls=[request],
                code=1,
                out=pretty(failed) if mode == "--json" else "",
                err="Error: identity transition requires recovery\n",
            )

    job = fixtures["b-identity-job-show"]
    for group, field, response in (
        ("transition", "transitionId", detail),
        ("job", "jobId", json.loads(job["responses"][0]["body"])),
    ):
        case = {
            "args": ["identity", group, "watch", target],
            "responses": [{"body": json.dumps({**response, field: other})}],
        }
        check(
            observe(binary, case),
            calls=[admin("GET", f"identity/v2/{group}s/{target}")],
            code=1,
            err=f"Error: identity response {field} does not match the request\n",
        )

    authorize = fixtures["b-identity-transition-authorize"]
    challenge = json.loads(authorize["responses"][0]["body"])
    args = authorize["args"]
    key = flag(args, "idempotency-key")
    digest = flag(args, "preview-digest")
    challenge["previewDigest"] = "b" * 64
    check(
        observe(binary, {"args": args, "responses": [{"body": json.dumps(challenge)}]}),
        calls=[
            admin(
                "POST",
                f"identity/v2/transitions/{args[3]}/step-up/challenge",
                {"idempotencyKey": key, "previewDigest": digest},
                headers={
                    "idempotency-key": key,
                    "x-audit-reason": "",
                    "if-match": f'"{digest}"',
                },
            )
        ],
        code=1,
        err="Error: identity challenge does not match the requested preview\n",
    )


def check_confirmation(binary, observe):
    check(
        observe(binary, {"args": ["system", "stop"], "stdin": "yes cancel\n"}),
        code=1,
        err=prompt("Stop system") + "Error: cancelled\n",
    )
    check(
        observe(
            binary,
            {
                "args": ["system", "stop", "--json"],
                "stdin": "  YeS  \n",
                "responses": [{"body": '{"status":"queued"}'}],
            },
        ),
        calls=[admin("POST", "system/stop", {"drain_timeout_sec": 30})],
        out=pretty({"status": "queued"}),
        err=prompt("Stop system"),
    )
    for flags in (["---yes"], ["--yes", "--dry-run"]):
        check(
            observe(binary, {"args": ["system", "stop", *flags]}),
            code=1,
            err="Error: system stop accepts no arguments\n",
        )
    for flags in (["-y", "--yes=false"], ["--yes", "-y=false"]):
        check(
            observe(binary, {"args": ["system", "stop", *flags]}),
            code=1,
            err=prompt("Stop system") + "Error: cancelled\n",
        )
    for flags in (["--ful"], ["--full", "extra"]):
        check(
            observe(binary, {"args": ["system", "restart", "--yes", *flags]}),
            code=1,
            err="Error: usage: mailctl system restart [--full]\n",
        )
    check(
        observe(
            binary,
            {
                "args": ["system", "restart", "--yes", "--json", "--full"],
                "responses": [{"body": '{"status":"queued"}'}],
            },
        ),
        calls=[admin("POST", "system/restart", {"mode": "full_restart"})],
        out=pretty({"status": "queued"}),
    )
    check(
        observe(
            binary,
            {
                "args": ["system", "stop", "--json", "-y", "--"],
                "responses": [{"body": '{"status":"queued"}'}],
            },
        ),
        calls=[admin("POST", "system/stop", {"drain_timeout_sec": 30})],
        out=pretty({"status": "queued"}),
    )


def check_bulk(binary, observe):
    def run(csv, *replies):
        return observe(
            binary,
            {
                "args": ["user", "bulk-create", "$HOME/users.csv"],
                "binary_files": {"users.csv": base64.b64encode(csv).decode()},
                "responses": replies,
            },
        )

    creation = admin(
        "POST",
        "users",
        {
            "displayName": "Ada, A.",
            "email": "ada@example.test",
            "isLocalAdmin": False,
            "password": "fixture",
        },
    )
    quota = admin("PUT", "users/9007199254740993/quota", {"quotaBytes": 107374182400})
    created = {"status": 201, "body": '{"id":9007199254740993}'}
    check(
        run(
            "\ufeffemail,password,display_name,is_local_admin,quota_bytes\r\n"
            'ada@example.test,"a,b","Zoë ""Z""\r\nA.",,\r\n'.encode(),
            created,
        ),
        calls=[
            admin(
                "POST",
                "users",
                {
                    "displayName": 'Zoë "Z"\nA.',
                    "email": "ada@example.test",
                    "password": "a,b",
                },
            )
        ],
        out="  CREATED ada@example.test\nDone: 1 created, 0 failed\n",
    )
    for headers in (
        b"email,display_name,password,is_local_admin,quota_bytes",
        b"email,displayName,password,isLocalAdmin,quotaBytes",
    ):
        csv = headers + b'\r\nada@example.test,"Ada, A.",fixture,false,107374182400\r\n'
        check(
            run(csv, created, {"status": 204, "body": ""}),
            calls=[creation, quota],
            out="  CREATED ada@example.test\nDone: 1 created, 0 failed\n",
        )
        check(
            run(csv, created, {"status": 403, "body": '{"detail":"outside scope"}'}),
            calls=[creation, quota],
            out="Done: 1 created, 0 failed to create, 1 failed to set quota\n",
            err="  FAIL ada@example.test: user created, quota update failed: HTTP 403: outside scope\n"
            "Error: bulk-create: 1/1 failed\n",
            code=1,
        )
        check(
            run(csv, {"status": 201, "body": '{"id":0}'}),
            calls=[creation],
            out="Done: 0 created, 1 failed\n",
            err="  FAIL ada@example.test: invalid user ID in creation response\n"
            "Error: bulk-create: 1/1 failed\n",
            code=1,
        )
        check(
            run(csv, {"status": 409, "body": '{"detail":"already exists"}'}),
            calls=[creation],
            out="Done: 0 created, 1 failed\n",
            err="  FAIL ada@example.test: HTTP 409: already exists\n"
            "Error: bulk-create: 1/1 failed\n",
            code=1,
        )
    check(
        run(
            b"email,password,quota_bytes\nfirst@example.test,one,1024\n"
            b"short@example.test\nlast@example.test,two,2048\n",
            created,
            {"status": 403, "body": '{"detail":"outside scope"}'},
            {"status": 201, "body": '{"id":43}'},
            {"status": 204, "body": ""},
        ),
        calls=[
            admin("POST", "users", {"email": "first@example.test", "password": "one"}),
            admin("PUT", "users/9007199254740993/quota", {"quotaBytes": 1024}),
            admin("POST", "users", {"email": "last@example.test", "password": "two"}),
            admin("PUT", "users/43/quota", {"quotaBytes": 2048}),
        ],
        out="  CREATED last@example.test\n"
        "Done: 2 created, 1 failed to create, 1 failed to set quota\n",
        err="  FAIL first@example.test: user created, quota update failed: HTTP 403: outside scope\n"
        "  FAIL row 3: invalid CSV record\nError: bulk-create: 2/3 failed\n",
        code=1,
    )
    check(
        run(
            b"email,password\nfirst@example.test,one\n"
            b"invalid@example.test,broken\xe2\x82\nshort@example.test\n"
            b'quote@example.test,bare"quote\n'
            b"last@example.test,two\n",
            created,
            {"status": 201, "body": '{"id":43}'},
        ),
        calls=[
            admin("POST", "users", {"email": "first@example.test", "password": "one"}),
            admin("POST", "users", {"email": "last@example.test", "password": "two"}),
        ],
        out="  CREATED first@example.test\n  CREATED last@example.test\n"
        "Done: 2 created, 3 failed\n",
        err="  FAIL row 3: invalid CSV record\n  FAIL row 4: invalid CSV record\n"
        "  FAIL row 5: invalid CSV record\nError: bulk-create: 3/5 failed\n",
        code=1,
    )
    for header, reason in (
        (b"email,password,display_name,displayName", "duplicate column displayName"),
        (b"email,quotaBytes,quota_bytes,password", "duplicate column quotaBytes"),
        (
            b"email,password,is_local_admin,isLocalAdmin",
            "duplicate column isLocalAdmin",
        ),
        (b"email,password,password", "duplicate column password"),
        (b"email,password,Email", "unsupported column"),
        (b"email,password,departmentId", "unsupported column"),
        (b"email,display_name", "missing required column password"),
        (b"email,password,broken\xff", "invalid header"),
    ):
        check(run(header + b"\n"), code=1, err=f"Error: parse CSV: {reason}\n")
    check(
        run(
            b"email,password,is_local_admin,quota_bytes\n"
            b"admin@example.test,fixture,1,\n"
            b"unknown@example.test,private,yes,\n"
            b"negative@example.test,private,false,-1\n"
            b"overflow@example.test,private,false,9223372036854775808\n",
            created,
        ),
        calls=[
            admin(
                "POST",
                "users",
                {
                    "email": "admin@example.test",
                    "isLocalAdmin": True,
                    "password": "fixture",
                },
            )
        ],
        out="  CREATED admin@example.test\nDone: 1 created, 3 failed\n",
        err="  FAIL unknown@example.test: invalid isLocalAdmin\n"
        "  FAIL negative@example.test: invalid quotaBytes\n"
        "  FAIL overflow@example.test: invalid quotaBytes\n"
        "Error: bulk-create: 3/4 failed\n",
        code=1,
    )


def check_user_lookup(binary, observe):
    email = "Ada+scope@example.test"
    quota_usage = "usage: mailctl user quota get <email> | set <email> <bytes>"
    for args, usage in (
        (["delete", "--yes", email], "expected exactly one nonempty target"),
        (
            ["password", email, "--new-password-stdin"],
            "expected exactly one nonempty target",
        ),
        (["quota", "get", email], quota_usage),
        (["quota", "set", email, "2048"], quota_usage),
    ):
        check(
            observe(binary, {"args": ["user", *args, "second@example.test"]}),
            code=1,
            err=f"Error: {usage}\n",
        )
    query = "users?q=Ada%2Bscope%40example.test&limit=100&offset="
    first = admin("GET", query + "0")
    next_page = admin("GET", query + "100")
    matches = [
        {"id": i, "email": f"other{i}@example.test", "displayName": email}
        for i in range(200, 100, -1)
    ]
    user = {"id": 47, "email": "ada+scope@example.test"}

    def lookup(*pages):
        return observe(
            binary,
            {
                "args": ["user", "quota", "set", email, "2048"],
                "responses": [
                    *({"body": json.dumps(page)} for page in pages),
                    {"status": 204, "body": ""},
                ],
            },
        )

    check(
        lookup(matches, [user]),
        calls=[first, next_page, admin("PUT", "users/47/quota", {"quotaBytes": 2048})],
        out=f"Quota set for {email}: 2048 bytes.\n",
    )
    check(
        lookup(matches[:-1] + [{"id": 101, "email": email}], [user]),
        calls=[first, next_page],
        code=1,
        err=f'Error: multiple users found with email "{email}"\n',
    )
    for invalid in (None, -3, 0, "47"):
        check(
            lookup([{"id": invalid, "email": email}]),
            calls=[first],
            code=1,
            err="Error: invalid user ID in search response\n",
        )
    for invalid in ({"users": [user]}, [{"id": 1}, user]):
        check(
            lookup(invalid),
            calls=[first],
            code=1,
            err="Error: invalid user search response\n",
        )
    for args, write, out in (
        (["delete", "--yes", email], admin("DELETE", "users/47"), ""),
        (
            ["password", "--json", email, "--new-password-stdin"],
            admin("PUT", "users/47/password", {"password": "fixture"}),
            pretty({"email": email, "status": "ok"}),
        ),
    ):
        case = {"args": ["user", *args], "stdin": "fixture\n"}
        case["responses"] = [
            {"body": json.dumps([matches[0], user])},
            {"status": 204, "body": ""},
        ]
        check(observe(binary, case), calls=[first, write], out=out)
        case["responses"] = [{"body": json.dumps([matches[0]])}]
        check(
            observe(binary, case),
            calls=[first],
            code=1,
            err=f'Error: no user found with email "{email}"\n',
        )
        case["responses"] = [{"status": 403, "body": '{"detail":"outside scope"}'}]
        check(
            observe(binary, case),
            calls=[first],
            code=1,
            err="Error: HTTP 403: outside scope\n",
        )
        case["responses"] = [
            {"body": json.dumps([user])},
            {"status": 409, "body": '{"detail":"operation refused"}'},
        ]
        check(
            observe(binary, case),
            calls=[first, write],
            code=1,
            err="Error: HTTP 409: operation refused\n",
        )


def check_wire(binary, observe, cases):
    from exchange import check_assessment_boundaries

    check_assessment_boundaries(binary, observe, cases)
    check_dane_bounds(binary, observe, cases)
    check_office_dependencies(binary, observe)
    check_admin_mutations(binary, observe, cases)
    check_query_targets(binary, observe)
    check_migration_jobs(binary, observe)
    check_policy_apply(binary, observe)
    check_policy_responses(binary, observe)
    check_approval_documents(binary, observe)
    check_role_reconciliation(binary, observe)
    check_identity_responses(binary, observe, cases)
    check_identity_transitions(binary, observe, cases)
    check_confirmation(binary, observe)
    for action, name in (
        ("purge-schedule", "preview-digest"),
        ("reconnect", "source-key-digest"),
    ):
        case = next(c for c in cases if c["name"] == f"b-mailbox-{action}")
        args = case["args"].copy()
        args[args.index(f"--{name}") + 1] = "a" * 63 + "g"
        check(
            observe(binary, {"args": args}),
            code=1,
            err=f"Error: --{name} must be a 64-character SHA-256 digest\n",
        )
    for body in ("{}", '{"chain":null}', '{"chain":{}}'):
        check(
            observe(
                binary,
                {"args": ["audit", "verify-chain"], "responses": [{"body": body}]},
            ),
            calls=[admin("GET", "audit/verify")],
            code=1,
            err="Error: invalid response: expected an audit chain array\n",
        )
    check(
        observe(
            binary,
            {
                "args": [
                    "user",
                    "create",
                    "--email",
                    "ada@example.test",
                    "--password-stdin",
                ],
                "stdin": "fixture\n",
                "responses": [{"status": 201, "body": "{}"}],
            },
        ),
        calls=[
            admin(
                "POST",
                "users",
                {"displayName": "", "email": "ada@example.test", "password": "fixture"},
            )
        ],
        code=1,
        err="Error: invalid user ID in creation response\n",
    )
    check_bulk(binary, observe)
    check_user_lookup(binary, observe)
    get = api("GET", "/api/admin/health")
    for bad in (
        b'{"ok":true} {}',
        b'{"ok":true} trailing',
        rb'{"a":"yes","\u0061":"no"}',
        b'{"label":"\xe2\x82"}',
        rb'{"label":"\ud800"}',
    ):
        got = observe(
            binary,
            {
                "args": ["health", "check", "--json"],
                "responses": [{"body_base64": base64.b64encode(bad).decode()}],
            },
        )
        assert got["exit"] == 1 and got["stdout"] == "" and got["requests"] == [get]
        assert got["stderr"].startswith("Error: invalid JSON response: ")
        assert "\ufffd" not in got["stderr"]
    status = {"id": 9007199254740993, "label": "a<&>\u2028\u2029"}
    got = observe(
        binary,
        {
            "args": ["health", "check", "--json"],
            "responses": [{"body": json.dumps(status)}],
        },
    )
    check(got, calls=[get], out=pretty(status))
    name = "mail<&>.test"
    got = observe(
        binary,
        {
            "args": ["domain", "add", name],
            "responses": [{"body": '{"id":9007199254740993}'}],
        },
    )
    check(
        got,
        calls=[api("POST", "/api/admin/domains", {"name": name})],
        out=f"Domain {name} added (id 9007199254740993).\n",
    )
    for extra in ('{"x":1,"x":2}', "[] []"):
        got = observe(
            binary,
            {
                "args": [
                    "eap",
                    "create",
                    "--name",
                    "raw",
                    "--primary",
                    "x@y",
                    "--additional",
                    extra,
                ]
            },
        )
        assert (
            got["exit"] != 0
            and not got["requests"]
            and not got["stdout"]
            and got["stderr"]
        )
    got = observe(
        binary, {"args": ["mailbox", "retained"], "responses": [{"body": "{}"}]}
    )
    check(
        got,
        calls=[api("GET", "/api/admin/mailboxes/retained")],
        code=1,
        err="Error: invalid response: expected an array of retained mailboxes\n",
    )
    for raw, reason in [
        ("bad", "invalid syntax"),
        ("9223372036854775808", "value out of range"),
    ]:
        got = observe(
            binary,
            {
                "args": ["user", "quota", "set", "ada@example.test", raw],
                "responses": [{"body": '[{"email":"ada@example.test","id":17}]'}],
            },
        )
        check(
            got,
            calls=[admin("GET", "users?q=ada%40example.test&limit=100&offset=0")],
            code=1,
            err=f'Error: invalid bytes "{raw}": {reason}\n',
        )
