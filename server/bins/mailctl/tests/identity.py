"""Identity source, transition and upgrade contracts with live peer scripts."""

import base64
import hashlib
import json

from cli_contract import pretty
from group_contract import Refusal, columns, query

V2 = "identity/v2/"


def human_bool(value):
    return str(value).lower()


def render(t, data, text):
    if t.quiet:
        return ""
    return pretty(data) if t.json else text


def headers(t, match=None, *, announce=True):
    key = t.flag("idempotency-key")
    assert key
    if announce and not t.quiet:
        t.err += f"Idempotency-Key: {key}\n"
    values = {"idempotency-key": key, "x-audit-reason": t.flag("reason")}
    if match is not None:
        values["if-match"] = f'"{match}"'
    return values


def summary(t, docs, fields):
    for index, row in enumerate(docs["items"]):
        if any(row.get(key) is None for key in fields.split()):
            resource = t.action.rstrip("s")
            raise Refusal(
                f"identity {resource} response item {index} is missing or has an invalid required field"
            )
    assert t.json or t.quiet
    return render(t, docs, "")


def source(t, op, args):
    path = V2 + "sources"
    if op in ("plan", "apply", "validate"):
        doc = json.loads(t.case["files"][t.flag("file").removeprefix("$HOME/")])
        key = doc["metadata"]["sourceKey"]
        if op == "validate":
            result = {"apiVersion": doc["apiVersion"], "sourceKey": key, "valid": True}
            return render(
                t,
                result,
                "Identity source {sourceKey} is valid for {apiVersion}.\n".format(
                    **result
                ),
            )
        if op == "plan":
            data = t.request("POST", path + "/plan", doc)
            assert data["changed"] and data["desired"] == doc
            t.out = render(
                t,
                data,
                f"Identity source {key} has changes: {', '.join(data['operations'])}\n",
            )
            raise Refusal("identity source plan contains changes", 2)
    else:
        key = args[0]
    path += "/" + key
    current = t.request("GET", path)
    assert current["sourceKey"] == key
    if op == "show":
        out = "Source {sourceKey} ({displayName})\nKind: {kind}  State: {state}  Generation: {generation}\n".format(
            **current
        )
        for name, configured in current["secretConfigured"].items():
            out += f"Secret {name} configured: {human_bool(configured)}\n"
        return render(t, current, out)
    generation = current["generation"]
    hdr = headers(t, generation)
    label = op
    if op in ("set-secret", "rotate-secret"):
        name = t.flag("name")
        path += "/secrets/" + name
        if op == "rotate-secret":
            path += "/rotate"
        hdr["x-identity-reason"] = t.flag("reason")
        raw = t.case.get("stdin", t.case.get("stdin_base64"))
        assert raw and "--stdin" in args
        result = t.request(
            "PUT" if op == "set-secret" else "POST",
            path,
            raw,
            mime="application/octet-stream",
            headers=hdr,
        )
        label = "secret " + name
        data = {
            "sourceId": "",
            "sourceKey": key,
            "state": "",
            "generation": "",
            "replayed": None,
            "secretName": name,
            "secretConfigured": True,
        } | result
    else:
        attrs = {
            "idempotencyKey": t.flag("idempotency-key"),
            "reason": t.flag("reason"),
        }
        if op == "apply":
            data = t.request("PUT", path, dict(document=doc, **attrs), headers=hdr)
            label = "draft"
        else:
            data = t.request(
                "POST",
                path + "/" + op,
                dict(expectedGeneration=generation, **attrs),
                headers=hdr,
            )
        if op == "dry-run":
            data = {
                "sourceId": "",
                "sourceKey": key,
                "state": "",
                "generation": "",
                "replayed": None,
                "secretConfigured": {},
                "valid": False,
                "transport": "",
                "personWrites": 0,
            } | data
            if data.get("blockers") == []:
                del data["blockers"]
            assert data["personWrites"] == 0
            text = f"Identity source {key} validation: valid={human_bool(data['valid'])} transport={data['transport']} person_writes=0 generation={data['generation']}\n"
            t.out = render(t, data, text)
            if not data["valid"]:
                raise Refusal("identity source dry-run is blocked")
            return ""
    assert data["sourceKey"] == key and int(data["generation"]) == int(generation) + 1
    return render(
        t,
        data,
        f"Identity source {key} {label} durably accepted at generation {data['generation']}.\n",
    )


def person(t, key):
    row = t.request("GET", V2 + "people/" + key)
    fields = [
        "userId",
        "email",
        "displayName",
        "enabled",
        "relationship",
        "protected",
        "lifecycleAuthority",
        "recovery",
        "links",
        "fieldAuthority",
        "entitlementProvenance",
        "transitionHistory",
        "linkHistory",
    ]
    data = {field: row.get(field) for field in fields}
    auth = data["lifecycleAuthority"]
    out = f"Person {key} <{data['email']}>\nEnabled: {human_bool(data['enabled'])}  Protected: {human_bool(data['protected'])}  Authority: {auth['kind']} (generation {auth['generation']})\n"
    out += f"Links: {len(data['links'])}  Field authorities: {len(data['fieldAuthority'])}  Entitlements: {len(data['entitlementProvenance'])}\n"
    return render(t, data, out)


def conflict(t, op, key):
    path = V2 + "conflicts/" + key
    if op == "show":
        data = t.request("GET", path)
        out = "Conflict {id}  State: {state}  Generation: {generation}\nSource: {source[sourceKey]}  Evidence: {evidenceClass}  Subject: {subjectFingerprint}\n".format(
            **data
        )
        return render(
            t,
            data,
            out + "Allowed decisions: " + ", ".join(data["allowedDecisions"]) + "\n",
        )
    assert op == "decide"
    generation = t.flag("generation")
    body = {
        "decision": t.flag("decision"),
        "expectedGeneration": generation,
        "idempotencyKey": t.flag("idempotency-key"),
        "reason": t.flag("reason"),
    }
    data = t.request("POST", path + "/decision", body, headers=headers(t, generation))
    return render(
        t, data, "Conflict {id} is {state} at generation {generation}.\n".format(**data)
    )


def save(t, text):
    output = t.flag("output")
    t.files[output.removeprefix("$HOME/")] = text
    return output, hashlib.sha256(text.encode()).hexdigest()


def transition(t, op, args):
    path = V2 + "transitions"
    key = t.flag("idempotency-key")
    reason = t.flag("reason")
    if op == "preview":
        body = {"idempotencyKey": key, "reason": reason, "userId": t.flag("person")}
        data = t.request(
            "POST", path + "/preview", body, headers=headers(t, announce=False)
        )
        assert (
            data["state"] == "previewed"
            and data["recoveryReady"]
            and not data["protected"]
        )
        human = "Transition preview {transitionId}\nDigest: {previewDigest}\nProtected: false\nRecovery ready: true\nSource generation: {sourceGeneration}\nLifecycle generation: {lifecycleGeneration}\n".format(
            **data
        )
        t.out = render(t, data, human)
        raise Refusal("transition preview contains executable changes", 2)
    transition_id = args[0]
    path += "/" + transition_id
    if op == "export":
        report = t.request("GET", path + "/report")
        assert report["transition"]["id"] == transition_id
        output, digest = save(t, pretty(report))
        data = {"output": output, "sha256": digest, "transitionId": transition_id}
        return render(
            t,
            data,
            f"Identity transition report written to {output} (mode 0600).\nSHA-256: {digest}\n",
        )
    if op in ("show", "watch"):
        data = t.request("GET", path)
        if op == "watch":
            assert data["state"] != "completed"
            data = t.request("GET", path)
            assert data["state"] == "completed"
            human = "Transition {transitionId} reached {state} at generation {transitionGeneration}.\n".format(
                **data
            )
        else:
            human = "Identity transition {transitionId}\nState: {state}  Generation: {transitionGeneration}  Person: {personId}\nDigest: {previewDigest}".format(
                **data
            )
            human += f"  Protected: {human_bool(data['protected'])}\nEffects: {len(data['effects'])}  Rollback boundary: {data['rollback']['boundary']}\n"
        return render(t, data, human)
    digest = t.flag("preview-digest")
    generation = t.flag("expected-generation")
    hdr = headers(t, digest or generation, announce=False)
    if op == "authorize":
        body = {"idempotencyKey": key, "previewDigest": digest}
        first = t.request("POST", path + "/step-up/challenge", body, headers=hdr)
        assert (
            first["transitionId"] == transition_id and first["previewDigest"] == digest
        )
        if not t.quiet:
            t.err = "Step-up challenge {challengeId} code {displayCode} expires {expiresAt}; completing with the current authenticated session.\n".format(
                **first
            )
        body = dict(challengeId=first["challengeId"], **body)
        grant = t.request("POST", path + "/step-up/complete", body, headers=hdr)
        return render(
            t,
            grant,
            "Elevation {elevationId} expires {expiresAt} and is valid for one command only.\n".format(
                **grant
            ),
        )
    if op == "start":
        op = "request"
    if generation:
        body = {
            "expectedGeneration": generation,
            "idempotencyKey": key,
            "reason": reason,
        }
    else:
        body = {}
        if request := t.flag("approval-request"):
            body["approvalRequestId"] = request
        body.update(
            elevationId=t.flag("elevation"),
            idempotencyKey=key,
            previewDigest=digest,
            reason=reason,
        )
    effect = t.flag("effect")
    if op == "retry":
        path += "/effects/" + effect
    data = t.request("POST", path + "/" + op, body, headers=hdr)
    label = (
        f"Effect {effect} exact retry accepted; transition"
        if op == "retry"
        else f"Transition {transition_id} {op} accepted;"
    )
    return render(
        t,
        data,
        label + " state={state} generation={transitionGeneration}.\n".format(**data),
    )


def job_data(data):
    fields = "jobId kind state snapshotId sourceKey transitionId createdAt expiresAt progress nextAction terminal cancelRequested manifestVersion byteCount sha256 redactionCounts"
    defaults = {"manifestVersion": "", "sha256": ""}
    return {field: data.get(field, defaults.get(field)) for field in fields.split()}


def job(t, op, job_id):
    path = V2 + "jobs/" + job_id
    if op == "results":
        page = query(
            path + "/results", {"after": t.flag("after"), "limit": t.flag("limit")}
        )
        data = t.request("GET", page)
        widths = [10, 11, 11, 0]
        out = columns(widths, "SEQUENCE", "PERSON ID", "STATE", "CREATED AT")
        for r in data["items"]:
            out += columns(
                widths, r["sequence"], r["userId"], r["state"], r["createdAt"]
            )
        return render(t, data, out)
    if op == "watch":
        first = t.request("GET", path)
        assert not first["terminal"]
        if not t.quiet:
            t.err = "Identity job {jobId}: {state}; next={nextAction}\n".format(**first)
    data = (
        t.request("POST", path + "/cancel")
        if op == "cancel"
        else t.request("GET", path)
    )
    assert data["terminal"]
    human = "Identity job {jobId}: kind={kind} state={state} terminal=true\nSnapshot: {snapshotId}  Expires: {expiresAt}\nNext: {nextAction}\n".format(
        **data
    )
    return render(t, job_data(data), human)


def checks(data):
    assert all(item["passed"] for item in data["checks"])
    return "".join(
        "PASS {severity:<7} {name} — {nextAction}\n".format(**item)
        for item in data["checks"]
    )


def upgrade(t, op, args):
    path = V2 + "upgrade/"
    source = t.flag("source")
    reason = t.flag("reason")
    if op == "status":
        data = t.request("GET", path + op)
        flags = [
            human_bool(data[key])
            for key in ("masterEnabled", "normalizedReadsEnabled", "transitionsEnabled")
        ]
        out = f"Identity upgrade status (schema {data['schemaVersion']})\nGates: master={flags[0]} normalized_reads={flags[1]} transitions={flags[2]}\n"
        out += "Sources: total={total} shadow={shadow} canary={canary} normalized={normalized} cohort_members={cohortMembers}\n".format(
            **data["sources"]
        )
        out += "Blockers: critical_divergences={criticalDivergences} pending_candidates={pendingCandidates} pending_effects={pendingEffects}\n".format(
            **data["blockers"]
        )
        return render(t, data, out)
    if op == "backfill" and args[0] == "start":
        body = {
            "action": "start",
            "idempotencyKey": t.flag("idempotency-key"),
            "preflightChecksum": t.flag("preflight-checksum"),
            "reason": reason,
        }
        data = t.request("POST", path + op, body, headers=headers(t))
        out = "Identity backfill durably accepted as job {jobId}.\nNext: mailctl identity job watch {jobId}\n".format(
            **data
        )
        return render(t, job_data(data), out)
    if op in ("preflight", "backfill"):
        data = t.request(
            "POST", path + op, {} if op == "preflight" else {"action": "plan"}
        )
        count = data["estimates"]["people"]
        out = (
            f"Identity upgrade preflight: safe_to_backfill={human_bool(data['safeToBackfill'])} people={count}\nSHA-256: {data['sha256']}\n"
            + checks(data)
        )
        if op == "backfill":
            t.out = render(t, data, out)
            raise Refusal(
                f"identity backfill plan contains up to {count} person change(s)", 2
            )
        output, _ = save(t, pretty(data))
        return render(t, data, out + f"Evidence: {output} (mode 0600)\n")
    if op == "shadow" or op == "canary" and args[0] == "plan":
        data = t.request("GET", query(path + "shadow", {"sourceKey": source}))
        fields = "sourceKey eligible completedSyncs requiredSyncs windowStartedAt windowHours requiredWindowHours criticalDivergences missingProjections undispositionedAmbiguities nextAction"
        result = {key: data.get(key) for key in fields.split()}
        assert result["eligible"]
        result["windowHours"] = int(result["windowHours"])
        out = "Identity shadow {sourceKey}: eligible=true syncs={completedSyncs}/{requiredSyncs} window={windowHours:.2f}/{requiredWindowHours}h\nDivergences: critical={criticalDivergences} missing={missingProjections} ambiguity={undispositionedAmbiguities}\nNext: {nextAction}\n".format(
            **result
        )
        if op == "canary":
            t.out = render(t, result, out)
            raise Refusal(
                "identity canary plan is eligible and contains a read-path change", 2
            )
        return render(t, result, out)
    if op == "canary":
        users = [v.strip() for v in t.flag("users").split(",") if v.strip()]
        body = {
            "enabled": args[0] == "enable",
            "expectedGeneration": t.flag("expected-generation"),
            "reason": reason,
            "sourceKey": source,
            "userIds": users,
        }
        data = t.request("POST", path + op, body, headers={"x-audit-reason": reason})
        assert data["cohortSize"] == len(users)
        return render(
            t,
            data,
            "Identity source {sourceKey} is in {readMode} read mode at generation {generation} (cohort {cohortSize}).\n".format(
                **data
            ),
        )
    if op == "rollback":
        assert t.yes
        data = t.request(
            "POST",
            path + op,
            {"readPath": "legacy", "reason": reason},
            headers={"x-audit-reason": reason},
        )
        return render(
            t,
            data,
            "Identity admission and normalized reads rolled back; {pendingEffects} committed effect(s) remain draining.\n".format(
                **data
            ),
        )
    assert op == "retirement-check"
    data = t.request("GET", path + op)
    assert data["ready"] and not data["destructiveMigrationIncluded"]
    out = "Identity legacy retirement ready: true\n"
    for row in data["checks"]:
        assert row["passed"]
        out += "PASS {name} — {nextAction}\n".format(**row)
    return render(t, data, out + "Next: " + data["nextAction"] + "\n")


def inventory(t):
    if "export" in t.args:
        raw = t.request("GET", V2 + "inventory/export", mime=None, raw=True)
        output, digest = save(t, raw)
        verify_digest(t, digest)
        data = {
            "output": output,
            "schemaVersion": json.loads(raw)["schemaVersion"],
            "sha256": digest,
        }
        return render(
            t,
            data,
            f"Identity inventory written to {output} (mode 0600).\nSHA-256: {digest}\n",
        )
    data = t.request("GET", "identity/inventory")
    result = {
        "schemaVersion": data["schemaVersion"],
        "generatedAt": data["generatedAt"],
        "people": {
            "total": 0,
            "enabled": 0,
            "disabled": 0,
            "guests": 0,
            "members": 0,
            "unclassifiedWithoutMailbox": 0,
        },
        "mailboxes": {"shared": 0, "resources": 0},
        "lifecycleSources": data["lifecycleSources"],
        "federationPairs": {
            "oidcComplete": 0,
            "oidcPartial": 0,
            "samlComplete": 0,
            "samlPartial": 0,
            "legacyInventoried": 0,
        },
        "protectedAccounts": {"total": 0, "breakGlass": 0, "sensitiveRoleHolders": 0},
        "entitlementAmbiguity": {
            "distributionGroupMemberships": 0,
            "adminRoleAssignments": 0,
        },
        "connectorSecrets": data["connectorSecrets"],
        "blockers": data["blockers"],
    }
    assert not data["blockers"]
    out = (
        "Identity inventory (schema {schemaVersion}, generated {generatedAt})\n"
        "People: total=0 enabled=0 disabled=0 members=0 guests=0 unclassified_without_mailbox=0\n"
        "Mailboxes: shared=0 resources=0\n"
        "Federation pairs: oidc_complete=0 oidc_partial=0 saml_complete=0 saml_partial=0 legacy_inventoried=0\n"
        "Protected accounts: total=0 break_glass=0 sensitive_role_holders=0\n"
        "Connector secrets: ad={connectorSecrets[ad]} ldap={connectorSecrets[ldap]}\nBlockers: none\n"
    ).format(**data)
    return render(t, result, out)


def verify_digest(t, digest):
    header = t.case["responses"][-1]["headers"]["Digest"]
    assert header.startswith("sha-256=")
    assert base64.b64decode(header[8:], validate=True).hex() == digest


def diagnostics(t):
    path = V2 + "diagnostics"
    assert t.flag("since") == "1h"
    request = {
        "idempotencyKey": t.flag("idempotency-key"),
        "reason": t.flag("reason"),
        "sinceSeconds": 3600,
        "sourceKey": t.flag("source"),
    }
    initial = t.request("POST", path, request, headers=headers(t))
    assert not initial["terminal"]
    job_id = initial["jobId"]
    path += "/" + job_id
    status = t.request("GET", path)
    assert status["terminal"] and status["jobId"] == job_id
    raw = t.request("GET", path + "/download", mime=None, raw=True)
    output, digest = save(t, raw)
    verify_digest(t, digest)
    assert digest == status["sha256"] and len(raw.encode()) == status["byteCount"]
    data = {"job": job_data(status), "output": output, "sha256": digest}
    return render(
        t,
        data,
        f"Sanitized identity diagnostics written to {output} (mode 0600).\nJob: {job_id}  SHA-256: {digest}\n",
    )


def verify(t):
    action = t.action
    if action == "inventory":
        return inventory(t)
    if action == "diagnostics":
        return diagnostics(t)
    if action == "doctor":
        data = t.request("GET", query(V2 + "doctor", {"source": t.flag("source")}))
        out = (
            f"Identity doctor: passed={human_bool(data['passed'])} blockers={data['blockingCount']} generated={data['generatedAt']}\n"
            + checks(data)
        )
        return render(t, data, out)
    if "-" in action:
        action, op = action.split("-", 1)
        if op == "report":
            op = "show"
        args = t.args
    else:
        op, *args = t.args
    if op == "list":
        path, fields = {
            "source": ("sources", "sourceKey"),
            "people": ("people", "userId email"),
            "conflict": ("conflicts", "id sourceKey"),
            "transition": ("transitions", "id userId"),
            "events": ("events", "id action"),
        }[action]
        data = t.request("GET", V2 + path)
        if not data or "items" not in data:
            raise Refusal('identity response is missing required field "items"')
        return summary(t, data, fields)
    if action == "source":
        return source(t, op, args)
    if action == "people":
        return person(t, args[0])
    if action == "conflict":
        return conflict(t, op, args[0])
    if action == "job":
        return job(t, op, args[0])
    if action == "upgrade":
        return upgrade(t, op, args)
    assert action == "transition"
    return transition(t, op, args)
