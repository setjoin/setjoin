"""Synthetic offline cases for Exchange-first #1/#2 and the downstream gates."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

import support_questionnaire as questionnaire

SCRIPT = Path(__file__).with_name("support_questionnaire.py")
ISSUES = "https://github.com/setjoin/setjoin/issues/"
SOURCE = {"kind": "customer_admin", "reference": "E-7", "as_of": "2001-01-01"}

# Independent inventory for #2. Fictional numbers exercise formats only.
ANSWERS = {
    "exchange_release": "2019",
    "exchange_cu": "CU8",
    "exchange_build": "15.2.123.1",
    "exchange_topology": "on_premises",
    "exchange_auth": "negotiate",
    "windows_classic_outlook_build": "16.0.12345.67890",
    "windows_channel": "monthly_enterprise",
    "windows_license": "subscription",
    "windows_auth": "kerberos",
    "windows_original_profile_available": True,
    "windows_original_cache_available": False,
    "mac_classic_outlook_build": "16.11.12345678",
    "mac_channel": "current",
    "mac_license": "perpetual",
    "mac_auth": "oauth2",
    "mac_original_profile_available": False,
    "mac_original_cache_available": False,
    "ad_topology": "multiple_domains_one_forest",
    "ad_auth": "ldaps_bind",
    "ad_delegated_ou_count": 0,
    "ad_create_user_delegated": False,
    "ad_enable_user_delegated": False,
    "accepted_domain_count": 2,
    "tls_trust": "private_ca",
    "network_path": "both",
    "pilot_mailboxes": 1,
    "total_mailboxes": 8,
    "personal_mailboxes": 5,
    "shared_mailboxes": 2,
    "room_mailboxes": 1,
    "equipment_mailboxes": 0,
    "other_mailboxes": 0,
    "total_mailbox_bytes": 120000,
    "largest_mailbox_bytes": 35000,
    "largest_message_bytes": 2000,
    "largest_attachment_bytes": 1200,
    "peak_concurrent_sessions": 10,
    "maintenance_start": "2030-01-02T00:15:00+08:00",
    "maintenance_end": "2030-01-01T17:30:00Z",
    "recovery_time_minutes": 45,
    "recovery_point_minutes": 0,
    "uses_external_mail_queue": True,
    "uses_server_rules": True,
    "uses_client_rules": False,
    "uses_shared_mailboxes": True,
    "uses_delegation": True,
    "uses_send_as": True,
    "uses_send_on_behalf": False,
    "uses_shared_calendars": True,
    "uses_resource_booking": True,
    "uses_archives": False,
    "uses_public_folders": False,
    "uses_retention_or_hold": True,
    "uses_encrypted_messages": True,
    "uses_recall": False,
    "uses_coexistence": False,
    "uses_other_integrations": False,
}


def answered():
    form = questionnaire.template()
    for key, value in ANSWERS.items():
        form["facts"][key].update(status="confirmed", value=value, source=SOURCE.copy())
    return form


def encode(obj):
    return json.dumps(obj).encode("utf-8")


def cli(*args, data=b""):
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), *args],
        input=data,
        capture_output=True,
        check=False,
    )


class QuestionnaireTest(unittest.TestCase):
    def test_template_has_no_customer_facts_and_links_every_unknown(self):
        first = cli("template")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, cli("template").stdout)
        facts = json.loads(first.stdout)["facts"]
        self.assertEqual(facts.keys(), ANSWERS.keys())
        report = cli("check", data=first.stdout)
        self.assertEqual(report.returncode, 2, report.stderr)
        summary = json.loads(report.stdout)
        self.assertEqual(summary["status"], "needs_info")
        self.assertEqual(summary["confirmed_fields"], 0)
        self.assertEqual(summary["unknown"].keys(), ANSWERS.keys())
        for key, row in facts.items():
            self.assertEqual(row["status"], "unknown")
            self.assertIsNone(row["value"])
            self.assertEqual(row["source"]["kind"], "not_supplied")
            self.assertTrue(summary["unknown"][key])
        for key, gate in [
            ("windows_auth", 11),
            ("mac_auth", 14),
            ("ad_enable_user_delegated", 17),
            ("recovery_point_minutes", 20),
        ]:
            self.assertEqual(summary["unknown"][key], [ISSUES + str(gate)])
        self.assertIn(ISSUES + "16", summary["unknown"]["ad_topology"])
        self.assertIn(ISSUES + "19", summary["unknown"]["total_mailbox_bytes"])
        self.assertIn(ISSUES + "20", summary["unknown"]["maintenance_start"])

    def test_typed_answers_remain_unverified_and_bound_to_exact_input(self):
        data = encode(answered())
        digest = hashlib.sha256(data).hexdigest()
        review = cli("check", data=data)
        self.assertEqual(review.returncode, 0, review.stderr)
        self.assertEqual(
            json.loads(review.stdout),
            {
                "status": "review_only",
                "input_sha256": digest,
                "confirmed_fields": len(ANSWERS),
                "unknown": {},
                "not_applicable": {},
                "customer_evidence_verified": False,
                "gate_decision": "none",
            },
        )
        self.assertEqual(review.stdout, cli("check", digest, data=data).stdout)
        stale = cli("check", digest, data=data + b"\n")
        self.assertEqual(stale.returncode, 3)
        self.assertEqual(json.loads(stale.stdout), {"status": "STALE"})

    def test_no_cross_client_inference_or_implicit_zero(self):
        form = answered()
        facts = form["facts"]
        for key in ["mac_classic_outlook_build", "room_mailboxes"]:
            facts[key].update(status="unknown", value=None)
        facts["mac_channel"].update(
            status="not_applicable", value=None, reason="outside_pilot"
        )
        code, report = questionnaire.check(encode(form))
        self.assertEqual(code, 2)
        self.assertEqual(
            report["unknown"],
            {
                "mac_classic_outlook_build": [ISSUES + "14"],
                "room_mailboxes": [ISSUES + "19", ISSUES + "20"],
            },
        )
        self.assertEqual(report["not_applicable"], {"mac_channel": [ISSUES + "14"]})
        facts["personal_mailboxes"]["value"] = 7
        self.assert_invalid(form, "total_mailboxes.composition")

    def assert_invalid(self, form, issue):
        code, report = questionnaire.check(encode(form))
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "invalid")
        self.assertIn(issue, report["issues"])
        self.assertNotIn("CANARY", json.dumps(report))

    def test_provenance_required_for_both_confirmed_and_not_applicable(self):
        form = answered()
        row = form["facts"]["windows_channel"]
        missing = questionnaire.template()["facts"]["windows_channel"]["source"]
        for source in [
            None,
            missing,
            {**SOURCE, "kind": "historical"},
            {**SOURCE, "reference": "CANARY"},
            {**SOURCE, "as_of": "9999-12-31"},
            {**SOURCE, "as_of": "2001-02-29"},
            {**SOURCE, "contact": "CANARY"},
        ]:
            with self.subTest(source=source):
                row["source"] = source
                self.assert_invalid(form, "windows_channel.source")
        row.update(status="not_applicable", value=None, source=missing)
        self.assert_invalid(form, "windows_channel.source")
        row["source"] = SOURCE
        self.assert_invalid(form, "windows_channel.reason")
        row.update(reason="not_used", value="current")
        self.assert_invalid(form, "windows_channel.value")
        row.update(status="unknown", reason=None)
        self.assert_invalid(form, "windows_channel.value")

    def test_closed_inputs_and_consistency(self):
        for key, value in [
            ("exchange_cu", "2019"),
            ("exchange_build", "15.2"),
            ("windows_classic_outlook_build", "latest"),
            ("mac_classic_outlook_build", "16.12"),
            ("windows_channel", "unknown"),
            ("mac_auth", "CANARY"),
            ("ad_topology", ["CANARY"]),
            ("uses_server_rules", 0),
            ("peak_concurrent_sessions", True),
            ("personal_mailboxes", 1.5),
            ("total_mailbox_bytes", -1),
            ("largest_attachment_bytes", 2**53),
            ("maintenance_start", "2030-01-02T00:15:00"),
            ("maintenance_start", "2030-02-29T00:15:00Z"),
            ("maintenance_end", "2030-01-02T00:15:00+08:60"),
            ("maintenance_end", "2030-01-02T00:15:00-00:00"),
        ]:
            with self.subTest(key=key, value=value):
                form = answered()
                form["facts"][key]["value"] = value
                self.assert_invalid(form, f"{key}.value")
        for key, value, issue in [
            ("total_mailboxes", 9, "total_mailboxes.composition"),
            ("pilot_mailboxes", 9, "pilot_mailboxes.total"),
            ("largest_mailbox_bytes", 120001, "total_mailbox_bytes.capacity"),
            ("largest_mailbox_bytes", 14999, "total_mailbox_bytes.capacity"),
            ("maintenance_end", "2030-01-01T16:15:00Z", "maintenance_end.order"),
            ("maintenance_end", "2030-01-01T16:14:59Z", "maintenance_end.order"),
        ]:
            with self.subTest(key=key, value=value):
                form = answered()
                form["facts"][key]["value"] = value
                self.assert_invalid(form, issue)

    def test_reject_omissions_forged_gates_and_ambiguous_json_without_echo(self):
        form = answered()
        form["facts"].pop("equipment_mailboxes")
        self.assert_invalid(form, "schema_or_inventory")
        form = answered()
        form["facts"]["mac_auth"]["affects"] = ["#11"]
        self.assert_invalid(form, "mac_auth.affects")
        form = answered()
        form["facts"]["mac_auth"]["format"].append("CANARY")
        self.assert_invalid(form, "mac_auth.format")
        for patch, issue in [
            ({"status": "passed"}, "status"),
            ({"reason": "not_used"}, "reason"),
            ({"CANARY": "CANARY"}, "fields"),
        ]:
            form = answered()
            form["facts"]["exchange_auth"].update(patch)
            self.assert_invalid(form, "exchange_auth." + issue)
        data = encode(answered())
        for raw in [
            b"\xff",
            b"[]",
            data + b"{}",
            b'{"fa\\u0063ts":"CANARY",' + data[1:],
            data.replace(b'"kerberos"', b'"CANARY"'),
            data.ljust(128 * 1024 + 1, b" "),
        ]:
            code, report = questionnaire.check(raw)
            self.assertEqual(code, 1)
            self.assertNotIn(b"CANARY", encode(report))
        self.assertEqual(questionnaire.check(data.ljust(128 * 1024, b" "))[0], 0)
        failure = cli("check", data=b'{"credential":"CANARY"}')
        self.assertEqual(failure.returncode, 1)
        self.assertNotIn(b"CANARY", failure.stdout + failure.stderr)
        bad_option = cli("check", "CANARY")
        self.assertEqual(bad_option.returncode, 1)
        self.assertNotIn(b"CANARY", bad_option.stdout + bad_option.stderr)


if __name__ == "__main__":
    unittest.main()
