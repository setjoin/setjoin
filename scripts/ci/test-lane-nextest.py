#!/usr/bin/env python3
"""Run in the roots lane image, with the job's disposable template and pinned nextest."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import tomllib

CI = Path(__file__).resolve().parent
ROOT = CI.parents[1]

# Keep the expected identities independent of the profile. Each row pairs
# database cases with an in-memory control from the same Rust module.
WRAPPER_CASES = (
    (
        "setjoin-conformance",
        "harness::tests",
        (
            "notify_listener_observes_only_new_commits",
            "notify_listener_rejects_denied_observer",
            "notify_listener_accepts_unfiltered_fixture_when_worker_absent",
        ),
        "exclusive_lock_key_is_deterministic_ascii_setjoint",
    ),
    (
        "setjoin-identity",
        "self_service::tests",
        ("typed_result_rows_reject_partial_results",),
        "smime_cert_key_pair_matching_accepts_pair_and_rejects_mismatch",
    ),
    (
        "setjoin-admin-adapters",
        "sidecar_admin::tests",
        ("http_catalog_and_changes_require_live_domain_authority",),
        "revision_cannot_wrap",
    ),
    (
        "setjoin-http-adapters",
        "pdfset_sidecar::tests",
        ("staging_requires_a_bound_full_rewrite",),
        "closed_command_schema_and_tile_limits",
    ),
    (
        "setjoin-ldap",
        "ldap_abp_gal_filter_guard::tests",
        ("authenticated_search_checks_assignment_before_filter_and_projects_matches",),
        "invalid_ids_or_colliding_lists_cannot_be_pinned",
    ),
    (
        "setjoin-calendar",
        "sql::tests",
        (
            "carddav_locks_only_the_owned_book_and_resource",
            "carddav_search_binds_the_actor_even_for_home_queries",
            "dav_locks_and_verifies_only_the_owned_master",
            "dav_range_matches_effective_occurrences",
        ),
        "dav_events_is_admitted_by_the_user_read_pipeline",
    ),
    (
        "setjoin-smtp",
        "delivery::tests",
        ("routing_rechecks_each_address_and_expands_the_whole_envelope",),
        "vacation_uses_all_unfolded_top_level_fields_only",
    ),
    (
        "setjoin-smtp",
        "submission::tests",
        ("full_access_never_supplies_smtp_send_as",),
        "only_one_replay_after_confirmed_rollback_and_never_for_a_head_conflict",
    ),
    (
        "setjoin-smtp",
        "submission::submission_wire_tests",
        ("submission_message_id_binds_wire_blob_queue_and_all_mailbox_copies",),
        "duplicate_message_ids_and_orphan_folds_are_not_repaired",
    ),
    (
        "setjoin-smtp",
        "tests",
        ("mixed_case_rcpt_matches_delivery_without_rewriting_or_relay",),
        "production_flags_enable_rules_and_vacation_without_any_client",
    ),
    (
        "setjoin-worker-adapters",
        "drive_workers::tests",
        ("queued_zero_ref_chunk_survives_live_upload_proofs",),
        "preview_cmd_and_pdf_lookup_cover_success_and_failures",
    ),
    (
        "setjoind",
        "exchange_backend::tests",
        (
            "streaming_live_check_fences_expired_and_replaced_connections_before_delivery",
            "streaming_live_check_preserves_detached_missed_frames_and_replay",
            "streaming_request_opens_and_rechecks_both_inbox_leases",
        ),
        "subscription_acknowledgements_are_operation_specific",
    ),
)


class NativeLane(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for key in (
            "LANE_ADMIN_DSN",
            "LANE_TEMPLATE_DB",
            "LANE_BASE_DB",
            "LANE_DB_PREFIX",
        ):
            self.assertTrue(os.environ.get(key), f"{key} is required")
        self.assertIn("_e2e_", os.environ["LANE_DB_PREFIX"])
        self.env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(
                ("NEXTEST_", "SERVER_RUST_", "LANE_DB_POOL", "LANE_SHARD_")
            )
        }
        # The nested invocation is a workspace shard, even in the roots job.
        self.env.pop("LANE_JOB_TAG", None)
        self.env.update(CARGO_TARGET_DIR=str(self.root / "target"))

    def test_db_wrapper_preserves_child_status_and_cleans_failed_clones(self):
        profiles = self.root / "profiles"
        profiles.mkdir()
        db_name = self.root / "used-db"
        self.env.update(
            NEXTEST_RUN_ID=str(uuid.uuid4()),
            NEXTEST_BINARY_ID="smoke::wire",
            NEXTEST_TEST_NAME="probe",
            DB_NAME_FILE=str(db_name),
        )
        child = r"""
          set -eu
          test "$LANE_TEST_DB" != "$LANE_BASE_DB"
          test "$PGDATABASE" = "$LANE_TEST_DB"
          for dsn in "$DB_DSN" "$TEST_DB_DSN" "$DB_DIRECT_DSN" "$DB_WORKER_DSN" "$DB_APP_DSN"; do
            [[ "$dsn" == *"/$LANE_TEST_DB" || "$dsn" == *"/$LANE_TEST_DB?"* ]]
          done
          test "$(psql "$DB_DSN" -XwAtc 'select current_database()')" = "$LANE_TEST_DB"
          echo "$LANE_TEST_DB" >"$DB_NAME_FILE"
          exit "$CHILD_RC"
        """
        for coverage, code in ((False, 0), (False, 27), (True, 27), (True, 0)):
            with self.subTest(coverage=coverage, code=code):
                self.env.update(CHILD_RC=str(code))
                if coverage:
                    self.env.update(LANE_SHARD_COVERAGE_PROF_DIR=str(profiles))
                db_name.unlink(missing_ok=True)
                result = subprocess.run(
                    ["bash", CI.parent / "nextest-db-wrapper.sh", "bash", "-c", child],
                    env=self.env,
                    cwd=self.root,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    result.returncode, 98 if coverage and not code else code
                )
                name = db_name.read_text().strip()
                self.assertRegex(name, r"^[a-z0-9_]+$")
                count = subprocess.check_output(
                    [
                        "bash",
                        "-c",
                        'psql "$LANE_ADMIN_DSN" -XwAtc "$1"',
                        "psql",
                        f"SELECT count(*) FROM pg_database WHERE datname='{name}'",
                    ],
                    text=True,
                    env=self.env,
                    stderr=subprocess.PIPE,
                )
                self.assertEqual(count.strip(), "0")
        del self.env["NEXTEST_RUN_ID"]
        result = subprocess.run(
            ["bash", CI.parent / "nextest-db-wrapper.sh", "true"],
            env=self.env,
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("NEXTEST_RUN_ID", result.stderr)

    def run_command(self, *args, error=None):
        result = subprocess.run(
            args,
            env=self.env,
            cwd=self.root / "server",
            capture_output=True,
            text=True,
            check=False,
        )
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stdout + result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def test_real_archive_has_two_nonempty_shards_and_missing_case_is_red(self):
        server = self.root / "server"
        crate = server / "crates/smoke"
        for directory in (server / ".config", crate / "src", crate / "tests"):
            directory.mkdir(parents=True)
        (self.root / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
        shutil.copyfile(
            ROOT / "server/.config/nextest.toml", server / ".config/nextest.toml"
        )
        # nextest resolves each exact binary ID in the real wrapper configuration.
        config = (server / ".config/nextest.toml").read_text()
        filters = {
            script["run-wrapper"]: "".join(script["filter"].split())
            for script in tomllib.loads(config)["profile"]["lane"]["scripts"]
        }
        self.assertEqual(filters["lane-cov"], f"not({filters['lane-db']})")
        packages = set(re.findall(r"binary_id\(=([\w-]+)\)", config))
        for package in packages | {row[0] for row in WRAPPER_CASES}:
            extra = server / "crates" / package
            (extra / "src").mkdir(parents=True)
            (extra / "src/lib.rs").touch()
            (extra / "Cargo.toml").write_text(
                f'[package]\nname="{package}"\nversion="0.0.0"\nedition="2021"\n'
            )
        for package, module, db_cases, pure in WRAPPER_CASES:
            # Sibling modules can share a parent, as in SMTP submission.
            source = server / "crates" / package / "src/lib.rs"
            for part in module.split("::"):
                child = source.parent / part / "mod.rs"
                if not child.parent.exists():
                    child.parent.mkdir()
                    with source.open("a") as parent:
                        parent.write(f"mod {part};\n")
                source = child
            source.write_text(
                "".join(
                    f"#[test] fn {name}() {{"
                    'assert_ne!(std::env::var("LANE_TEST_DB").unwrap(), '
                    'std::env::var("LANE_BASE_DB").unwrap()); }\n'
                    for name in db_cases
                )
                + f"#[test] fn {pure}() {{"
                + 'assert!(std::env::var_os("LANE_TEST_DB").is_none()); }\n'
            )
        (server / "Cargo.toml").write_text(
            '[workspace]\nresolver="2"\nmembers=["crates/*"]\n'
        )
        (crate / "Cargo.toml").write_text(
            '[package]\nname="lane-smoke"\nversion="0.0.0"\nedition="2021"\n'
        )
        (crate / "src/lib.rs").write_text(
            "pub fn square(n: i32) -> i32 { n * n }\n"
            '#[test] fn positive() { assert!(std::env::var_os("LANE_TEST_DB").is_none()); }\n'
            "#[test] fn negative() { assert_eq!(square(-3), 9); }\n"
        )
        (crate / "src/main.rs").write_text(
            "fn main() { assert_eq!(lane_smoke::square(3), 9); }\n"
        )
        (crate / "tests/wire.rs").write_text(
            '#[test] fn positive() { assert!(std::env::var_os("LANE_TEST_DB").is_some()); }\n'
            "mod nested { #[test] fn negative() { assert!(std::process::Command::new("
            'env!("CARGO_BIN_EXE_lane-smoke")).status().unwrap().success()); } }\n'
        )
        self.env.update(
            RUSTFLAGS="-C instrument-coverage",
            LLVM_PROFILE_FILE="/dev/null",
            SERVER_RUST_NEXTEST="1",
            SERVER_RUST_STAGES="workspace",
            LANE_JOBS="2",
            REQUIRE_DB="1",
        )
        self.run_command("cargo", "generate-lockfile", "--offline")
        common = crate / "tests/common"
        common.mkdir()
        (common / "mod.rs").write_text(
            'pub const PEER: &[&str] = &["docker", "run", "--name", "setjoin-fixed-peer"];\n'
        )
        with (crate / "tests/wire.rs").open("a") as wire:
            wire.write("pub mod common;\n")
        groups = self.run_command(
            sys.executable,
            CI / "server-rust-lane-groups.py",
            "--root",
            server,
            "--list",
        )
        self.assertIn("lane-smoke::wire docker-name:setjoin-fixed", groups)
        archive = self.root / "lane-tests.tar.zst"
        listing = self.root / "lane-list.json"
        self.run_command(
            "cargo",
            "nextest",
            "archive",
            "--workspace",
            "--locked",
            "--archive-file",
            archive,
        )
        listing.write_text(
            self.run_command(
                "cargo",
                "nextest",
                "list",
                "--workspace",
                "--locked",
                "--message-format",
                "json",
            )
        )
        binaries = self.root / "binaries.json"
        binaries.write_text(
            self.run_command(sys.executable, CI / "lane-binaries.py", listing)
        )
        seen = []
        for k in (1, 2):
            shard = f"{k}/2"
            folder = self.root / f"shard-{k}"
            self.run_command(
                sys.executable,
                CI / "lane-shard-plan.py",
                "--lane-list",
                listing,
                "--shard",
                shard,
                "--out-dir",
                folder,
            )
            config = folder / "shard-filter.toml"
            profiles = folder / "profiles"
            self.env.update(
                SERVER_RUST_NEXTEST_ARCHIVE=str(archive),
                SERVER_RUST_NEXTEST_EXTRACT_TO=str(self.root),
                SERVER_RUST_NEXTEST_FILTER_FILE=str(config),
                LANE_ARTIFACT_DIR=str(folder),
                LANE_LIST=str(listing),
                LANE_SHARD=shard,
                LANE_SHARD_COVERAGE_PROF_DIR=str(profiles),
            )
            log = folder / "lane.log"
            output = self.run_command(
                "bash", self.root / "scripts/guards/check-server-rust.sh"
            )
            log.write_text(output)
            report = folder / "junit.xml"
            root = ET.parse(report).getroot()
            assigned = [
                (case.get("classname"), case.get("name"))
                for case in root.iter("testcase")
            ]
            seen.extend(assigned)
            coverage = folder / "rust-coverage.json"
            self.run_command(
                sys.executable,
                CI / "export-rust-shard-coverage.py",
                "--lane-list",
                listing,
                "--shard",
                shard,
                "--binaries",
                binaries,
                "--extract-root",
                self.root,
                "--prof-dir",
                profiles,
                "--clean",
                "--output",
                coverage,
            )
            if ("lane-smoke::wire", "nested::negative") in assigned:
                # Only the launched executable runs main. Its parent can still
                # report a passing test and a valid profile if child data is lost.
                child = [
                    file["summary"]["lines"]["covered"]
                    for unit in json.loads(coverage.read_text())["data"]
                    for file in unit["files"]
                    if Path(file["filename"]) == crate / "src/main.rs"
                ]
                self.assertTrue(any(child), "missing executed child coverage")
            # Remove one result and repair the XML totals, keeping a well-formed
            # passing report. Membership alone must turn the verifier red.
            suite = root.find("testsuite")
            suite.remove(suite.find("testcase"))
            if len(suite):
                suite.set("tests", str(len(suite)))
            else:
                root.remove(suite)
            root.set("tests", str(len(assigned) - 1))
            ET.ElementTree(root).write(report)
            self.run_command(
                sys.executable,
                CI / "lane_evidence.py",
                "--list",
                listing,
                "--shard",
                shard,
                "--filter",
                config,
                "--junit",
                report,
                "--log",
                log,
                error="missing test(s)",
            )
        self.assertCountEqual(
            seen,
            [
                ("lane-smoke", "positive"),
                ("lane-smoke", "negative"),
                ("lane-smoke::wire", "positive"),
                ("lane-smoke::wire", "nested::negative"),
                *[
                    (package, f"{module}::{name}")
                    for package, module, db_cases, pure in WRAPPER_CASES
                    for name in (*db_cases, pure)
                ],
            ],
        )

        # The PR selection is independently listed with its Cargo targets and -E.
        # A stale XML left in the build directory cannot stand in for a new run.
        self.env = {
            key: value
            for key, value in self.env.items()
            if not key.startswith(("SERVER_RUST_NEXTEST_", "LANE_SHARD"))
        }
        self.env.update(
            SERVER_RUST_NEXTEST_SELECT="-p lane-smoke --test wire",
            SERVER_RUST_NEXTEST_FILTER="test(=positive)",
        )
        target = self.root / "target/nextest/lane/junit.xml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("<stale/>")
        with (crate / "tests/wire.rs").open("a") as wire:
            wire.write("#[test] #[ignore] fn unavailable() {}\n")
        guard = self.root / "scripts/guards/check-server-rust.sh"
        self.run_command("bash", guard)
        self.assertEqual(ET.parse(report).getroot().get("tests"), "1")
        self.env["SERVER_RUST_NEXTEST_FILTER"] = "test(=unavailable) | test(=positive)"
        self.run_command("bash", guard, error="ignored")
        self.env["SERVER_RUST_NEXTEST_FILTER"] = "test(=missing)"
        self.run_command("bash", guard, error="zero runnable")


if __name__ == "__main__":
    unittest.main()
