"""The boot lane builds each Cargo test once and filters by the full module name."""

from pathlib import Path
import runpy
import tempfile
import unittest

lane = runpy.run_path(str(Path(__file__).with_name("process-lane.py")))
resolve = lane["resolve_targets"]
select = lane["select_cases"]


class ProcessLane(unittest.TestCase):
    def test_standalone_and_grouped_labels(self):
        with tempfile.TemporaryDirectory() as temp:
            suite = Path(temp) / "suite_misc.rs"
            suite.write_text("mod ad_startup;\npub mod startup;\n")
            targets = {"suite_misc": suite, "meet_dispatch": Path(temp) / "meet_dispatch.rs"}
            self.assertEqual(
                resolve(["startup", "ad_startup", "meet_dispatch"], targets),
                {"startup": "suite_misc", "ad_startup": "suite_misc", "meet_dispatch": "meet_dispatch"},
            )
            for invalid in [[], ["missing"], ["ad_startup", "ad_startup"]]:
                with self.assertRaises(ValueError):
                    resolve(invalid, targets)
            with self.assertRaises(ValueError):
                resolve(["startup"], {**targets, "suite_other": suite})

    def test_module_selection_is_exact_and_nonempty(self):
        all_cases = ["ad_startup::bind", "startup::bind", "startup::errors::close", "startup_delay"]
        self.assertEqual(select("startup", "suite_misc", all_cases), all_cases[1:3])
        self.assertEqual(select("standalone", "standalone", all_cases), all_cases)
        for names in [[], all_cases[:1], all_cases * 2]:
            with self.assertRaises(ValueError):
                select("startup", "suite_misc", names)


if __name__ == "__main__":
    unittest.main()
