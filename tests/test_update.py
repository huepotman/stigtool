"""check_update.py: an install made with an older version is only read, and differences are reported."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "src"), str(ROOT / "tests")]

import assess
import check_update
import rules as engine
import store
from make_checklists import CKLB, NDM_CONTROLS

NDM = "Cisco_IOS_XE_Switch_NDM_STIG"


class CheckUpdate(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="stigtool-update-"))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        store.use_root(self.folder)
        store.import_template(CKLB)
        vuln = NDM_CONTROLS[0]["vuln"]
        text = "hostname LAB-1\nntp server 192.0.2.1\nend"
        store.save_rule({"id": "R-1", "stig_id": NDM, "vuln_id": vuln, "name": "ntp", "state": "active", "version": 1,
                         "is_default": True, "commands": ["show running-config"],
                         "check_hash": store.control_index()[NDM]["controls"][vuln]["check_hash"],
                         "pass_logic": {"mode": "ALL", "conditions": [{
                             **engine.NEW_CONDITION, "command": "show running-config", "check": "has",
                             "how": "starts with", "text": "ntp server"}]},
                         "tests": [{"name": "good", "expected": "not_a_finding",
                                    "outputs": {"show running-config": text}}]}, check=False)
        store.save_group({"id": "LAB", "patterns": ["LAB-*"], "stigs": [NDM], "rule_choices": {}})
        out = self.folder / "out.txt"
        out.write_text(f"\nLAB-1 (192.0.2.1):\n\n! CMD: show running-config\n{text}\n{'_' * 76}\n", encoding="utf-8")
        run = assess.import_solarwinds(out, store.load_groups(), store.load_rules())
        assess.evaluate_run(run, store.load_groups(), store.load_rules(), store.control_index())
        self.key = assess.key_of(NDM, vuln)
        self.run_file = store.run_path(run["id"])
        run["results"]["LAB"]["controls"][self.key]["reviewer_comment"] = "known"
        store.save_run(run)

    def check(self):
        before = {f: f.read_bytes() for f in (self.folder / "data").rglob("*") if f.is_file()}
        with mock.patch.object(check_update, "ROOT", self.folder), mock.patch("builtins.print"):
            text = check_update.main([str(self.folder)])
        self.assertEqual({f: f.read_bytes() for f in (self.folder / "data").rglob("*") if f.is_file()}, before)
        store.use_root(self.folder)
        return text

    def test_nothing_changed(self):
        text = self.check()
        self.assertIn("NOTHING TO LOOK AT", text)
        self.assertIn("1 of 1 give the expected result", text)
        self.assertIn("1 review comments, 0 lost", text)

    def test_differences_are_named(self):
        run = store.load_run(self.run_file)
        run["results"]["LAB"]["controls"][self.key]["recommended"] = "open"
        store.save_run(run)
        store.modify_rule("R-1", lambda r: r["tests"][0].update(expected="open"))
        text = self.check()
        self.assertIn("was Open, now Not a Finding", text)
        self.assertIn("Saved test 'good'", text)

    def test_one_device_of_several_differs(self):
        run = store.load_run(self.run_file)
        run["results"]["LAB"]["controls"][self.key]["per_device"]["LAB-1"]["status"] = "open"
        store.save_run(run)
        text = self.check()
        self.assertIn("LAB-1 was Open, now Not a Finding", text)
        self.assertNotIn("NOTHING TO LOOK AT", text)

    def test_results_that_are_gone(self):
        store.group_path("LAB").unlink()
        self.assertIn("of group LAB", self.check())

    def test_damaged_decisions_and_run(self):
        store.decisions_path(self.run_file.stem).parent.mkdir(exist_ok=True)
        store.decisions_path(self.run_file.stem).write_text('{"run', encoding="utf-8")
        self.assertIn("decisions of the newest run cannot be read", self.check())
        self.run_file.write_text('{"id', encoding="utf-8")
        self.assertIn("The newest run cannot be read", self.check())

    def test_wrong_folder(self):
        with self.assertRaises(SystemExit):
            check_update.find_data(self.folder / "nowhere")

    def test_a_new_version_without_data_asks_for_the_folder(self):
        new = self.folder / "new version"
        for name in ("src", "rules"):  # as it is unpacked: shipped rules, no data
            (new / name).mkdir(parents=True)
        said = []
        with mock.patch.object(check_update, "ROOT", new), \
                mock.patch("builtins.print", lambda *a: said.append(str(a[0]))), \
                mock.patch.object(check_update, "ask_folder", return_value=str(self.folder)) as ask:
            self.assertEqual(check_update.start([]), 0)
            self.assertIn("NOTHING TO LOOK AT", said[-1])
            ask.return_value = ""
            self.assertEqual(check_update.start([]), 1)
            self.assertIn("nothing was checked", said[-1])
            ask.return_value = str(new)
            self.assertEqual(check_update.start([]), 1)
            self.assertIn("No 'data' folder", said[-1])
            ask.reset_mock()
            self.assertEqual(check_update.start([str(self.folder)]), 0)
            ask.assert_not_called()
        store.use_root(self.folder)


if __name__ == "__main__":
    unittest.main()
