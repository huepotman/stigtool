"""Decisions saved by older versions or brought over unconfirmed, UTF-16 output, and what check_update.py leaves behind."""
import copy
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "src"), str(ROOT / "tests")]

import assess
import check_update
import collect
import rules as engine
import store
from make_checklists import CKLB, NDM_CONTROLS

NDM = "Cisco_IOS_XE_Switch_NDM_STIG"
RUN = "show running-config"
KEY = f"{NDM}|{NDM_CONTROLS[0]['vuln']}"


class OldDecisions(unittest.TestCase):
    def setUp(self):
        self.tmp, old = Path(tempfile.mkdtemp()), store.paths
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(setattr, store, "paths", old)
        store.use_root(self.tmp)
        store.import_template(CKLB)
        control = store.control_index()[NDM]["controls"][NDM_CONTROLS[0]["vuln"]]
        store.save_rule({"id": "R-1", "stig_id": NDM, "vuln_id": control["vuln_id"], "state": "active", "version": 1,
                         "commands": [RUN], "check_hash": control["check_hash"], "pass_logic": {"mode": "ALL", "conditions": [
                             {**engine.NEW_CONDITION, "command": RUN, "text": "ntp server"}]}})
        store.save_group({"id": "LAB", "patterns": ["SW*"], "stigs": [NDM], "rule_choices": {}})

    def output(self, **ntp):
        line = "_" * 60 + "\n"
        return "".join(f"{line}{h} (192.0.2.1):\n! end_marker: yes\n! CMD: {RUN}\nhostname {h}\n"
                       + ("ntp server 192.0.2.5\n" if ok else "") + f"end\n{collect.END_MARKER}\n{line}"
                       for h, ok in ntp.items())

    def run_of(self, encoding="utf-8", **ntp):
        path = self.tmp / "out.txt"
        path.write_bytes(self.output(**ntp).replace("\n", "\r\n").encode(encoding))
        return assess.import_solarwinds(path, store.load_groups(), store.load_rules())

    def evaluate(self, run):
        assess.evaluate_run(run, store.load_groups(), store.load_rules(), store.control_index())
        return run["results"]["LAB"]["controls"][KEY]

    def test_a_decision_of_the_first_version_is_asked_again_when_another_device_fails(self):
        run = self.run_of(SW1=True, SW2=False)
        self.evaluate(run).update(reviewer_comment="SW2 is being replaced", reviewer_changed=False)  # all it saved
        self.assertEqual(assess.review_reasons(self.evaluate(run)), [])
        assess.add_to_run(run, self.run_of(SW1=False))
        c = self.evaluate(run)
        self.assertEqual((c["final"], c["reviewer_comment"]), ("open", "SW2 is being replaced"))
        self.assertTrue(assess.review_reasons(c) and assess.needs_decision(c))
        folder, _, _ = assess.write_package(run, "LAB", "J", store.load_groups(), store.load_rules(), "cklb")
        self.assertIn("V-220518", (folder / "exceptions_and_review_required.txt").read_text().split("CONFIRM AGAIN")[0])

    def test_a_comment_overtaken_by_a_retry_is_brought_over_with_the_result_it_was_written_for(self):
        run = self.run_of(SW1=False)
        c = self.evaluate(run)
        c.update(assess.decision(c, "open", "Not fixed yet, ticket 7"), decided_by="ann")
        assess.add_to_run(run, self.run_of(SW1=True))
        self.assertEqual(assess.comment_misfit(self.evaluate(run)), "open")
        for _ in range(2):  # brought over twice
            new = self.run_of(SW1=True)
            self.evaluate(new)
            assess.carry_decisions(run, new)
            run = new
        c = run["results"]["LAB"]["controls"][KEY]
        self.assertEqual((c["final"], assess.comment_misfit(c)), ("not_a_finding", "open"))
        self.assertIn("where the result was Open (by ann)", assess.review_reasons(c)[0])
        self.assertIn("found Open then and finds Not a Finding now", assess.review_reasons(c)[0])

    def test_a_new_check_text_is_said_for_a_comment_brought_over(self):
        run = self.run_of(SW1=False)
        c = self.evaluate(run)
        c.update(assess.decision(c, "open", "ticket 7"))
        new = copy.deepcopy(run)
        new["results"]["LAB"]["controls"][KEY]["check_hash"] = "another text"
        assess.carry_decisions(run, new)
        self.assertIn("DISA changed the check text", assess.review_reasons(new["results"]["LAB"]["controls"][KEY])[0])

    def test_utf16_output(self):
        want = self.run_of(SW1=True, SW2=True)["devices"]
        for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
            got = self.run_of(encoding, SW1=True, SW2=True)["devices"]
            self.assertEqual([(d["host"], d["outputs"]) for d in got], [(d["host"], d["outputs"]) for d in want], encoding)

    def test_secrets_in_a_comment_are_masked_in_every_file(self):
        run = self.run_of(SW1=False)
        c = self.evaluate(run)
        c.update(assess.decision(c, "open", "username a secret 9 $9$HUSH"))
        folder, _, _ = assess.write_package(run, "LAB", "J", store.load_groups(), store.load_rules(), "cklb")
        self.assertEqual([f.name for f in folder.rglob("*") if f.is_file() and "HUSH" in f.read_text(encoding="utf-8")], [])

    def test_check_update_leaves_no_copy_behind(self):
        real, temp = os.unlink, self.tmp / "temp"
        temp.mkdir()

        def windows(path, *args, dir_fd=None, **kw):  # refuses to delete a read-only file, as every blank checklist is
            if not os.stat(path, dir_fd=dir_fd).st_mode & stat.S_IWRITE:
                raise PermissionError(13, "Access is denied", str(path))
            return real(path, *args, dir_fd=dir_fd, **kw)
        with mock.patch("os.unlink", windows), mock.patch.object(tempfile, "tempdir", str(temp)), \
                mock.patch.object(check_update, "ROOT", self.tmp), mock.patch("builtins.print"):
            check_update.main([str(self.tmp)])
        self.assertEqual(list(temp.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
