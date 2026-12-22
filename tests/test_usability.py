"""What keeps a hurried or new user from going wrong: warnings, defaults, and what a wrong step says."""
import unittest
from unittest import mock

import test_gui as G
from test_gui import NDM, NDM_CONTROLS, RTR, RTR_CONTROLS, GuiCase, condition, output

import assess
import collect
import gui
import harden
import store
from tkinter import filedialog, messagebox

engine = gui.engine


class Review(GuiCase):
    def setUp(self):
        super().setUp()
        self.start()
        self.feed(output(["LAB-1", "LAB-2"]))
        self.tab = self.app.assess
        self.open_key = assess.key_of(NDM, NDM_CONTROLS[1]["vuln"])
        self.open_key2 = assess.key_of(RTR, RTR_CONTROLS[0]["vuln"])
        self.boxes = []

        def ask(title, text, **kw):
            self.boxes.append((title, text, kw.get("default")))
            return self.answers.get(title, True)
        self.patch(gui.messagebox, "askyesno", ask)

    def controls(self):
        return self.app.run["results"]["LAB"]["controls"]

    def select(self, *keys):
        self.tab.res_tree.selection_set(keys)
        self.app.update()

    def decide(self, key, text="agreed"):
        self.select(key)
        gui.text_set(self.tab.comment, text)
        self.tab.apply()

    def test_undecided_results_stop_the_signature(self):
        self.tab.reviewer.set("Test Reviewer")
        self.answers["Not finished"] = False
        self.tab.write(False)
        title, text, default = self.boxes[-1]
        self.assertEqual((title, default), ("Not finished", "no"))
        self.assertTrue(text.startswith("STOP: 2 result(s) still need a decision"), text)
        self.assertNotIn("By continuing", text)
        self.assertFalse(list(self.folder.glob("output/LAB*")))

    def test_an_undecided_open_result_is_not_a_finished_package(self):
        self.tab.reviewer.set("Test Reviewer")
        self.tab.write(False)
        self.assertTrue(list(self.folder.glob("output/LAB*_REVIEW_REQUIRED")))

    def test_one_x_does_not_pass_everything(self):
        self.tab.filter_var.set("Everything")
        self.tab.show_results()
        self.select(*self.tab.res_tree.get_children())
        self.tab.final_var.set("Not a Finding")
        gui.text_set(self.tab.comment, "x")
        self.tab.apply()
        self.assertEqual(self.said[-1][1], "Reason needed")
        gui.text_set(self.tab.comment, "all fine here")
        self.answers["Several results at once"] = False
        self.tab.apply()
        self.assertIn("2 of them are Open now", self.boxes[-1][1])
        self.assertEqual(self.boxes[-1][2], "no")
        self.assertEqual(self.controls()[self.open_key]["final"], "open")

    def test_removing_a_decision_asks_and_stays_on_the_row(self):
        self.decide(self.open_key)
        self.tab.filter_var.set("Everything")
        self.tab.show_results()
        self.select(self.open_key)
        self.answers["Remove my decision"] = False
        self.tab.reset()
        self.assertEqual(self.controls()[self.open_key]["reviewer_comment"], "agreed")
        self.answers["Remove my decision"] = True
        self.tab.reset()
        self.assertFalse(assess.has_decision(self.controls()[self.open_key]))
        self.assertEqual(self.tab.res_tree.selection(), (self.open_key,))
        self.assertTrue(self.tab.too_soon())  # the second click of a double click

    def test_a_retried_device_clears_its_old_warning(self):
        lost = output(["LAB-1"]) + "\nLAB-2 (192.0.2.2):\n\nConnection timed out\n" + G.BAR + "\n"
        self.choose("Start a new run")
        self.feed(lost, "lost.txt")
        self.assertIn("LAB-2 could not be checked", self.tab.failed_note.cget("text"))
        self.assertIn("NOT USABLE: LAB-2", self.said[-1][2])
        self.choose("Add to the current run")
        self.feed(output(["LAB-2"]), "again.txt")
        self.assertIn("Now OK: LAB-2", self.said[-1][2])
        self.assertEqual([w for w in self.app.run["warnings"] if "LAB-2" in w], [])
        self.assertEqual(self.tab.failed_note.cget("text"), "")

    def test_a_retry_is_offered_as_one(self):
        seen = {}
        self.patch(gui, "ask_choice", lambda p, t, q, options, initial=None, **k: seen.update(initial=initial))
        self.feed(output(["LAB-2"]), "again.txt")
        self.assertTrue(seen["initial"].startswith("Add to the current run"))
        self.decide(self.open_key)
        self.patch(gui, "ask_choice", lambda p, t, q, options, initial=None, **k: seen.update(first=options[0]))
        self.feed(output(["LAB-1", "LAB-2"]), "next.txt")
        self.assertIn("bring over the review comments", seen["first"])

    def test_wrong_files_say_what_they_are(self):
        script, _ = collect.build_script({"show version": {"x"}}, ["LAB"])
        for text, words in (("", "empty"), (script, "the collection script itself")):
            self.feed(text, "wrong.txt")
            self.assertIn(words, self.said[-1][2])
        path = self.folder / "a.docx"
        path.write_bytes(b"PK\x03\x04rest")
        self.assertIn("Word", collect.wrong_file(path))
        path.write_text(script + output(["LAB-1"]), encoding="utf-8")
        self.assertEqual(collect.wrong_file(path), "")

    def test_the_reason_stays_readable_with_the_devices_open(self):
        self.tab.open_devices.set(True)
        self.tab.open_one(self.tab.open_setup)
        self.app.update()
        line = self.tab.tk.call("font", "metrics", self.tab.detail.cget("font"), "-linespace")
        self.assertGreaterEqual(self.tab.detail.winfo_height() // line, 5)

    def test_the_first_result_is_shown_with_what_to_do(self):
        self.assertTrue(self.tab.res_tree.selection())
        self.assertTrue(gui.text_get(self.tab.detail).startswith("NEEDS YOUR DECISION"))


class Rules(GuiCase):
    def setUp(self):
        super().setUp()
        self.app = self.start()
        self.control = self.app.index[NDM]["controls"][NDM_CONTROLS[0]["vuln"]]

    def dialog(self, cond, sample=""):
        got = {}

        def look(d):
            if d.title() == "Condition":
                got["tip"] = d.tip_text.cget("text")
                got["rows"] = bool(d.w_only.winfo_manager())
                if d.hidden:
                    d.tip_btn.invoke()
                    got["fixed"] = d.current()
        self.on_dialog = look
        gui.ConditionDialog(self.app, ["show running-config"], cond, sample={"show running-config": sample})
        return got

    def test_a_line_inside_a_section_is_pointed_out(self):
        vty = "line vty 0 4\n transport input ssh\nline vty 5 15\n transport input telnet\nend"
        got = self.dialog(condition(text="transport input ssh"), vty)
        self.assertIn("ONE section with it is enough", got["tip"])
        self.assertFalse(got["rows"])
        self.assertEqual((got["fixed"]["scope"], got["fixed"]["section"]), ("every", "line vty"))
        r = {"commands": ["show running-config"], "pass_logic": {"mode": "ALL", "conditions": [got["fixed"]]}}
        self.assertEqual(engine.evaluate(r, {"show running-config": {"status": "ok", "text": vty}})["status"], "open")
        self.assertIn("line vty", self.dialog(condition(text="transport input ssh"))["tip"])  # also without a sample
        self.assertEqual(self.dialog(condition(text="ntp server"), "ntp server 192.0.2.1\n" + vty)["tip"], "")

    def test_a_pattern_without_re_is_pointed_out(self):
        for line in ("router-id *", "re:router-id *", "re:router-id"):
            self.assertIn("re:router-id .*", self.dialog(condition(check="exact", text=line))["tip"], line)
        self.assertEqual(self.dialog(condition(check="exact", text="re:router-id .*"))["tip"], "")

    def test_this_line_differs_per_device(self):
        got = {}

        def use(d):
            d.block.mark_set("insert", "2.3")
            d.any_value()
            got["text"] = d.current()["text"]
        self.on_dialog = use
        gui.ConditionDialog(self.app, ["show running-config"], condition(
            check="exact", text="router ospf 1\n router-id 192.0.2.1"))
        self.assertEqual(got["text"], "router ospf 1\n re:router-id .*")

    def test_every_example_is_complete(self):
        for name, example in gui.CONDITION_EXAMPLES:
            self.assertEqual(engine.condition_problems(condition(**example), ["show running-config"]), [], name)

    def test_nothing_checked_is_not_a_plain_pass(self):
        rule = store.load_rules()["rules"][0]
        rule["pass_logic"]["conditions"] = [condition(scope="every", section="interface", only="role:access",
                                                      if_none="pass", text="x")]
        rule["tests"] = []
        store.save_rule(rule)
        self.app.reload()
        control = self.app.index[rule["stig_id"]]["controls"][rule["vuln_id"]]
        gui.RuleEditor.open(self.app, rule["stig_id"], control, self.app.rule_by_id(rule["id"]), lambda: None)
        editor = next(iter(self.app.open_editors))
        editor.sample = {"show running-config": "interface Gi1/0/1\n description user port\nend"}
        editor.switch_command(store_current=False)
        editor.run_test()
        self.assertIn("nothing was checked", editor.result_label.cget("text"))
        self.assertIn("found no section", gui.text_get(editor.explain))
        self.assertIn("cannot be saved as Active", editor.ready_label.cget("text"))
        editor.close()

    def test_an_expected_result_is_never_filled_in(self):
        seen = {}

        def look(d):
            if d.title() == "Expected result":
                go = next(b for f in d.winfo_children() for b in f.winfo_children() if b.cget("text") == "OK")
                seen["state"] = str(go.cget("state"))
        self.on_dialog = look
        gui.ask_choice(self.app, "Expected result", "Good or bad?", ["a", "b"], must_pick=True)
        self.assertEqual(seen["state"], "disabled")

    def test_a_rule_without_a_bad_sample_is_known(self):
        self.assertTrue(engine.never_fails({"tests": [{"expected": "not_a_finding"}, {"expected": "not_reviewed"}]}))
        self.assertFalse(engine.never_fails({"tests": [{"expected": "open"}]}))

    def test_a_second_new_rule_asks_first(self):
        seen = []
        self.patch(gui, "ask_choice", lambda p, title, q, options, **k: seen.append(title))
        key = assess.key_of(NDM, NDM_CONTROLS[0]["vuln"])
        self.app.mode.set("setup")
        self.app.show_mode()
        for row in (f"F::{assess.stig_family(self.app.index[NDM]['short'])[0]}", f"S::{NDM}"):
            if self.app.queue.tree.exists(row):
                self.app.queue.tree.item(row, open=True)
        self.app.queue.tree.selection_set(key)
        self.app.update()
        self.app.queue.new_rule()
        self.assertEqual(seen, ["New rule"])
        self.assertFalse(self.app.open_editors)

    def test_next_step_line(self):
        self.assertEqual(self.app.next_step.cget("text"), "")
        store.delete_group("LAB")
        self.app.reload()
        self.assertIn("create a device group", self.app.next_step.cget("text"))
        self.assertTrue(list(store.paths.backups.glob("group-LAB-*.json")))


class Fixes(unittest.TestCase):
    def test_what_wipes_a_switch_is_refused(self):
        rule = {"pass_logic": {"conditions": []}}
        for line in ("reload", "write erase", "do reload in 5", "erase startup-config"):
            self.assertTrue(harden.fix_problems(rule, {"low": "", "high": line}), line)
        self.assertEqual(harden.fix_problems(rule, {"low": "archive\n log config", "high": "no ip http server"}), [])

    def test_a_placeholder_is_not_a_value(self):
        values = harden.site_values({"site_values": {"A": "TBD", "B": "xxx", "C": "192.0.2.1"}})
        self.assertNotIn("A", values)
        self.assertNotIn("B", values)
        self.assertEqual(values["C"], "192.0.2.1")


class FirstStart(GuiCase):
    def test_a_teammate_can_choose_the_shared_folder(self):
        for f in store.paths.rules.glob("*.json"):
            f.unlink()
        share = self.folder / "share"
        (share / "data" / "rules").mkdir(parents=True)
        self.choose("Yes")
        self.patch(filedialog, "askdirectory", lambda **k: str(share / "data"))
        self.assertTrue(store.bundled_rules_path())
        with mock.patch.object(gui.App, "first_start", lambda s: None):
            app = self.start()
        with mock.patch.object(app, "destroy"):
            self.assertFalse(app.ask_shared_folder())
        self.assertEqual((self.folder / "shared_data_path.txt").read_text(encoding="utf-8").strip(), str(share))


if __name__ == "__main__":
    unittest.main()
