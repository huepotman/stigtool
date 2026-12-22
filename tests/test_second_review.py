"""What the second usability review found: mistakes in a hurry, beginners, the keyboard, rules that check nothing."""
import json
import unittest
from unittest import mock

import test_gui as base
import checklist
import gui
import rules as engine
import store


class Hurry(base.GuiCase):
    def ready(self):
        app = self.start()
        self.feed(base.output(["LAB-1", "LAB-2"]))
        app.update()
        return app, app.assess

    def test_the_last_apply_can_be_undone(self):
        app, tab = self.ready()
        key = tab.selected_keys()[0]
        tab.comment.insert("1.0", "first reason")
        tab.apply()
        tab.filter_var.set(tab.FILTERS[0])
        tab.show_results()
        tab.res_tree.selection_set(key)
        app.update()
        gui.text_set(tab.comment, "second reason")
        tab.last_saved = -9
        tab.apply()
        get = lambda: app.run["results"]["LAB"]["controls"][key]["reviewer_comment"]
        self.assertEqual(get(), "second reason")
        tab.undo()
        self.assertEqual(get(), "first reason")
        self.assertEqual(store.load_run(store.run_path(app.run["id"]))["results"]["LAB"]["controls"][key]["reviewer_comment"], "first reason")

    def test_ctrl_enter_twice_applies_once(self):
        app, tab = self.ready()
        tab.comment.insert("1.0", "a real reason")
        with mock.patch.object(tab, "save_picks", wraps=tab.save_picks) as saved:
            for _ in range(2):  # (without a window manager nothing has the keyboard: run what is bound)
                script = tab.comment.bind("<Control-Return>")
                app.tk.call(script.split("[", 1)[1].split(" ")[0], *["0"] * 19)
                gui.text_set(tab.comment, "a real reason")
        self.assertEqual(saved.call_count, 1)

    def test_open_comes_first_in_the_devices_column(self):
        app, tab = self.ready()
        column = [tab.res_tree.set(i, "devs") if "devs" in tab.res_tree["columns"] else "" for i in tab.res_tree.get_children()]
        self.assertTrue(all("Open" not in c or c.split(" ", 1)[1].startswith("Open") for c in column), column)

    def test_the_place_is_there_again_the_next_day(self):
        app, tab = self.ready()
        tab.filter_var.set("Open")
        app.quit_app()
        after = self.start()
        self.assertEqual(after.assess.filter_var.get(), "Open")


class Beginner(base.GuiCase):
    def test_a_filled_in_checklist_is_asked_about(self):
        app = self.start()
        path = self.folder / "filled.ckl"
        blank = store.template_path(next(c for c in store.list_catalogs() if c["format"] == "ckl"))
        text = blank.read_text(encoding="utf-8")
        self.assertEqual(checklist.filled_in(blank), "")
        path.write_text(text.replace("Not_Reviewed", "NotAFinding", 1), encoding="utf-8")
        self.assertEqual(checklist.filled_in(path), "1 answered check(s)")
        n = len(store.list_catalogs())
        with mock.patch.object(gui.filedialog, "askopenfilenames", return_value=[str(path)]), \
                mock.patch.object(gui.messagebox, "askyesno", return_value=False) as asked:
            app.checklists.do_import()
        self.assertIn("filled.ckl", asked.call_args[0][1])
        self.assertEqual(len(store.list_catalogs()), n)

    def test_output_of_another_job_is_refused(self):
        app = self.start()
        self.feed("LAB-1 (192.0.2.1)\n\nVlan1 is up\n______\nLAB-2 (192.0.2.2)\n\nVlan1 is up\n______\n")
        self.assertIsNone(app.run)
        self.assertEqual(self.said[-1][0], "showerror")


class Rules(base.GuiCase):
    CAMERA = {"command": "show running-config", "scope": "every", "section": "interface", "section_how": "starts with",
              "only": "role:camera", "check": "has", "how": "starts with", "text": "switchport", "if_none": "pass"}

    def test_a_port_role_nobody_defined_stops_nothing(self):
        rule = {"commands": ["show running-config"], "pass_logic": {"mode": "ALL", "conditions": [self.CAMERA]}}
        self.assertEqual(engine.unknown_roles(rule), ["camera"])
        res = engine.evaluate(rule, {"show running-config": {"text": "interface Gi1\n switchport", "status": "ok"}})
        self.assertEqual(res["status"], "not_reviewed")
        self.assertIn("NOT DEFINED HERE", engine.describe(self.CAMERA))

    def test_the_condition_window_warns_about_likely_mistakes(self):
        app = self.start()
        dlg = gui.ConditionDialog.__new__(gui.ConditionDialog)
        dlg.sample = {}
        tip = lambda **c: gui.ConditionDialog.likely_mistake(dlg, {**engine.NEW_CONDITION, "command": "x", "scope": "all", **c})[0]
        self.assertIn("longer addresses", tip(check="has", how="starts with", text="ntp server 192.0.2.1"))
        self.assertIn("regex", tip(check="lacks", how="contains", text="ntp server 198.*"))
        self.assertIn("fix commands", tip(check="lacks", how="contains", text="ntp server <NTP_1>"))
        self.assertEqual(tip(check="has", how="whole line", text="ntp server 192.0.2.1"), "")
        self.assertTrue(app.winfo_exists())

    def test_the_new_examples_do_what_they_say(self):
        def passes(name, text):
            c = next(c for label, c in gui.CONDITION_EXAMPLES if label.startswith(name))
            rule = {"commands": ["x"], "pass_logic": {"mode": "ALL", "conditions": [{**engine.NEW_CONDITION, "command": "x", **c}]}}
            return engine.evaluate(rule, {"x": {"text": text, "status": "ok"}})["status"] == "not_a_finding"
        self.assertTrue(passes("One of two", "ntp server 192.0.2.2 prefer"))
        self.assertFalse(passes("One of two", "ntp server 192.0.2.22"))
        self.assertTrue(passes("Nothing else", "ntp server 192.0.2.2"))
        self.assertFalse(passes("Nothing else", "ntp server 192.0.2.2\nntp server 192.0.2.99"))
        self.assertTrue(passes("The banner", "banner login ^C\nAuthorized users only\n^C\nline con 0"))
        self.assertFalse(passes("The banner", "banner login ^C\nWelcome\n^C\nline con 0"))

    def test_an_imported_rule_that_can_not_work_here_comes_in_as_a_draft(self):
        app = self.start()
        rule = {**store.load_rules()["rules"][0], "id": "R-9001", "state": "active", "groups": [], "tests": [],
                "vuln_id": "V-999999",
                "pass_logic": {"mode": "ALL", "conditions": [self.CAMERA]}, "commands": ["show running-config"]}
        path = self.folder / "theirs.json"
        path.write_text(json.dumps({"format": "stigtool-rules", "rules": [rule]}), encoding="utf-8")
        with mock.patch.object(store, "read_rules_export", return_value={"rules": [rule]}):
            rep = store.import_rules(path, check=app.queue.does_not_work)
        self.assertEqual(len(rep["problems"]), 1)
        self.assertIn("camera", rep["problems"][0])
        self.assertEqual(next(r for r in store.load_rules()["rules"] if r["id"] == "R-9001")["state"], "draft")


class Keyboard(base.GuiCase):
    def test_a_list_can_be_used_as_soon_as_it_has_the_keyboard(self):
        app = self.start()
        frame, tree = gui.make_tree(app, [("a", "A", 100)])
        tree.insert("", "end", iid="1", values=("x",))
        tree.event_generate("<FocusIn>")
        self.assertEqual(tree.focus(), "1")

    def test_conditions_can_be_picked_with_the_arrows(self):
        app = self.start()
        lst = gui.ConditionList(app, lambda: None)
        lst.set_items([(("c", "w", "x"), "")] * 3, "AND")
        lst.move(0)
        lst.move(1)
        self.assertEqual(lst.curselection(), (1,))
        lst.move(9)
        self.assertEqual(lst.curselection(), (2,))

    def test_read_only_text_takes_the_keyboard(self):
        app = self.start()
        self.assertEqual(str(app.assess.detail.cget("takefocus")), "1")


class Small(base.GuiCase):
    size = (1093, 614)

    def test_the_pattern_box_of_a_group_can_be_reached(self):
        app = self.start()
        with mock.patch.object(gui, "show_modal", lambda w, *a, **k: w.geometry("1000x480")):
            dlg = gui.GroupDialog(app, None)
        for _ in range(4):
            app.update()
        self.assertTrue(dlg.patterns.winfo_ismapped() and dlg.patterns.winfo_height() > 40, dlg.patterns.winfo_height())
        dlg.destroy()


if __name__ == "__main__":
    unittest.main()
