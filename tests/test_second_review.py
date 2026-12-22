"""What the second usability review found: mistakes in a hurry, beginners, the keyboard, rules that check nothing."""
import copy
import json
import tkinter as tk
import unittest
from unittest import mock

import test_gui as base
import assess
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

    def test_a_double_click_on_a_result_opens_its_rule(self):
        app, tab = self.ready()
        tab.filter_var.set("All")
        tab.show_results()
        app.update()
        key = next(k for k, c in tab.results()["controls"].items() if c["rule_id"])
        tab.res_tree.see(key)
        app.update()
        with mock.patch.object(gui.RuleEditor, "open") as opened:
            for heading in (True, False):  # the heading: nothing (it sorts); the row: its rule
                tab.res_tree.see(key)
                app.update()
                x, y, w, h = tab.res_tree.bbox(key, "vuln")
                for event in ("<ButtonPress-1>", "<ButtonRelease-1>") * 2:
                    tab.res_tree.event_generate(event, x=x + 5, y=4 if heading else y + h // 2)
                app.update()
                self.assertEqual(opened.call_count, 0 if heading else 1)
        rule = tab.results()["controls"][key]["rule_id"]
        self.assertEqual(opened.call_args[0][3]["id"], rule)

    def test_mark_reviewed_keeps_the_editing_lock(self):
        app, _ = self.ready()
        rule = next(r for r in app.rules_db["rules"])
        stig, vuln = rule["stig_id"], rule["vuln_id"]
        store.modify_rule(rule["id"], lambda r: store.set_rule_check_hash(r, stig, vuln, "older text"))
        app.load_data()
        ed = gui.RuleEditor.open(app, stig, app.index[stig]["controls"][vuln], app.rule_by_id(rule["id"]), lambda: None)
        self.addCleanup(ed.close)
        self.assertTrue(store._lock_path("rule", rule["id"]).exists())
        ed._mark_reviewed()
        self.assertTrue(store._lock_path("rule", rule["id"]).exists())
        self.assertIn(ed, app.open_editors)
        self.assertEqual(store.load_rules()["rules"][0]["review_log"][-1]["release"], app.index[stig]["release"])

    def test_the_next_result_without_deciding(self):
        app, tab = self.ready()
        rows = tab.res_tree.get_children()
        tab.comment.insert("1.0", "half a reason")
        tab.step(1)
        app.update()
        self.assertEqual(tab.res_tree.selection(), (rows[1],))
        tab.step(-1)
        app.update()
        self.assertEqual(gui.text_get(tab.comment).strip(), "half a reason")

    def test_the_dark_message_box_answers_like_the_one_of_windows(self):
        app, _ = self.ready()
        def ask(act, buttons=((True, "Yes"), (False, "No")), default=False, text="Sure?"):
            self.on_dialog = act
            return gui.DarkBox(app, "Title", text, list(buttons), "warning", default).answer
        def press(name):
            return lambda b: next(w for f in b.winfo_children() for w in f.winfo_children()
                                  if w.winfo_class() == "TButton" and w.cget("text") == name).invoke()
        self.assertIs(ask(press("Yes")), True)
        self.assertIs(ask(press("No")), False)
        keys = []
        self.assertIsNone(ask(lambda b: keys.extend(b.bind())))
        self.assertTrue({"y", "n"} <= set(keys), keys)
        self.assertIsNone(ask(lambda b: b.tk.call(b.protocol("WM_DELETE_WINDOW"))))  # (it stays open)
        ok = [("ok", "OK")]
        self.assertEqual(ask(lambda b: b.tk.call(b.protocol("WM_DELETE_WINDOW")), ok, "ok", "line\n" * 200), "ok")
        self.assertFalse(app.tk.eval("grab current"))

    def test_devices_in_no_group_and_the_written_line(self):
        app = self.start()
        self.feed(base.output(["LAB-1", "FOO-9"]))
        tab = app.assess
        gui.text_set(tab.comment, "ticket 1")
        tab.apply()
        app.update()
        self.assertIsNotNone(tab.last_apply)
        tab.comment.event_generate("<Control-z>")
        app.update()
        self.assertIsNone(tab.last_apply)
        tab.reviewer.set("Pat")
        tab.write(False)
        app.update()
        self.assertTrue(any("because in no group: FOO-9" in str(m) for _, _, m in self.said))
        self.assertTrue(tab.written.winfo_manager())
        tab.last_saved = -9
        gui.text_set(tab.comment, "ticket 2")
        tab.apply()
        self.assertIn("Changed since", tab.written_label.cget("text"))
        self.stop(app)
        app = self.start()  # the next day
        self.assertTrue(app.assess.written.winfo_manager())
        self.choose("Start a new run WITHOUT")
        self.feed(base.output(["LAB-1"]), "b.txt")
        self.assertFalse(app.assess.written.winfo_manager())  # that was the other run

    def test_shift_and_arrows_choose_several_rows(self):
        app = self.start()
        frame, tree = gui.make_tree(app, [("a", "A", 50)], selectmode="extended")
        frame.place(x=0, y=0, width=200, height=200)
        frame.lift()
        for i in "123":
            tree.insert("", "end", iid=i, values=(i,))
        tree.focus("1")
        tree.selection_set("1")
        tree.focus_set()
        app.update()
        tree.event_generate("<Shift-Down>")
        tree.event_generate("<Shift-Down>")
        self.assertEqual(tree.selection(), ("1", "2", "3"))
        tree.event_generate("<Shift-Up>")
        self.assertEqual((tree.selection(), tree.focus()), (("1", "2"), "2"))

    def test_the_marked_button_of_a_box_keeps_the_keyboard(self):
        app = self.start()
        app.update()
        seen = []

        def look_later(box, *_):
            box.after(400, lambda: (seen.append(box.focus_lastfor().cget("text")), box.close(False)))
            box.wait_visibility()
            gui.first_focus(box)
            tk.Misc.wait_variable(box, self.gone(box))
        self.patch(gui, "show_modal", look_later)
        gui.DarkBox(app, "t", "question", [(True, "Yes"), (False, "No")], "question", False)
        self.assertEqual(seen, ["No"])

    @staticmethod
    def gone(box):
        var = tk.BooleanVar(box.master)
        box.bind("<Destroy>", lambda e: e.widget is box and var.set(True), add="+")
        return var

    def test_the_line_with_the_next_thing_goes_there(self):
        app = self.start()
        app.index = {}
        app.show_next_step()
        app.next_step.event_generate("<Button-1>")
        app.update()
        self.assertEqual(app.page.get(), "checklists")

    def test_the_parts_of_a_result_stand_out(self):
        app, tab = self.ready()
        key = tab.selected_keys()[0]
        self.decide(tab, key, "FIRST LINE: LOUD\nsecond line")
        tab.res_tree.selection_set(key)
        app.update()
        d, c = tab.detail, self.app.run["results"]["LAB"]["controls"][key]
        part = lambda tag: d.get(*d.tag_ranges(tag)[:2]) if d.tag_ranges(tag) else ""
        self.assertEqual(part("title").strip(), c["title"])
        self.assertTrue(part("head").startswith("Written to the checklist"))
        self.assertIn(c["details"].strip().splitlines()[0], part("written"))
        self.assertIn("FIRST LINE: LOUD", part("note"))
        self.assertFalse(d.tag_ranges("ask") or d.tag_ranges("again"))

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

    def decide(self, tab, key, comment, final=None):
        tab.filter_var.set("All")
        tab.show_results()
        tab.res_tree.selection_set(key)
        self.app.update()
        if final:
            tab.final_var.set(final)
        gui.text_set(tab.comment, comment)
        tab.last_saved = -9
        tab.apply()
        self.app.update()

    def check(self, key):
        """As it is on disk."""
        return store.load_run(store.run_path(self.app.run["id"]))["results"]["LAB"]["controls"][key]

    def mate(self, key, comment):
        c = self.app.run["results"]["LAB"]["controls"][key]
        with mock.patch.object(store, "current_user", lambda: "MATE"):
            store.save_decisions(self.app.run["id"], "LAB", {key: assess.decision(c, "not_a_finding", comment)}, {}, force=True)

    def open_keys(self, tab):
        return [k for k, c in tab.results()["controls"].items() if c["recommended"] == "open"]

    def test_undo_keeps_what_was_typed_for_the_next_check(self):
        app, tab = self.ready()
        a, b = self.open_keys(tab)[:2]
        self.decide(tab, a, "wrong reason")
        tab.res_tree.selection_set(b)
        app.update()
        gui.text_set(tab.comment, "typed for the next one")
        tab.undo()
        app.update()
        self.assertEqual(self.check(a)["reviewer_comment"], "")
        self.assertEqual(tab.pending["LAB", b][1], "typed for the next one")

    def test_undo_gives_a_teammate_their_decision_back(self):
        app, tab = self.ready()
        a = self.open_keys(tab)[0]
        tab.filter_var.set("All")
        tab.show_results()
        tab.res_tree.selection_set(a)
        app.update()
        self.mate(a, "MATE reason")
        gui.text_set(tab.comment, "mine")
        tab.last_saved = -9
        tab.apply()
        self.assertEqual(self.check(a)["reviewer_comment"], "mine")
        tab.undo()
        c = self.check(a)
        self.assertEqual((c["reviewer_comment"], c["final"], c["decided_by"]), ("MATE reason", "not_a_finding", "MATE"))

    def test_undo_can_be_tried_again_after_a_no(self):
        app, tab = self.ready()
        a = self.open_keys(tab)[0]
        self.decide(tab, a, "first")
        self.decide(tab, a, "second")
        self.mate(a, "MATE reason")
        self.patch(gui.messagebox, "askyesno", lambda title, *x, **k: title != "Decided by someone else")
        tab.undo()
        self.assertEqual(self.check(a)["reviewer_comment"], "MATE reason")
        self.assertTrue(tab.last_apply)

    def test_undo_does_not_hide_a_device_that_failed_since(self):
        app, tab = self.ready()
        a = self.open_keys(tab)[0]
        self.decide(tab, a, "first")
        self.decide(tab, a, "second")
        c = app.run["results"]["LAB"]["controls"][a]
        c["per_device"]["LAB-3"] = copy.deepcopy(next(iter(c["per_device"].values())))
        self.patch(app, "sync_run", lambda: None)
        tab.undo()
        self.assertEqual(c["reviewer_comment"], "first")
        self.assertTrue(c["recheck"] and assess.needs_decision(c))

    def test_confirming_several_never_drops_a_picked_result(self):
        app, tab = self.ready()
        a, b = self.open_keys(tab)[:2]
        self.decide(tab, b, "has a reason")
        tab.res_tree.selection_set(a)
        app.update()
        tab.final_var.set(next(v for v in tab.final_box["values"] if v == "Not a Finding"))
        gui.text_set(tab.comment, "fixed by hand yesterday")
        tab.res_tree.selection_set([a, b])
        app.update()
        tab.last_saved = -9
        tab.apply()
        self.assertFalse(assess.has_decision(self.check(a)))
        self.assertIn(("LAB", a), tab.pending)

    def test_the_page_is_never_empty_in_a_tiny_window(self):
        app, tab = self.ready()
        app.geometry("1000x480+0+0")
        app.update()
        self.assertTrue(tab.tiny)
        tab.setup_btn.invoke()
        app.update()
        tab.devices_btn.invoke()
        app.update()
        self.assertTrue(tab.run_paned.panes())
        app.geometry("1300x900+0+0")
        app.update()
        self.assertIn(str(tab.rev_pane), tab.run_paned.panes())

    def test_no_checklist_without_decisions_that_can_not_be_read(self):
        app, tab = self.ready()
        a = self.open_keys(tab)[0]
        self.decide(tab, a, "a real reason")
        path = store.decisions_path(app.run["id"])
        good = path.read_text(encoding="utf-8")
        path.write_text(good[:40], encoding="utf-8")
        tab.refresh()
        self.assertTrue(app.run.get("decisions_unreadable"))
        with self.assertRaises(ValueError):
            assess.write_package(app.run, "LAB", "A Reviewer", app.groups_db, app.rules_db, "ckl")
        path.write_text(good, encoding="utf-8")
        tab.refresh()
        self.assertFalse(app.run.get("decisions_unreadable"))

    def test_a_device_that_failed_meanwhile_is_not_signed_off_unseen(self):
        app, tab = self.ready()
        a = self.open_keys(tab)[0]
        tab.res_tree.selection_set(a)
        app.update()

        def teammate():
            c = app.run["results"]["LAB"]["controls"][a]
            c["per_device"]["LAB-3"] = copy.deepcopy(next(iter(c["per_device"].values())))
        self.patch(app, "sync_run", teammate)
        self.assertFalse(app.decide("LAB", {a: ("open", "only these two")}, {}))
        self.assertFalse(assess.has_decision(self.check(a)))

    def test_out_of_date_results_are_never_a_finished_package(self):
        app, tab = self.ready()
        rule = next(r for r in app.rules_db["rules"] if r["state"] == "active")
        store.modify_rule(rule["id"], lambda r: r.update(version=r.get("version", 1) + 1))
        app.load_data()
        for c in app.run["results"]["LAB"]["controls"].values():
            c.update(assess.decision(c, c["final"] or "not_a_finding", "a reason"))
        folder, _, _ = assess.write_package(app.run, "LAB", "A Reviewer", app.groups_db, app.rules_db, "ckl")
        self.assertIn("REVIEW_REQUIRED", folder.name)
        self.assertIn("OUT OF DATE", (folder / "group_assessment_summary.txt").read_text(encoding="utf-8"))
        asked = []
        self.patch(gui.messagebox, "askyesno", lambda title, text="", **k: asked.append(text))
        tab.reviewer.set("A Reviewer")
        tab.write(False)
        self.assertTrue(any("Re-run now" in t for t in asked), asked)

    def test_carried_comments_survive_another_rule(self):
        app, tab = self.ready()
        a = self.open_keys(tab)[0]
        self.decide(tab, a, "a real reason")
        new = copy.deepcopy(app.run)
        c = new["results"]["LAB"]["controls"][a]
        c.update(assess.no_decision(c), rule_id="R-OTHER")
        self.assertGreaterEqual(assess.carry_decisions(app.run, new), 1)
        self.assertEqual((c["reviewer_comment"], c["recheck"]), ("a real reason", True))

    def test_a_folder_that_is_gone_is_not_an_empty_one(self):
        app, tab = self.ready()
        data, away = store.paths.data, store.paths.data.with_name("away")
        data.rename(away)
        with self.assertRaises(store.StoreError):
            app.load_data()
        with self.assertRaises(store.StoreError):
            tab.reevaluate()
        self.assertTrue(app.groups_db["groups"] and app.run["results"])
        away.rename(data)
        app.load_data()

    def test_a_locked_view_file_keeps_its_settings(self):
        self.ready()
        store.save_my_view({"reviewer": "A Reviewer"})
        with mock.patch.object(store, "load_json", side_effect=PermissionError):
            store.save_my_view({"look": "dark"})
        self.assertEqual(store.load_my_view().get("reviewer"), "A Reviewer")

    def test_a_community_in_any_condition_is_warned_about(self):
        text = {"check": "has", "how": "contains", "text": "snmp-server community S3cr3tX"}
        self.assertTrue(store._holds_secret(text))
        self.assertFalse(store._holds_secret({**text, "how": "regex", "text": r"snmp-server community \S+"}))

    def test_pages_that_are_not_shown_come_to_rest(self):
        app, tab = self.ready()
        for size in ("760x560", "1024x700"):
            app.geometry(size)
            for page in (app.harden, app.fixes, app.groups, app.queue, app.assess):
                app.nb.select(page)  # (at once, before the page before it is laid out)
            for _ in range(400):  # events until nothing is left
                if not app.tk.dooneevent(2 + 4 + 8 + 16 + 32):
                    break
            for tree in (t for t in self.lists(app) if not t.winfo_viewable()):
                self.assertEqual(self.resizes(app, tree), 0, str(tree))

    def lists(self, w):
        return [c for c in w.winfo_children() if isinstance(c, gui.ttk.Treeview)] + [
            t for c in w.winfo_children() for t in self.lists(c)]

    def resizes(self, app, tree):
        with mock.patch.object(type(tree), "column", side_effect=AssertionError("a hidden list was fitted")):
            tree.event_generate("<Configure>")
            app.update()
        return 0

    def test_remove_my_decision_asks_about_typed_text(self):
        app, tab = self.ready()
        tab.res_tree.selection_set(self.open_keys(tab)[0])
        app.update()
        gui.text_set(tab.comment, "typed")
        asked = []
        self.patch(gui.messagebox, "askyesno", lambda title, *x, **k: asked.append(title))
        tab.reset()
        self.assertEqual(asked, ["Remove my decision"])
        self.assertEqual(gui.text_get(tab.comment).strip(), "typed")

    def test_nothing_can_be_typed_for_nothing(self):
        app, tab = self.ready()
        tab.res_tree.selection_set([])
        app.update()
        self.assertEqual(str(tab.comment.cget("state")), "disabled")
        tab.res_tree.selection_set(self.open_keys(tab)[0])
        app.update()
        self.assertEqual(str(tab.comment.cget("state")), "normal")

    def test_a_closed_window_leaves_no_timers(self):
        app, _ = self.ready()
        win = gui.Window(app)
        gui.ttk.Frame(win).after(50, lambda: self.fail("ran after its window was closed"))
        n = len(app.tk.splitlist(app.tk.call("after", "info")))
        win.destroy()
        self.assertEqual(len(app.tk.splitlist(app.tk.call("after", "info"))), n - 1)

    def test_find_in_the_requirement_takes_any_text(self):
        app, _ = self.ready()
        rule = next(r for r in app.rules_db["rules"])
        control = app.index[rule["stig_id"]]["controls"][rule["vuln_id"]]
        ed = gui.RuleEditor.open(app, rule["stig_id"], control, rule, lambda: None)
        self.addCleanup(ed.close)
        for text, found in (("\U0001f600", False), ("(((", False), ("CISCO", True)):
            ed.find_var.set(text)
            self.assertEqual(ed.find_count.cget("text") != "0 found", found, text)
        first = ed.stig_text.tag_ranges("hit")[:2]
        self.assertEqual(ed.stig_text.get(*first).lower(), "cisco")

    def test_the_tool_does_not_close_behind_a_dialog(self):
        app, _ = self.ready()
        win = gui.Window(app)
        box = gui.ttk.Combobox(win, values=["a", "b"])
        box.pack()
        win.wait_visibility()
        win.grab_set()
        self.assertFalse(app.quit_app())
        app.tk.call("ttk::combobox::Post", str(box))  # its list has the grab now
        app.update()
        self.assertFalse(app.quit_app())
        app.tk.call("ttk::combobox::Unpost", str(box))
        win.destroy()
        self.assertTrue(app.quit_app())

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
