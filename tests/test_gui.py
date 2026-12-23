"""The window itself: needs tkinter and a screen (Linux without one: xvfb-run python -m unittest discover tests).

Message boxes and pick lists are answered by the tests; modal dialogs are checked and closed as soon as they open.
"""
import copy
import faulthandler
import os
import shutil
import sys
import tempfile
import traceback
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

import assess
import store
from make_checklists import CKL, CKLB, NDM_CONTROLS, RTR_CONTROLS

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    _root = tk.Tk()
    _root.destroy()
    import gui
except Exception as e:  # no tkinter, or no screen
    if os.environ.get("STIGTOOL_NEED_GUI"):  # set in CI, so these tests cannot quietly be skipped there
        raise
    raise unittest.SkipTest(f"no screen for the GUI tests: {e}")

NDM, RTR = "Cisco_IOS_XE_Switch_NDM_STIG", "Cisco_IOS_XE_Switch_RTR_STIG"
BAR = "_" * 76
# (screen, tk scaling): 1080p, a small laptop, and 1080p remote desktops at 125 % and 150 %
SCREENS = [((1920, 1080), 1.333), ((1366, 768), 1.333), ((1920, 1080), 1.667), ((1920, 1080), 2.0),
           ((1280, 720), 1.333)]


def output(hosts, config="hostname {h}\nntp server 192.0.2.10\nntp server 192.0.2.11\nend"):
    return "".join(f"\n{h} (192.0.2.{i + 1}):\n\n! CMD: show running-config\n{config.format(h=h)}\n{BAR}\n"
                   for i, h in enumerate(hosts))


def condition(**kw):
    return {**copy.deepcopy(gui.engine.NEW_CONDITION), "command": "show running-config", **kw}


class GuiCase(unittest.TestCase):
    size, scaling = (1366, 768), 1.333
    if os.environ.get("STIGTOOL_TEST_SCREEN"):  # e.g. 1920x1080x2.0 = that screen at 150 %
        _w, _h, _s = os.environ["STIGTOOL_TEST_SCREEN"].split("x")
        size, scaling = (int(_w), int(_h)), float(_s)

    def setUp(self):
        if os.environ.get("STIGTOOL_NEED_GUI"):  # CI: a window that hangs ends the run and says where, instead of nothing
            faulthandler.dump_traceback_later(300, exit=True)
            self.addCleanup(faulthandler.cancel_dump_traceback_later)
        self.folder = Path(tempfile.mkdtemp(prefix="stigtool-gui-"))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        store.use_root(self.folder)
        for path in (CKLB, CKL):
            store.import_template(path)
        index = store.control_index()
        self.ids = []
        for sid, control, text in ((NDM, NDM_CONTROLS[0], "ntp server"), (NDM, NDM_CONTROLS[1], "banner login"),
                                   (RTR, RTR_CONTROLS[0], "ip cef")):
            rule = {"id": f"R-{control['vuln'][2:]}", "stig_id": sid, "vuln_id": control["vuln"], "name": "t",
                    "state": "active", "is_default": True, "version": 1, "commands": ["show running-config"],
                    "check_hash": index[sid]["controls"][control["vuln"]]["check_hash"],
                    "pass_logic": {"mode": "ALL", "conditions": [condition(check="has", how="starts with",
                                                                           text=text)]},
                    "fix": {"low": "", "high": ""}}
            store.save_rule(rule, check=False)
            self.ids.append(rule["id"])
        store.save_group({"id": "LAB", "description": "", "patterns": ["LAB-*"], "stigs": [NDM, RTR],
                          "rule_choices": {}})
        store.save_my_view({"quick_start_seen": True, "mode": "run",
                            "look": os.environ.get("STIGTOOL_TEST_LOOK", "light")})  # "dark": all of it in dark
        self.said, self.answers = [], {}
        for name, default in (("showinfo", "ok"), ("showerror", "ok"), ("showwarning", "ok"), ("askyesno", True),
                              ("askokcancel", True)):
            def answer(title=None, message=None, _name=name, _default=default, **_):
                self.said.append((_name, title, message))
                return self.answers.get(title, _default)
            self.patch(gui.messagebox, name, answer)
        self.patch(gui, "screen_area", lambda w: (0, 0, self.size[0], self.size[1] - 40))
        self.dialogs, self.errors = [], []
        self.on_dialog = lambda d: None
        self.patch(tk.Misc, "wait_window", self.visit)

    def patch(self, target, name, value):
        p = mock.patch.object(target, name, value)
        p.start()
        self.addCleanup(p.stop)

    def visit(self, window):
        window.update()
        self.dialogs.append(window.title())
        self.on_dialog(window)
        if window.winfo_exists():
            window.destroy()

    def start(self):
        theme = gui.apply_theme

        def scaled(root):
            root.tk.call("tk", "scaling", self.scaling)
            theme(root)
        with mock.patch.object(gui, "apply_theme", scaled):
            app = gui.App()
        app.report_callback_exception = lambda *e: self.errors.append("".join(traceback.format_exception(*e)))
        app.state("normal")  # maximised it would take the size of the real screen (1024x768 on the build PCs)
        app.maxsize(4000, 4000)
        app.geometry(f"{self.size[0] - 16}x{self.size[1] - 40 - int(45 * self.scaling)}+0+0")  # title, menu
        app.update()
        self.addCleanup(self.stop, app)
        self.app = app
        return app

    def stop(self, app):
        try:
            app.update()
            for job in app.tk.splitlist(app.tk.call("after", "info")):
                app.tk.call("after", "cancel", job)  # (app.after_cancel would keep the widget it belongs to from closing)
            app.destroy()
        except tk.TclError:
            pass
        self.assertEqual(self.errors, [])

    def feed(self, text, name="out.txt"):
        path = self.folder / name
        path.write_text(text, encoding="utf-8")
        with mock.patch.object(filedialog, "askopenfilename", lambda **k: str(path)):
            self.app.assess.do_import()
        self.app.update()

    def choose(self, start):
        """Answer the next pick lists with the first option that starts with this text."""
        def ask(parent, title, prompt, options, **_):
            return next((o for o in options if o.startswith(start)), None)
        self.patch(gui, "ask_choice", ask)

    def buttons_in_view(self, window, part=None):
        window.update()
        x, y, w, h = window.winfo_rootx(), window.winfo_rooty(), window.winfo_width(), window.winfo_height()
        self.assertLessEqual(y + h, self.size[1] - 40, f"{window.title()} ends below the taskbar")
        self.assertLessEqual(x + w, self.size[0], f"{window.title()} is wider than the screen")
        todo, found = [part or window], 0
        while todo:
            for c in todo.pop().winfo_children():
                if isinstance(c, (tk.Canvas, tk.Toplevel)):
                    continue  # a canvas scrolls: what is in it can be reached
                if not c.winfo_manager() and not isinstance(c, ttk.Button):
                    continue  # kept back on purpose until it is needed
                todo.append(c)
                if isinstance(c, ttk.Button) and c.winfo_manager():
                    found += 1
                    name = f"{window.title()}: '{c.cget('text')}' at {self.size} x{self.scaling}"
                    self.assertTrue(c.winfo_viewable(), name + " is not shown")
                    self.assertGreaterEqual(c.winfo_height(), c.winfo_reqheight() - 2, name + " is cut off")
                    self.assertLessEqual(c.winfo_rooty() + c.winfo_height(), y + h, name + " is below the window")
                    self.assertLessEqual(c.winfo_rootx() + c.winfo_width(), x + w + 2, name + " is outside")
        self.assertTrue(found, window.title())


class WindowSizes(GuiCase):
    def open_everything(self):
        app = self.start()
        many = {f"team{i}": f"TEAM{i}" for i in range(12)}
        store.set_setting("port_roles", {**app.settings["port_roles"], **many})
        for i in range(25):
            store.save_group({"id": f"G{i}", "description": "", "patterns": [f"G{i}-*"], "stigs": [NDM],
                              "rule_choices": {}})
        app.reload()
        self.on_dialog = self.buttons_in_view
        for mode in ("setup", "run"):
            app.mode.set(mode)
            app.show_mode()
            for tab in app.modes[mode]:
                app.nb.select(tab)
                self.buttons_in_view(app, tab)
        gui.PlacementDialog(app)
        gui.PortRolesDialog(app)
        gui.GroupDialog(app, None)
        gui.AddDevicesDialog(app, [(f"SW-{i}", "LAB") for i in range(60)])
        gui.RuleChoicesDialog(app, app.groups_db["groups"][0])
        gui.UsedByDialog(app, app, [NDM], [])
        gui.ask_choice(app, "Pick", "Which one? " * 30, [f"option {i}" for i in range(40)])
        for check in ("has", "exact"):
            gui.ConditionDialog(app, ["show running-config"], condition(
                check=check, text="a\nb" if check == "exact" else "a", scope="every", section="line vty"))
        for window in (gui.QuickStart(app), gui.ImportReport(app, "x\n" * 300), gui.SiteValuesDialog(app)):
            self.buttons_in_view(window)
            window.destroy()
        rule = app.rule_by_id(self.ids[0])
        editor = gui.RuleEditor(app, NDM, app.index[NDM]["controls"][rule["vuln_id"]], rule, lambda *a: None)
        editor.state("normal")
        editor.maxsize(4000, 4000)
        editor.geometry(f"{self.size[0] - 16}x{self.size[1] - 40 - int(45 * self.scaling)}+0+0")  # title, menu
        self.buttons_in_view(editor)
        handoff = gui.AiHandoffDialog(editor)
        self.buttons_in_view(handoff)
        handoff.minsize(1, 1)  # narrow, as wider fonts would make it: the ticks may be cut off, not the buttons
        handoff.geometry(f"{int(500 * self.scaling)}x{handoff.winfo_height()}")
        self.buttons_in_view(handoff)
        handoff.destroy()
        gui.ShareDialog(editor)
        self.assertGreaterEqual(len(self.dialogs), 10)
        editor.destroy()


for (_w, _h), _s in SCREENS:
    def _test(self, size=(_w, _h), scaling=_s):
        self.size, self.scaling = size, scaling
        self.open_everything()
    setattr(WindowSizes, f"test_every_button_is_in_view_{_w}x{_h}_at_{round(_s * 75)}_percent", _test)


class Reviewing(GuiCase):
    def setUp(self):
        super().setUp()
        self.start()
        self.feed(output(["LAB-1", "LAB-2"]))
        self.tab = self.app.assess
        self.open_key = assess.key_of(NDM, NDM_CONTROLS[1]["vuln"])
        self.open_key2 = assess.key_of(RTR, RTR_CONTROLS[0]["vuln"])
        self.pass_key = assess.key_of(NDM, NDM_CONTROLS[0]["vuln"])

    def controls(self):
        return self.app.run["results"]["LAB"]["controls"]

    def select(self, *keys):
        self.tab.res_tree.selection_set(keys)
        self.app.update()

    def comment(self, text):
        gui.text_set(self.tab.comment, text)

    def test_results_and_layout_on_a_small_screen(self):
        self.assertEqual(self.controls()[self.open_key]["recommended"], "open")
        self.assertEqual(self.controls()[self.pass_key]["recommended"], "not_a_finding")
        self.app.update()
        line = self.tab.tk.call("font", "metrics", self.tab.detail.cget("font"), "-linespace")
        self.assertGreaterEqual(self.tab.detail.winfo_height() // line, 8)
        self.assertTrue(self.tab.slim.winfo_ismapped())
        self.tab.open_setup.set(True)
        self.tab.open_devices.set(True)
        self.tab.arrange()
        self.app.update()
        self.assertTrue(self.tab.step2.winfo_ismapped())

    def test_apply_to_several_rows_never_changes_a_result_by_itself(self):
        self.select(self.open_key, self.open_key2)
        self.assertEqual(self.tab.final_var.get(), self.tab.KEEP)
        self.comment("agreed, ticket 1")
        self.tab.apply()
        for k in (self.open_key, self.open_key2):
            self.assertEqual(self.controls()[k]["final"], "open")
            self.assertEqual(self.controls()[k]["reviewer_comment"], "agreed, ticket 1")
        saved = store.load_run(store.list_runs()[0])["results"]["LAB"]["controls"]
        self.assertEqual(saved[self.open_key]["reviewer_comment"], "agreed, ticket 1")

    def test_open_needs_a_comment(self):
        self.select(self.open_key)
        self.tab.apply()
        self.assertEqual(self.said[-1][1], "Reason needed")

    def test_a_teammates_decision_is_not_overwritten(self):
        self.select(self.open_key)
        key = self.open_key
        other = store.load_run(store.list_runs()[0])
        c = other["results"]["LAB"]["controls"][key]
        store.save_decisions(other["id"], "LAB", {key: assess.decision(c, "open", "theirs")}, {key: c.get("token")})
        self.answers["Decided by someone else"] = False
        self.comment("mine")
        self.tab.apply()
        self.assertIn("Decided by someone else", [t for _, t, _ in self.said])
        path = store.list_runs()[0]
        self.assertEqual(store.load_run(path)["results"]["LAB"]["controls"][key]["reviewer_comment"], "theirs")
        self.answers["Decided by someone else"] = True
        self.tab.apply()
        self.assertEqual(store.load_run(path)["results"]["LAB"]["controls"][key]["reviewer_comment"], "mine")

    def test_reset_takes_a_decision_back(self):
        self.select(self.open_key)
        self.comment("x")
        self.tab.apply()
        self.tab.filter_var.set("Everything")
        self.tab.show_results()
        self.select(self.open_key)
        self.tab.reset()
        self.assertTrue(assess.needs_decision(self.controls()[self.open_key]))

    def test_retried_device_is_added_and_decisions_stay(self):
        self.select(self.open_key)
        self.comment("known")
        self.tab.apply()
        run_id = self.app.run["id"]
        self.choose("Add to the current run")
        self.feed(output(["LAB-3"]), "retry.txt")
        self.assertEqual(self.app.run["id"], run_id)
        self.assertEqual(len(self.app.run["devices"]), 3)
        self.assertEqual(self.controls()[self.open_key]["reviewer_comment"], "known")

    def test_new_run_can_bring_the_comments_over(self):
        self.select(self.open_key)
        self.comment("known")
        self.tab.apply()
        self.choose("Start a new run and bring")
        self.feed(output(["LAB-1", "LAB-2"]), "next.txt")
        c = self.controls()[self.open_key]
        self.assertEqual(c["reviewer_comment"], "known")
        self.assertTrue(assess.needs_decision(c))

    def test_cancelled_import_changes_nothing(self):
        before = self.app.run["id"], len(store.list_runs())
        self.choose("no such option")
        self.feed(output(["LAB-9"]), "x.txt")
        self.assertEqual((self.app.run["id"], len(store.list_runs())), before)

    def test_rerun_write_and_open(self):
        self.tab.reevaluate()
        self.tab.reviewer.set("Test Reviewer")
        self.tab.write(True)
        self.assertTrue(list(self.folder.rglob("*_REVIEW_REQUIRED")))
        self.choose(self.app.run["id"])
        self.tab.open_run()
        self.app.update()

    def test_hardening_names_the_missing_site_value(self):
        tab = self.app.harden
        gui.harden.save_fix(self.ids[1], {"low": "banner login <LOGIN_BANNER>", "high": ""}, True)
        self.app.reload()
        tab.group_var.set("LAB")
        tab.mode.set("run")
        tab.generate()
        self.app.update()
        self.assertIn("<LOGIN_BANNER>", tab.info.cget("text"))
        self.assertTrue(tab.values_btn.winfo_manager())
        self.assertTrue(any("NOT_INCLUDED" in p for p in tab.paths))

    def test_typed_text_never_brings_an_old_result_back(self):
        """A rule was corrected and the run evaluated again while a comment stood in the box."""
        self.select(self.open_key)
        self.comment("typed, not applied")
        self.tab.remember_unapplied()
        store.modify_rule(self.ids[1], lambda r: r["pass_logic"]["conditions"][0].update(text="hostname"))
        self.app.load_data()
        self.tab.filter_var.set("Everything")
        self.tab.reevaluate()
        self.select(self.pass_key)
        self.select(self.open_key)
        self.assertEqual(self.controls()[self.open_key]["recommended"], "not_a_finding")
        self.assertEqual(self.tab.final_var.get(), "Not a Finding")
        self.assertEqual(gui.text_get(self.tab.comment).strip(), "typed, not applied")

    def test_text_for_several_rows_stays_with_them(self):
        self.tab.filter_var.set("Everything")
        self.tab.show_results()
        self.select(self.open_key, self.open_key2)
        self.comment("for these two")
        self.select(self.pass_key)
        self.select(self.pass_key, self.open_key)
        self.assertEqual(gui.text_get(self.tab.comment).strip(), "")
        self.assertEqual(self.tab.unapplied_count(), 2)
        self.select(self.open_key, self.open_key2)
        self.assertEqual(gui.text_get(self.tab.comment).strip(), "for these two")
        self.tab.apply()
        self.assertEqual(self.tab.unapplied_count(), 0)

    def test_a_dropdown_does_not_follow_the_mouse_wheel(self):
        for event in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.assertEqual(self.app.bind_class("TCombobox", event), "")

    def test_a_pasted_sample_stays_when_its_command_is_renamed(self):
        rule = self.app.rule_by_id(self.ids[0])
        ed = gui.RuleEditor(self.app, NDM, self.app.index[NDM]["controls"][rule["vuln_id"]], rule, lambda *a: None)
        gui.text_set(ed.sample_text, "hostname X")
        ed.store_sample()
        with mock.patch.object(ed, "commands", lambda: ["show running-config all"]):
            ed.commands_changed()
            self.assertEqual(ed.sample, {"show running-config all": "hostname X"})
        ed.release()
        ed.destroy()

    def test_the_editor_can_save_after_its_opener_closed(self):
        rule = self.app.rule_by_id(self.ids[0])
        opener = gui.tk.Toplevel(self.app)
        label = gui.ttk.Label(opener)
        ed = gui.RuleEditor(self.app, NDM, self.app.index[NDM]["controls"][rule["vuln_id"]], rule,
                            lambda *a: label.configure(text="saved"))
        opener.destroy()
        ed.close()
        ed.tell_opener()

    def test_a_teammates_fix_is_not_overwritten(self):
        tab, rid = self.app.fixes, self.ids[0]
        gui.harden.save_fix(rid, {"low": "ntp server 192.0.2.1", "high": ""}, False)
        self.app.reload()
        tab.show_var.set(tab.SHOW[2])
        tab.used_only.set(False)
        tab.refresh()
        tab.tree.selection_set(rid)
        self.app.update()
        self.assertEqual(tab.boxes()["low"], "ntp server 192.0.2.1")
        gui.text_set(tab.fix_low, "ntp server 192.0.2.3")
        gui.harden.save_fix(rid, {"low": "ntp server 192.0.2.2", "high": ""}, False)
        tab.save(reviewed=True)
        self.app.update()
        self.assertIn("Changed by someone else", [t for _, t, _ in self.said])
        self.assertEqual(self.app.rule_by_id(rid)["fix"]["low"], "ntp server 192.0.2.2")
        self.assertEqual(tab.boxes()["low"], "ntp server 192.0.2.2")
        self.assertIn("192.0.2.3", self.app.clipboard_get())
        gui.text_set(tab.fix_low, "{each failing port}\n shutdown")
        tab.save(reviewed=True)
        self.assertEqual(self.said[-1][0], "showerror")

    # -- second review round
    def test_a_run_that_cannot_be_saved_leaves_the_old_one(self):
        before = self.app.run["id"]
        self.choose("Start a new run")
        with mock.patch.object(store, "save_run", side_effect=OSError("disk full")):
            self.feed(output(["LAB-7"]), "x.txt")
        self.assertEqual(self.app.run["id"], before)
        self.assertIn("disk full", self.said[-1][2])
        self.assertEqual(len(self.tab.dev_tree.get_children()), 2)

    def test_a_teammates_comment_is_brought_over_too(self):
        key, other = self.open_key, store.load_run(store.list_runs()[0])
        c = other["results"]["LAB"]["controls"][key]
        store.save_decisions(other["id"], "LAB", {key: assess.decision(c, "open", "theirs")}, {key: c.get("token")})
        self.choose("Start a new run and bring")
        self.feed(output(["LAB-1", "LAB-2"]), "next.txt")
        self.assertEqual(self.controls()[key]["reviewer_comment"], "theirs")

    def test_undo_does_not_bring_back_another_text(self):
        gui.text_set(self.tab.comment, "one")
        gui.text_set(self.tab.comment, "two")
        try:
            self.tab.comment.edit_undo()
        except gui.tk.TclError:
            pass  # nothing to undo
        self.assertEqual(gui.text_get(self.tab.comment).strip(), "two")

    def test_a_result_for_several_rows_is_not_kept_when_a_rule_changed(self):
        self.tab.filter_var.set("Everything")
        self.tab.show_results()
        self.select(self.open_key, self.open_key2)
        self.comment("both open")
        self.tab.final_var.set("Open")
        self.select(self.pass_key)
        store.modify_rule(self.ids[1], lambda r: r["pass_logic"]["conditions"][0].update(text="hostname"))
        self.app.load_data()
        self.tab.reevaluate()
        self.select(self.open_key, self.open_key2)
        self.assertEqual(self.tab.final_var.get(), self.tab.KEEP)
        self.assertEqual(gui.text_get(self.tab.comment).strip(), "both open")

    def test_not_applied_text_can_be_found_and_does_not_linger(self):
        self.tab.filter_var.set("Everything")
        self.tab.show_results()
        self.select(self.open_key, self.open_key2)
        self.comment("for these two")
        self.select(self.pass_key)
        self.tab.filter_var.set("Typed but not applied")
        self.tab.show_results()
        self.assertEqual(set(self.tab.res_tree.get_children()), {self.open_key, self.open_key2})
        for key in (self.open_key, self.open_key2):  # each applied by itself
            self.select(key)
            self.comment("single")
            self.tab.apply()
        self.assertEqual(self.tab.unapplied_count(), 0)

    def test_after_no_the_teammates_decision_is_shown(self):
        key, other = self.open_key, store.load_run(store.list_runs()[0])
        c = other["results"]["LAB"]["controls"][key]
        self.select(key)
        self.comment("mine")
        store.save_decisions(other["id"], "LAB", {key: assess.decision(c, "open", "theirs")}, {key: c.get("token")})
        self.answers["Decided by someone else"] = False
        self.tab.apply()
        self.assertEqual(self.controls()[key]["reviewer_comment"], "theirs")
        self.assertEqual(gui.text_get(self.tab.comment).strip(), "mine")

    def test_one_group_that_fails_does_not_hide_the_others(self):
        store.save_group({"id": "TWO", "description": "", "patterns": ["TWO-*"], "stigs": [NDM], "rule_choices": {}})
        self.app.reload()
        self.choose("Start a new run")
        self.feed(output(["LAB-1", "TWO-1"]), "two.txt")
        self.tab.reviewer.set("Test Reviewer")
        real = assess.write_package

        def write(run, group, *a, **k):
            if (group if isinstance(group, str) else group["id"]) == "LAB":
                raise OSError("file is open")
            return real(run, group, *a, **k)
        with mock.patch.object(assess, "write_package", write):
            self.tab.write(True)
        self.app.update()
        text = "\n".join(str(m) for _, _, m in self.said)
        self.assertIn("LAB: NOT WRITTEN - file is open", text)
        self.assertIn("1 other package(s) were written", text)

    def test_a_site_value_that_exists_is_not_emptied(self):
        store.set_site_value("NTP_1", "192.0.2.10")
        self.patch(gui, "ask_text", lambda *a, **k: "ntp_1")
        self.on_dialog = lambda d: (d.new(), d.update())
        gui.SiteValuesDialog(self.app)
        self.assertEqual(store.load_settings()["site_values"]["NTP_1"], "192.0.2.10")

    def test_a_deleted_rules_fix_is_not_lost_silently(self):
        tab, rid = self.app.fixes, self.ids[0]
        gui.harden.save_fix(rid, {"low": "ntp server 192.0.2.1", "high": ""}, False)
        self.app.reload()
        tab.show_var.set(tab.SHOW[2])
        tab.used_only.set(False)
        tab.refresh()
        tab.tree.selection_set(rid)
        self.app.update()
        gui.text_set(tab.fix_low, "ntp server 192.0.2.3")
        store.rule_path(rid).unlink()
        tab.save(reviewed=False)
        self.assertIn("Rule deleted", [t for _, t, _ in self.said])
        self.assertIn("192.0.2.3", self.app.clipboard_get())

    def editor(self, rule=True, n=0):
        r = self.app.rule_by_id(self.ids[n]) if rule else None
        vuln = r["vuln_id"] if r else NDM_CONTROLS[5]["vuln"]
        ed = gui.RuleEditor(self.app, NDM, self.app.index[NDM]["controls"][vuln], r, lambda *a: None)
        self.app.update()
        return ed

    def test_closing_the_editor_asks_about_typed_text(self):
        self.answers["Close"] = False
        ed = self.editor(rule=False)
        gui.text_set(ed.sample_text, "hostname X")
        ed.cancel()
        self.assertTrue(ed.winfo_exists())
        gui.text_set(ed.cmd_text, "show version\nshow clock")  # two commands at once: the sample goes to the first
        ed.commands_changed()
        self.assertEqual(ed.sample.get("show version", "").strip(), "hostname X")
        ed.close()

        ed = self.editor()
        ai = gui.AiHandoffDialog(ed)
        gui.text_set(ai.reply, "an answer")
        ai.close()
        self.assertTrue(ai.winfo_exists())
        ed.cancel()
        self.assertTrue(ed.winfo_exists())
        self.answers["Save"] = False
        saved = store.load_json(store.rule_path(self.ids[0]), None)
        ed.save()
        self.assertEqual(store.load_json(store.rule_path(self.ids[0]), None), saved)
        ed.close()

    def test_an_untouched_editor_closes_without_asking(self):
        for rule in (True, False):
            self.said.clear()
            ed = self.editor(rule)
            ed.cancel()
            self.assertFalse(ed.winfo_exists())
            self.assertEqual(self.said, [])

    def test_escape_asks_before_dropping_a_changed_condition(self):
        self.answers["Condition"] = False
        left = []

        def change(d):
            d.cancel() if self.quiet else (next(iter(d.v.values())).set("other"), d.cancel())
            left.append(bool(d.winfo_exists()))
        self.on_dialog = change
        for self.quiet in (True, False):
            gui.ConditionDialog(self.app, ["show running-config"], condition(check="has", text="a"))
        self.assertEqual(left, [False, True])

    def test_changed_check_banner_fits_and_mark_reviewed_is_no_edit(self):
        store.modify_rule(self.ids[0], lambda r: r.update(check_hash="old"))
        self.app.reload()
        for size in ((1280, 720), (1093, 614)):
            self.size = size
            ed = self.editor()
            ed.state("normal")
            ed.maxsize(4000, 4000)
            ed.geometry(f"{size[0] - 16}x{size[1] - 80}+0+0")
            ed.update()
            self.buttons_in_view(ed)
            line = ed.tk.call("font", "metrics", ed.sample_text.cget("font"), "-linespace")
            self.assertGreaterEqual(ed.sample_text.winfo_height() // line, 8, size)
            if size == (1280, 720):
                ed.close()
        ed._mark_reviewed()
        self.said.clear()
        ed.cancel()
        self.assertEqual(self.said, [])

    def test_only_one_extra_part_on_a_short_screen(self):
        self.tab.open_setup.set(True)
        self.tab.open_one(self.tab.open_devices)
        self.tab.open_devices.set(True)
        self.tab.open_one(self.tab.open_setup)
        self.assertFalse(self.tab.open_setup.get())
        self.assertFalse(self.tab.step2.winfo_manager())


class Starting(GuiCase):
    def test_damaged_newest_run_is_skipped(self):
        app = self.start()
        self.feed(output(["LAB-1"]))
        good = app.run["id"]
        self.stop(app)
        bad = store.run_path("29991231-000000-000")
        bad.parent.mkdir(parents=True, exist_ok=True)
        bad.write_text('{"id": "2999', encoding="utf-8")
        app = self.start()
        self.assertEqual(app.run["id"], good)
        app.warn_unreadable()
        self.assertIn(bad.name, self.said[-1][2])

    def test_drift_condition_can_be_copied_from_a_sample(self):
        app = self.start()
        sample = "line vty 0 4\n transport input ssh\n exec-timeout 5 0\nline vty 5 15\n transport input none\nend"
        seen = {}

        def use(d):
            if d.title() != "Condition":
                return
            self.choose("line vty 0 4")
            d.fill_baseline()
            d.ok()
            seen["result"] = d.result
        self.on_dialog = use
        gui.ConditionDialog(app, ["show running-config"], condition(
            scope="every", section="line vty", section_how="starts with", check="exact"),
            sample={"show running-config": sample})
        self.assertEqual(seen["result"]["text"], "transport input ssh\nexec-timeout 5 0")
        self.assertEqual(seen["result"]["order"], "any")
        self.assertNotIn("order", condition())


if __name__ == "__main__":
    unittest.main()
