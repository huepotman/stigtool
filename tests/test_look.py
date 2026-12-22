"""The step line, the markers in the lists and the tooltips."""
import tkinter as tk
import unittest
from unittest import mock
from tkinter import ttk

import test_gui as base
import gui
import look
import store


class Look(base.GuiCase):
    def kinds(self):
        steps, now = self.app.steps.state_of()
        return [k for k, _ in steps], [t for _, t in steps], now

    def loaded(self):
        app = self.start()
        self.feed(base.output(["LAB-1"]))
        return app

    def test_steps_from_collecting_to_writing(self):
        app = self.start()
        app.run = None
        self.assertEqual(self.kinds()[2], 0)
        app.assess.waiting = True
        self.assertEqual(self.kinds()[2], 1)
        app.assess.waiting = False
        self.feed(base.output(["LAB-1"]))
        kinds, texts, now = self.kinds()
        self.assertEqual((kinds[0], now), ("good", 2))
        self.assertIn("to decide", texts[2])
        app.assess.waiting = True  # a script was copied again while results still need a decision
        self.assertEqual(self.kinds()[0], ["good", "now", "empty", "empty"])

    def test_a_change_after_writing_is_noticed(self):
        app = self.loaded()
        gid = app.assess.group_var.get()
        app.assess.wrote[app.run["id"], gid] = (app.assess.fingerprint(gid), True)
        self.assertNotIn("changed", self.kinds()[1][3])
        next(iter(app.run["results"][gid]["controls"].values()))["final"] = "not_applicable"
        kinds, texts, _ = self.kinds()
        self.assertEqual((kinds[3], texts[3]), ("warn", "Write (write again: LAB)"))
        app.assess.wrote[app.run["id"], gid] = (app.assess.fingerprint(gid), False)
        self.assertEqual(self.kinds()[1][3], "Write (written, not finished)")

    def test_out_of_date_results_are_not_ticked(self):
        app = self.loaded()
        app.assess.stale_bar.pack(before=app.assess.run_paned)
        kinds, texts, _ = self.kinds()
        self.assertEqual((kinds[2], texts[2]), ("warn", "Review (out of date)"))

    def test_failed_devices_come_first_and_the_step_shows_them(self):
        app = self.start()
        self.feed(base.output(["LAB-1"]) + "\nLAB-2 (192.0.2.2):\n\nConnection timed out\n" + base.BAR + "\n")
        kinds, texts, now = self.kinds()
        self.assertEqual((kinds[1], now), ("warn", 1))
        self.assertIn("1 failed", texts[1])
        app.steps.go(1)
        self.assertIn(str(app.assess.dev_pane), app.assess.run_paned.panes())

    def test_the_steps_fit_a_narrow_window(self):
        app = self.loaded()
        app.state("normal")
        for width in (1300, 960, 760):
            app.geometry(f"{width}x600+0+0")
            for _ in range(5):
                app.update()
            last = app.steps.buttons[-1]
            self.assertLessEqual(last.winfo_rootx() + last.winfo_reqwidth(), app.winfo_rootx() + app.winfo_width(), width)

    def test_a_window_closes_after_the_mouse_was_on_a_button(self):
        app = self.start()
        win = tk.Toplevel(app)
        b = ttk.Button(win, text="Save as a test...")
        b.pack()
        app.update()
        b.event_generate("<Enter>")
        self.assertTrue(app.tips.job)
        b.event_generate("<Leave>")
        self.assertFalse(app.tips.job)
        win.destroy()
        self.assertFalse(win.winfo_exists())

    def test_a_tooltip_goes_with_a_key_or_a_refresh(self):
        app = self.loaded()
        tree, tips = app.assess.res_tree, app.tips
        tips.usable = lambda w: True
        for undo in (lambda: app.event_generate("<KeyPress-Shift_L>"), lambda: tree.delete(*tree.get_children())):
            row = tree.get_children()[0]
            tips.about = None
            tips.later(tree, ("x",), lambda: tree.set(row, "title") if tree.exists(row) else "")
            tips.show(tree, lambda: tree.set(row, "title") if tree.exists(row) else "")
            self.assertTrue(tips.window)
            text = tree.set(row, "title")
            undo()
            app.update()
            if tips.window:
                tips.watch(tree, lambda: tree.set(row, "title") if tree.exists(row) else "", text)
            self.assertFalse(tips.window)

    def test_the_sidebar_picks_the_page_and_follows_it(self):
        app = self.loaded()
        app.side.buttons["groups"].invoke()
        app.update()
        self.assertEqual(app.nametowidget(app.nb.select()), app.groups)
        self.assertEqual((app.title_label.cget("text"), app.mode.get()), ("Device groups", "setup"))
        app.go_to(app.assess)
        app.update()
        self.assertEqual((app.page.get(), app.mode.get()), ("assess", "run"))
        for width, text in ((1000, "2 Groups"), (1700, "  2 Device groups")):
            app.side.fit(width)
            self.assertEqual(app.side.buttons["groups"].cget("text"), text)

    def test_a_result_chip_filters_the_list(self):
        app = self.loaded()
        tab = app.assess
        for text in [n for n, b in tab.chip.items() if b.winfo_manager()]:
            tab.chip[text].invoke()
            app.update()
            count = int(tab.chip[text].cget("text").split()[-1])
            self.assertEqual(len(tab.res_tree.get_children()), count, text)
            self.assertIn(text, tab.FILTERS)

    def test_text_can_be_read_in_both_looks(self):
        def light(colour):
            parts = [int(colour[k:k + 2], 16) / 255 for k in (1, 3, 5)]
            return sum(w * (c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4)
                       for w, c in zip((.2126, .7152, .0722), parts))
        pairs = {(ink, on) for ink in ("INK", "MUTED") for on in (
            "BG", "FIELD", "SIDE_BG", "HOVER", "QUIET_BG", "INFO_BG", "GROUP_BG", "SUBGROUP_BG", "STRIPE", "CHOSEN")}
        pairs |= {(ink, on) for ink in ("HEADING", "GOOD", "BAD", "WARN") for on in ("BG", "FIELD", "SUBGROUP_BG", "CHOSEN")}
        pairs |= {("INK", on) for on in ("PRESSED", "NOTE_BG", "BAD_BG", "WARN_BG", "PICKED", "HERE_BG", "DEL_BG", "INS_BG",
                                         "FINDING_BG", "FOUND_BG", *look.SAMPLE)}
        pairs |= {("WARN", "WARN_BG"), ("GOOD", "GOOD_BG"), ("ON_ACCENT", "ACCENT"), ("ON_ACCENT", "ACCENT_HOVER"),
                  ("ON_ACCENT", "ACCENT_PRESSED"), ("HEADING", "INFO_BG"), ("HEADING", "PRESSED")}
        both = {**look.COLOURS, **look.SAMPLE}
        for n, name in enumerate(look.LOOKS):
            for ink, on in sorted(pairs):
                a, b = sorted((light(both[ink][n]), light(both[on][n])))
                self.assertGreaterEqual((b + .05) / (a + .05), 4.5, f"{name}: {ink} on {on}")

    def test_changing_the_look_goes_on_where_you_were(self):
        app = self.loaded()
        run = app.run["id"]
        app.assess.filter_var.set("Open")
        app.assess.reviewer.set("Test Reviewer")
        app.assess.waiting = True
        app.go_to(app.groups)
        app.update()
        app.look_var.set("light" if look.LOOK == "dark" else "dark")
        other = app.look_var.get()
        app.change_look()
        with self.assertRaises(tk.TclError):
            app.winfo_exists()  # closed: main.py opens the next one
        self.assertEqual(app.again["assess"]["filter"], "Open")
        after = gui.App(app.again)
        self.addCleanup(self.stop, after)
        after.update()
        self.assertEqual((look.LOOK, gui.BG, after.cget("background")), (other, look.BG, look.BG))
        self.assertEqual((after.page.get(), after.run["id"], after.look_var.get()), ("groups", run, other))
        self.assertEqual((after.assess.filter_var.get(), after.assess.reviewer.get(), after.assess.waiting),
                         ("Open", "Test Reviewer", True))

    def test_changing_the_look_before_anything_is_set_up(self):
        store.use_root(self.folder / "new")
        store.ensure_folders()
        store.save_my_view({"quick_start_seen": True})
        app = self.start()
        app.look_var.set("light" if look.LOOK == "dark" else "dark")
        app.change_look()
        after = gui.App(app.again)
        self.addCleanup(self.stop, after)
        after.update()
        self.assertEqual(after.page.get(), app.again["page"])

    def test_the_window_stays_in_its_place(self):
        app = self.loaded()
        app.geometry("900x600+60+40")
        app.update()
        before = app.geometry()
        app.look_var.set("light" if look.LOOK == "dark" else "dark")
        app.change_look()
        after = gui.App(app.again)
        self.addCleanup(self.stop, after)
        after.update()
        self.assertEqual(after.geometry(), before)

    def test_the_look_stays_when_the_shared_folder_is_gone(self):
        app = self.loaded()
        before = look.LOOK
        app.look_var.set("light" if before == "dark" else "dark")
        with mock.patch.object(store.paths, "data", store.paths.data / "gone"):
            app.change_look()
        self.assertTrue(app.winfo_exists())
        self.assertEqual((self.said[-1][0], app.look_var.get(), app.again), ("showerror", before, None))

    def test_a_damaged_view_file_does_not_stop_the_tool(self):
        path = store.paths.logs / "my_view.json"
        for text in ("[]", "null", '{"wrote": null, "look": 7}', '{"wrote": [[1]]}', "{"):
            path.write_text(text, encoding="utf-8")
            self.stop(self.start())

    def test_the_look_stays_when_the_user_keeps_unsaved_work(self):
        app = self.loaded()
        before = look.LOOK
        app.assess.res_tree.selection_set(app.assess.res_tree.get_children()[0])
        app.update()
        app.assess.comment.insert("1.0", "not applied yet")
        self.answers["Change the colours?"] = False
        app.look_var.set("light" if before == "dark" else "dark")
        app.change_look()
        self.assertTrue(app.winfo_exists())
        self.assertIn("not applied", self.said[-1][2])
        self.assertEqual((app.look_var.get(), app.again, store.load_my_view()["look"]), (before, None, before))

    def test_what_is_chosen_or_marked_can_be_read(self):
        app = self.start()
        style = ttk.Style(app)
        for state in ((), ("readonly",), ("readonly", "focus"), ("focus",)):
            for kind in ("TCombobox", "TEntry"):
                self.assertEqual(style.lookup(kind, "foreground", state), look.INK, (kind, state))
        for box in (gui.diff_text_widget(app), app.fixes.fix_low):  # selected text on lines with a colour of their own
            self.assertEqual(box.tag_names()[-1], "sel")

    def test_the_keyboard_opens_the_menus(self):
        app = self.start()
        buttons = app.menu_bar.winfo_children()
        self.assertEqual([b.cget("text") for b in buttons], ["File", "Assessment", "Rules", "Team settings", "View", "Help"])
        for b in buttons:
            self.assertTrue(b.bind("<Down>") and b.bind("<Return>") and app.bind(f"<Alt-{b.cget('text')[0].lower()}>"))

    def test_asking_for_a_line_of_text(self):
        app = self.start()

        def answer(dialog):
            box = next(w for w in dialog.winfo_children() if isinstance(w, ttk.Entry))
            box.insert(0, "good config")
            dialog.event_generate("<Return>")
        self.on_dialog = answer
        self.assertEqual(gui.ask_text(app, "Save test", "Name this test:"), "good config")
        self.on_dialog = lambda d: d.event_generate("<Escape>")
        self.assertIsNone(gui.ask_text(app, "Save test", "Name this test:"))

    def test_the_chip_and_the_list_agree_after_a_decision_on_a_check_without_a_rule(self):
        app = self.loaded()
        tab = app.assess
        tab.chip["Not automated (no rule)"].invoke()
        app.update()
        tab.final_var.set("Not a Finding")
        tab.comment.insert("1.0", "checked by hand")
        tab.apply()
        app.update()
        self.assertEqual(int(tab.chip["Not automated (no rule)"].cget("text").split()[-1]), 68)
        self.assertEqual(len(tab.res_tree.get_children()), 68)

    def test_a_narrow_list_keeps_the_vuln_id_whole(self):
        app = self.loaded()
        app.geometry("800x560")
        app.update()
        tree = app.assess.res_tree
        cid = next(c for c in tree["columns"] if tree.heading(c, "text") == "Vuln ID")
        self.assertEqual(tree.column(cid, "width"), next(w for c, w, _ in tree.design if c == cid))

    def test_chips_left_out_are_not_reached_with_the_arrow_keys(self):
        app = self.loaded()
        app.geometry("800x560")
        app.update()
        for b in app.assess.chip.values():
            self.assertEqual(b.instate(["disabled"]), not b.winfo_manager())

    def test_every_tooltip_belongs_to_a_button(self):
        with open(gui.__file__, encoding="utf-8") as f:
            source = f.read()
        for text in gui.TIPS:
            self.assertGreater(source.count(f'"{text}'), 1, text)

    def test_rows_have_a_marker_and_stripes_that_survive_sorting(self):
        app = self.start()
        frame, tree = gui.make_tree(app, [("a", "A", 60), ("b", "B", 60)])
        gui.color_tags(tree, {"open": "bad", "not_a_finding": "good"})
        for i in range(6):
            tree.insert("", "end", iid=str(i), tags=("open" if i % 2 else "not_a_finding",), values=(9 - i, "x"))
        app.update()

        def odd():
            return ["odd" in tree.item(i, "tags") for i in tree.get_children()]
        self.assertEqual(odd(), [False, True] * 3)
        app.tk.call(*app.tk.splitlist(tree.heading("a", "command")))
        app.update()
        self.assertEqual(tree.get_children()[0], "5")
        self.assertEqual(odd(), [False, True] * 3)
        self.assertTrue(tree.tag_configure("open", "image"))
        self.assertEqual(len({str(gui.draw_marker(tree, k)) for k in set(gui.STATUS_ROW.values())}),
                         len(set(gui.STATUS_ROW.values())))


for _name in [n for n in dir(base.GuiCase) if n.startswith("test_")]:
    setattr(Look, _name, None)

if __name__ == "__main__":
    unittest.main()
