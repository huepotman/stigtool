"""Walks through the whole program: every screen and dialog is opened, and every button, menu entry, tick box, list,
field and key in it is used - with 'Yes' and with 'No' to every question, on an empty install and with data. Nothing
may raise an error, leave the program blocked, or lose the main window."""
import json
import tkinter as tk
import unittest
from tkinter import filedialog, simpledialog, ttk
from unittest import mock

from test_gui import NDM, RTR, GuiCase, condition, gui, output, store

import harden
from make_checklists import CKLB

LOG = []  # what was used and which messages and dialogs came of it
KEYS = ("<Tab>", "<Return>", "<Escape>", "<Control-s>", "<Control-Return>", "<Delete>", "<F5>", "<Control-z>")


def tree_of(widget):
    """Every widget inside, by a path that is the same in a freshly opened copy of the window."""
    out, stack = [], [(widget, ())]
    while stack:
        w, path = stack.pop()
        out.append((path, w))
        for n, child in enumerate(w.winfo_children()):
            if not isinstance(child, tk.Toplevel):
                stack.append((child, path + (n,)))
    return out


def at(widget, path):
    for n in path:
        widget = widget.winfo_children()[n]
    return widget


class Walk(GuiCase):
    size = (1366, 768)

    def setUp(self):
        super().setUp()
        self.depth = 0
        self.saved = self.folder / "picked.json"
        self.patch(gui, "open_folder", lambda path: None)
        self.patch(simpledialog, "askstring", lambda *a, **k: self.typed)
        self.patch(filedialog, "askopenfilename", lambda **k: self.file)
        self.patch(filedialog, "askopenfilenames", lambda **k: [self.file] if self.file else [])
        self.patch(filedialog, "asksaveasfilename", lambda **k: str(self.saved) if self.file else "")
        self.typed, self.file = "NAME_1", ""

    def yes(self, value):
        for name in ("askyesno", "askokcancel"):
            self.patch(gui.messagebox, name, lambda title=None, message=None, **k: (
                self.said.append((name, title, message)), value and title != "Close the tool?")[-1])
        self.pick = value

    def with_data(self):
        app = self.start()
        store.modify_rule(self.ids[1], lambda r: r.update(
            fix={"low": "banner login ^C\n<DOD_BANNER>\n^C\nntp server <NTP_9>", "high": ""},
            tests=[{"name": "good", "expected": "not_a_finding",
                    "outputs": {"show running-config": "banner login ^C"}}]))
        rule = app.rule_by_id(self.ids[1])
        draft = {**store.load_json(store.rule_path(rule["id"]), None), "id": "R-900001", "state": "draft",
                 "name": "a draft", "is_default": False}
        store.save_rule(draft, check=False)
        r = store.load_json(store.rule_path(self.ids[1]), None)
        harden.save_fix(r["id"], r["fix"], True)
        store.set_site_value("NTP_8", "192.0.2.8")
        store.add_known_devices({"LAB-9": "192.0.2.9", "OTHER-1": "192.0.2.77"})
        # a newer release of one STIG, with a changed check
        data = json.loads(CKLB.read_text(encoding="utf-8-sig"))
        stig = data["stigs"][0]
        stig["release_info"] = "Release: 99 Benchmark Date: 01 Jan 2030"
        stig["rules"][0]["check_content"] += "\nAlso this."
        newer = self.folder / "newer.cklb"
        newer.write_text(json.dumps(data), encoding="utf-8")
        app.reload()
        self.feed(output(["LAB-1", "LAB-2", "OTHER-1"]))
        store.import_template(newer)
        app.reload()
        app.assess.reviewer.set("Test Reviewer")
        self.save_state()
        return app

    # Each click may change the shared data; the next one starts from the same state again
    def save_state(self):
        import shutil
        shutil.rmtree(self.folder.parent / (self.folder.name + "-copy"), ignore_errors=True)
        self.copy = shutil.copytree(self.folder / "data", self.folder.parent / (self.folder.name + "-copy"))
        self.addCleanup(shutil.rmtree, self.copy, ignore_errors=True)
        self.run = self.app.run and self.app.run["id"]

    def restore(self):
        import os
        import shutil
        import stat
        def writable(f, path, _):
            os.chmod(path, stat.S_IWRITE)
            f(path)
        shutil.rmtree(self.folder / "data", onerror=writable)
        shutil.copytree(self.copy, self.folder / "data")
        store._file_cache.clear()
        store._unreadable.clear()
        self.app.assess.forget()
        self.app.run = None
        if self.run:
            path = store.run_path(self.run)
            self.app.set_run(store.load_run(path), path.stat().st_mtime)
        self.app.fixes.loaded = None
        self.app.reload()

    def visit(self, window):
        """A modal dialog opened: fill it in, then answer it with its main button (yes) or close it (no)."""
        window.update()
        self.dialogs.append(window.title())
        self.depth += 1
        try:
            if self.pick and self.depth < 4:
                buttons = [w for _, w in tree_of(window) if isinstance(w, ttk.Button)]
                first = next((b for b in buttons if str(b.cget("text")) in ("OK", "Save", "Add", "Save group")), None)
                if first:
                    first.invoke()
        finally:
            self.depth -= 1
        if window.winfo_exists():
            window.destroy()

    def close_all(self):
        for w in list(self.app.winfo_children()):
            if isinstance(w, tk.Toplevel):
                if isinstance(w, gui.RuleEditor):
                    w.release()
                w.destroy()
        self.app.update()

    def check(self, what):
        self.app.update()
        self.assertEqual(self.errors, [], what)
        self.assertTrue(self.app.winfo_exists(), what)

    def use(self, w):
        """[(name, action)] for everything a person can do with this widget."""
        out = []
        if not isinstance(w, tk.Menu) and not w.winfo_ismapped():
            return out  # not on screen now, so nobody can use it
        if isinstance(w, (ttk.Button, ttk.Checkbutton, ttk.Radiobutton, tk.Button, tk.Checkbutton, tk.Radiobutton)):
            out.append(("click", lambda w: w.invoke()))
        elif isinstance(w, tk.Menu):
            for i in range((w.index("end") if w.index("end") is not None else -1) + 1):
                if w.type(i) in ("command", "checkbutton", "radiobutton") and w.entrycget(i, "state") != "disabled" \
                        and w.entrycget(i, "label") != "Exit":
                    out.append((w.entrycget(i, "label"), lambda w, i=i: w.invoke(i)))
        elif isinstance(w, ttk.Combobox):
            for i in range(min(len(w["values"]), 9)):
                out.append((f"choice {i}", lambda w, i=i: (w.current(i), w.event_generate("<<ComboboxSelected>>"))))
        elif isinstance(w, ttk.Entry):
            out.append(("type", lambda w: (w.insert("end", "x"), w.event_generate("<Return>"))))
        elif isinstance(w, tk.Text):
            out.append(("type", lambda w: (w.insert("end", "show version"), w.event_generate("<KeyRelease>"))))
        elif isinstance(w, ttk.Treeview):
            def rows(w):
                stack, found = list(w.get_children()), []
                while stack:
                    r = stack.pop(0)
                    found.append(r)
                    stack = list(w.get_children(r)) + stack
                return found
            for i in range(min(len(rows(w)), 4)):
                out.append((f"row {i}", lambda w, i=i: (w.selection_set(rows(w)[i:i + 1]), w.focus(rows(w)[i]))))

            def double(w):
                r = rows(w)
                if r:
                    w.see(r[-1])
                    w.update()
                    x, y, _, h = w.bbox(r[-1]) or (5, 5, 5, 5)
                    w.selection_set(r[-1])
                    for _ in range(2):
                        w.event_generate("<ButtonPress-1>", x=x + 30, y=y + h // 2)
                        w.event_generate("<ButtonRelease-1>", x=x + 30, y=y + h // 2)
            out.append(("double-click", double))
            for c in w["columns"]:
                cmd = w.heading(c)["command"]
                if cmd:
                    out.append((f"sort {c}", lambda w, cmd=cmd: w.tk.call(cmd)))
        return out

    def walk(self, name, screens):
        """screens()[name]() opens the window (or tab) to use; it is opened again for every single thing in it."""
        openers = screens()
        def fresh():
            self.close_all()
            self.restore()
            window = openers[name]()
            self.app.update()
            for _, t in tree_of(window):  # something is selected, as it would be for a person
                if isinstance(t, ttk.Treeview) and t.get_children() and not t.selection():
                    r = t.get_children()[0]
                    while t.get_children(r):
                        t.item(r, open=True)
                        r = t.get_children(r)[0]
                    t.selection_set(r)
            self.check(name + ": opening")
            return window
        window = fresh()
        todo = [(path, i, what) for path, w in tree_of(window) for i, (what, _) in enumerate(self.use(w))]
        self.assertTrue(todo, name)
        for path, i, what in todo:
            window = fresh()
            try:
                w = at(window, path)
                actions = self.use(w)
            except IndexError:
                continue  # this copy of the window has no such part
            if i >= len(actions) or not w.winfo_exists():
                continue
            label = f"{name} > {w.winfo_class()} {self.text_of(w)!r} > {what} (answers: {self.pick})"
            try:
                actions[i][1](w)
            except tk.TclError as e:
                self.fail(f"{label}: {e}")
            self.check(label)
            self.used += 1
            LOG.append((label, [m for m in self.said], list(self.dialogs)))
            self.said.clear()
            self.dialogs.clear()
        # A new start for the keys: without a window manager, forcing the focus on to a window crashes Tk itself (8.6.14)
        # when many windows and dialogs were opened and closed before it. The program never forces it.
        self.close_all()
        self.restore()
        self.stop(self.app)
        self.start()
        openers = screens()
        for key in KEYS:
            window = fresh()
            inputs = [w for _, w in tree_of(window) if isinstance(w, (ttk.Entry, tk.Text, ttk.Treeview, ttk.Combobox))
                      and w.winfo_ismapped()][:6]
            for n in range(len(inputs)):
                if inputs[n].winfo_exists():
                    if self.app.focus_get() is None:  # no window manager to hand out the focus
                        window.winfo_toplevel().focus_force()
                        self.app.update()
                    inputs[n].focus_set()
                    self.app.update()
                    self.focused += self.app.focus_get() is inputs[n]
                if inputs[n].winfo_exists():
                    inputs[n].event_generate(key)
                self.check(f"{name} > {key} in {inputs[n]}")
        self.close_all()

    @staticmethod
    def text_of(w):
        try:
            return str(w.cget("text"))
        except tk.TclError:
            return ""

    used = focused = 0

    def tab(self, name):
        mode = "run" if name in ("assess", "harden") else "setup"

        def opener():
            app = self.app
            app.mode.set(mode)
            app.show_mode()
            app.nb.select(getattr(app, name))
            return getattr(app, name)
        return opener

    def not_modal(self, make):
        """Open a modal dialog and keep it open for the walk."""
        with mock.patch.object(tk.Misc, "wait_window", lambda self, window=None: None):
            w = make()
        try:
            w.grab_release()
        except (AttributeError, tk.TclError):
            pass
        return w

    def screens(self):
        ndm = self.app.index[NDM]["controls"]
        app = self.app

        def editor(rule=True):
            r = app.rule_by_id(self.ids[1]) if rule else None
            vuln = r["vuln_id"] if r else list(ndm)[4]
            return gui.RuleEditor.open(app, NDM, app.index[NDM]["controls"][vuln], r, app.reload)
        out = {name: self.tab(name) for name in ("assess", "harden", "checklists", "queue", "groups", "fixes")}

        def generated():
            tab = self.tab("harden")()
            tab.generate()
            return tab
        out["harden scripts"] = generated
        out["changed check"] = lambda: gui.RuleEditor.open(
            app, NDM, next(iter(ndm.values())), app.rule_by_id(self.ids[0]), app.reload)
        out["menu"] = lambda: next(w for w in app.winfo_children() if isinstance(w, tk.Menu))
        dialog = lambda make: lambda: self.not_modal(make)
        out.update({
            "placement": dialog(lambda: gui.PlacementDialog(app)), "quick start": lambda: gui.QuickStart(app),
            "site values": dialog(lambda: gui.SiteValuesDialog(app)),
            "port roles": dialog(lambda: gui.PortRolesDialog(app)),
            "report": lambda: gui.ImportReport(app, "x"),
            "compare": lambda: gui.ReleaseCompareWindow(app, NDM),
            "editor": editor, "new rule": lambda: editor(False),
            "ai": lambda: gui.AiHandoffDialog(editor()), "share": dialog(lambda: gui.ShareDialog(editor())),
            "used by": dialog(lambda: gui.UsedByDialog(app, app, [NDM], [])),
            "group": dialog(lambda: gui.GroupDialog(app, app.groups_db["groups"][0])),
            "new group": dialog(lambda: gui.GroupDialog(app, None)),
            "devices": dialog(lambda: gui.AddDevicesDialog(app, [("SW-1", "LAB"), ("SW-2", "")])),
            "choices": dialog(lambda: gui.RuleChoicesDialog(app, app.groups_db["groups"][0])),
            "condition": dialog(lambda: gui.ConditionDialog(app, ["show running-config"], condition(
                scope="every", section="line vty", text="x"), sample={"show running-config": "line vty 0 4\n x"})),
            "baseline": dialog(lambda: gui.ConditionDialog(app, ["show running-config"], condition(
                check="exact", scope="every", section="line vty", text="x"),
                sample={"show running-config": "line vty 0 4\n x"})),
            "try drafts": lambda: gui.TryRulesWindow(app)})
        return out


def _add(name, answer):
    def test(self):
        self.yes(answer)
        self.with_data()
        self.file = str(self.folder / "out.txt") if answer else ""
        self.walk(name, self.screens)
        self.assertGreater(self.used, 0)
        if name not in ("menu", "used by"):  # (they have no fields) the keys really went to the fields
            self.assertGreater(self.focused, 0)
    setattr(Walk, f"test_{name.replace(' ', '_')}_answering_{'yes' if answer else 'no'}", test)


for _name in ("assess", "harden", "checklists", "queue", "groups", "fixes", "menu", "placement", "quick start",
              "site values", "port roles", "report", "compare", "editor", "new rule", "ai", "share", "used by", "group",
              "new group", "devices", "choices", "condition", "baseline", "try drafts", "harden scripts",
              "changed check"):
    for _answer in (True, False):
        _add(_name, _answer)


class EmptyInstall(Walk):
    """The same on the first day: no checklists, rules, groups or runs."""
    def test_every_tab(self):
        import shutil
        for sub in ("rules", "groups", "templates"):
            for f in (self.folder / "data" / sub).glob("*"):
                f.chmod(0o600)
                f.unlink()
        store._file_cache.clear()
        self.yes(True)
        with mock.patch.object(store, "bundled_rules_path", lambda: self.folder / "none.json"):
            self.start()
            self.save_state()
            for name in ("assess", "harden", "checklists", "queue", "groups", "fixes", "menu"):
                self.walk(name, lambda name=name: {name: self.screens_empty(name)})

    def screens_empty(self, name):
        if name == "menu":
            return lambda: next(w for w in self.app.winfo_children() if isinstance(w, tk.Menu))
        return self.tab(name)


for _name in [n for n in dir(EmptyInstall) if n.startswith("test_") and n != "test_every_tab"]:
    setattr(EmptyInstall, _name, None)

if __name__ == "__main__":
    unittest.main()
