"""Windows that never settle, buttons out of reach in half a screen, and a keyboard that types where nobody sees it."""
import time
import tkinter as tk
import unittest
from tkinter import ttk
from unittest import mock

import _tkinter

import test_gui as base
import gui


class Layout(base.GuiCase):
    size, scaling = (1920, 1080), 2.0

    def settles(self, app, limit=1.5):
        """Whether nothing is left to do (a layout that never ends keeps the window busy, and then it freezes)."""
        end, quiet = time.monotonic() + limit, 0
        while time.monotonic() < end:
            if app.tk.dooneevent(_tkinter.DONT_WAIT):
                quiet = 0
            else:
                quiet += 1
                time.sleep(.002)
                if quiet > 6:
                    return True
        self.moving = self.what_moves(app)
        return False

    moving = ""

    def what_moves(self, app):
        """The widgets that get a new size again and again, for the message of a test that fails."""
        seen = {}
        app.bind_all("<Configure>", lambda e: seen.setdefault(str(e.widget), []).append((e.width, e.height, e.x, e.y)), add="+")
        end = time.monotonic() + .5
        while time.monotonic() < end:
            app.tk.dooneevent(_tkinter.DONT_WAIT)
        app.unbind_all("<Configure>")
        return "".join(f"\n  {len(v)} x {k} {v[-4:]}" for k, v in sorted(seen.items(), key=lambda x: -len(x[1]))[:12])

    def test_a_page_that_is_not_shown_settles(self):
        app = self.start()
        win = tk.Toplevel(app)
        nb = ttk.Notebook(win, width=700, height=300)
        nb.pack(fill="both", expand=True)
        page, other = ttk.Frame(nb), ttk.Frame(nb)
        nb.add(page)
        nb.add(other)
        paned = ttk.PanedWindow(page, orient="horizontal")
        paned.pack(fill="both", expand=True)
        right = ttk.Frame(paned)
        paned.add(ttk.Frame(paned, width=1116, height=1000), weight=3)
        paned.add(right, weight=4)
        gui.PaneKeeper(paned, [.43])
        label = gui.help_label(right, "<NAME> = a site value. Underlined: not set yet.", (
            "Site values are kept in Team settings > Site values (e.g. <DOD_BANNER>). A fix with one that is not set is left "
            "out of the scripts. A line '{each failing section}' followed by indented commands repeats them under every "
            "interface / section that failed on the device; '{each failing section of condition 2}' only under the ones that "
            "failed condition 2. Lines starting with ! are comments."), padx=0)
        more = next(w for w in label.master.winfo_children() if isinstance(w, ttk.Button))
        for width in (*range(904, 926, 2), *range(954, 962), *range(1146, 1152), *range(1264, 1268)):
            nb.select(page)
            if more.cget("text") == "Less":
                more.invoke()
            win.geometry(f"{width}x300")
            self.settles(app)
            more.invoke()
            nb.select(other)
            if not self.settles(app):
                nb.select(page)  # ends it, or this test would hang too
                self.fail(f"the layout never ends at {width}{self.moving}")
        nb.select(page)
        self.settles(app)
        self.assertEqual(int(str(label.cget("wraplength"))), label.winfo_width() - 24)
        win.destroy()

    def test_a_narrow_group_window_settles(self):
        self.scaling = 1.333
        app = self.start()

        def narrow(dialog):
            dialog.minsize(1, 1)
            dialog.patterns.configure(width=14)
            for width in range(456, 470):
                dialog.geometry(f"{width}x270+0+0")
                if not self.settles(app):
                    dialog.geometry("1050x760")  # ends it
                    self.fail(f"the layout never ends at {width}{self.moving}")
        self.on_dialog = narrow
        gui.GroupDialog(app, None)
        self.assertEqual(self.dialogs[-1:], ["New device group"])

    def test_the_buttons_are_in_view_in_half_a_screen(self):
        app = self.start()
        self.feed(base.output(["LAB-1", "LAB-2"]) + f"\nLAB-7 (192.0.2.7):\n\nConnection timed out\n{base.BAR}\n")
        tab = app.assess
        for height in (940, 860, 780):
            app.geometry(f"944x{height}+0+0")
            for devices, setup in ((False, False), (True, False), (False, True)):
                tab.open_devices.set(devices)
                tab.open_setup.set(setup)
                tab.arrange()
                self.assertTrue(self.settles(app), f"the layout never ends at {height} {devices} {setup}{self.moving}")
                self.buttons_whole(app, tab)
        app.geometry("944x940+0+0")
        for page in (app.groups, app.fixes):
            app.go_to(page)
            self.assertTrue(self.settles(app), f"the layout never ends on {page}{self.moving}")
            self.buttons_whole(app, page)

    def buttons_whole(self, app, page):
        todo = [page]
        while todo:
            w = todo.pop()
            todo += [c for c in w.winfo_children() if not isinstance(c, (tk.Canvas, tk.Toplevel))]
            if isinstance(w, (ttk.Button, ttk.Menubutton)) and w.winfo_manager() and w.master.winfo_viewable() \
                    and w is not getattr(app.assess, "group_btn", None):
                x, y, right, low = 0, 0, w.winfo_width(), w.winfo_height()
                part = w
                while part is not page:  # what its parents leave of it
                    x, y, right, low = (n + d for n, d in zip((x, y, right, low), (part.winfo_x(), part.winfo_y()) * 2))
                    part = part.master
                    x, y, right, low = max(x, 0), max(y, 0), min(right, part.winfo_width()), min(low, part.winfo_height())
                name = f"'{w.cget('text')}' at {app.geometry()}"
                self.assertGreaterEqual(right - x, w.winfo_reqwidth() - 2, name)
                self.assertGreaterEqual(low - y, w.winfo_reqheight() - 2, name)

    def test_many_port_roles_stay_in_the_window(self):
        app = self.start()
        base.store.set_setting("port_roles", {**app.settings["port_roles"], **{f"team{i}": f"TEAM{i}" for i in range(12)}})
        app.reload()

        def look_at(dialog):
            dialog.update()
            for box in dialog.w_roles:
                self.assertTrue(box.winfo_viewable(), box.cget("text"))
                self.assertLessEqual(box.winfo_x() + box.winfo_reqwidth(), box.master.winfo_width(), box.cget("text"))
        self.on_dialog = look_at
        gui.ConditionDialog(app, ["show running-config"], base.condition(check="has", text="a", scope="every", section="line vty"))
        self.assertEqual(self.dialogs[-1:], ["Condition"])

    def test_the_keyboard_leaves_a_page_that_is_not_shown(self):
        app = self.start()
        self.feed(base.output(["LAB-1"]))
        app.assess.comment.focus_set()
        app.update()
        if not app.tk.call("focus"):
            self.skipTest("this screen gives the window no keyboard")
        app.go_to(app.queue)
        app.update()
        self.assertEqual(app.focus_get(), app.side.buttons["queue"])

    def test_pictures_can_be_stretched(self):
        """A picture whose fixed edges leave less than nothing in the middle freezes the tool (Tk fills it for ever)."""
        app, create = self.start(), ttk.Style.element_create
        scaling = app.tk.call("tk", "scaling")
        self.addCleanup(app.tk.call, "tk", "scaling", scaling)
        for percent in (75, 100, 110, 125, 145, 150, 160, 175, 195, 200, 225, 250, 300):
            app.tk.call("tk", "scaling", 4 / 3 * percent / 100)
            seen = []
            with mock.patch.object(ttk.Style, "element_create",
                                   lambda _, name, kind, *pictures, **options: seen.append((name, pictures, options))), \
                    mock.patch.object(ttk.Style, "layout", lambda *a, **k: None):
                gui.look.apply_theme(app)
            self.assertGreater(len(seen), 10)
            for name, pictures, options in seen:
                for picture in (pictures[0], *(state[-1] for state in pictures[1:])):
                    left = min(picture.width(), picture.height()) - 2 * options.get("border", 0)
                    self.assertGreaterEqual(left, 1, f"{name} at {percent} %")
        self.assertIs(ttk.Style.element_create, create)

    def test_buttons_of_any_height_are_drawn(self):
        app = self.start()
        win = tk.Toplevel(app)
        for i, style in enumerate(("Chip.Toolbutton", "Step.Toolbutton", "Nav.Toolbutton", "TButton")):
            for height in range(20, 60, 3):
                (ttk.Button if style == "TButton" else ttk.Radiobutton)(win, text="Open 2", style=style).place(
                    x=i * 110, y=(height - 20) * 13, height=height, width=100)
        win.geometry("450x700")
        win.update()  # (a freeze here: see corners() in look.py)
        win.destroy()

    def test_yes_and_no_with_caps_lock(self):
        app = self.start()
        self.on_dialog = lambda d: self.assertTrue(all(d.bind(f"<Key-{key}>") for key in "yYnN"))
        gui.DarkBox(app, "Sure?", "x", [(True, "Yes"), (False, "No")], "question", True)
        self.assertEqual(self.dialogs[-1:], ["Sure?"])


if __name__ == "__main__":
    unittest.main()
