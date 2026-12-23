"""Tkinter user interface. The sidebar picks the page (how it all looks: look.py):

  Run an assessment   Assessment (collect -> import -> review -> write checklists), Hardening scripts
  Set up and rules    Checklists (import CKL / CKLB), Rules (build and test a rule per control), Device groups,
                      Fix commands (reviewed separately from the rules; only reviewed fixes reach hardening scripts)

Less common actions live in the menu bar, in "More..." buttons and on right-click.
"""
import contextlib
import copy
import difflib
import fnmatch
import json
import os
import re
import textwrap
import time
import tkinter as tk
import zlib
from tkinter import filedialog, ttk
from tkinter import messagebox as windows_box
from tkinter import font as tkfont
from pathlib import Path

import assess
import checklist
import collect
import drafts
import harden
import llm_handoff
import look
import rules as engine
import store
from checklist import LABEL_TO_STATUS, STATUS_LABELS, STATUSES
from look import (ACCENT, BAD, BAD_BG, BORDER, DEL_BG, FAINT, FIELD, FINDING_BG, FOUND_BG, GOOD, GOOD_BG, GROUP_BG, HEADING,
                  HEAD_BG, HIGHLIGHT, INFO_BG, INK, INS_BG, LOOKS, MONO, MUTED, NOTE_BG, OTHER, QUIET_BG, RESULT_COLOR, STATE_ROW, STATUS_ROW, STRIPE, STRONG, SUBGROUP_BG,
                  SUBTITLE, ScrolledText, TITLE, UI_FONT, WARN, WARN_BG, apply_theme, draw_marker, draw_tick, framed, list_scrollbar, icon, text_scale)

RULE_STATES = ["draft", "active", "retired"]
SHORT = {"not_a_finding": "NaF", "open": "Open", "not_applicable": "N/A", "not_reviewed": "NR"}
FORMAT_SHORT = {"ckl": ".ckl (Viewer 2.x)", "cklb": ".cklb (Viewer 3)"}
OUTCOMES = {"Open": "open", "Not Applicable": "not_applicable", "Not a Finding": "not_a_finding"}


# ---------------------------------------------------------------- small helpers

def text_get(widget):
    return widget.get("1.0", "end-1c")


class Window(tk.Toplevel):
    """A window that takes its waiting timers along when it closes: Tk would call them later, on nothing - or on
    another function that got the same name by then."""

    def destroy(self):
        try:
            mine, todo = set(), [self]
            while todo:
                w = todo.pop()
                mine.update(w._tclCommands or ())
                todo += w.winfo_children()
            for job in self.tk.splitlist(self.tk.call("after", "info")):
                if str(self.tk.splitlist(self.tk.call("after", "info", job))[0]) in mine:
                    self.tk.call("after", "cancel", job)
        except (tk.TclError, AttributeError, IndexError):
            pass  # closing is what matters
        super().destroy()


def text_set(widget, value, readonly=False):
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", value or "")
    widget.edit_reset()  # Ctrl+Z must not bring back what was shown before
    if getattr(widget, "restyle", None):
        widget.restyle()
    if readonly:
        widget.configure(state="disabled")


def text_parts(widget, parts):
    """Fill a read-only text box with [(text, tag)]: each one a line in the style of its tag (see detail_styles), or
    (text, tag, marker) with a marker in front."""
    text_set(widget, "")
    for text, tag, *marker in parts:
        if marker:
            widget.image_create("end", image=draw_marker(widget, marker[0], int(5 * text_scale(widget))))
            widget.tag_add(tag, "end-2c", "end-1c")
        widget.insert("end", text + "\n", tag)
    widget.configure(state="disabled")


def detail_styles(widget):
    """The parts of the panel that explains a result."""
    px = lambda n: int(n * text_scale(widget))
    for tag, colour in (("ask", INFO_BG), ("again", WARN_BG)):
        widget.tag_configure(tag, background=colour, spacing1=px(5), spacing3=px(5), lmargin1=px(8), lmargin2=px(8),
                             lmargincolor=colour)
    widget.tag_configure("strong", font=STRONG)
    widget.tag_configure("title", font=SUBTITLE, spacing1=px(8), spacing3=px(1))
    widget.tag_configure("meta", foreground=MUTED, spacing3=px(4))
    widget.tag_configure("head", font=STRONG, foreground=HEADING, spacing1=px(10), spacing3=px(3))
    widget.tag_configure("device", font=STRONG, spacing1=px(4))
    widget.tag_configure("why", lmargin1=px(20), lmargin2=px(20))
    widget.tag_configure("note", spacing1=px(4))
    widget.tag_configure("written", font=MONO, background=SUBGROUP_BG, lmargin1=px(8), lmargin2=px(8))
    widget.tag_configure("small", foreground=MUTED, spacing1=px(10))
    widget.tag_raise("sel")


def config_wrap(widget, stripes=True):
    """Wrap long device-config lines but keep each one visibly ONE line: the wrapped part hangs indented under it,
    and (stripes) every other line is lightly shaded, so a long command never looks like two commands."""
    widget.configure(wrap="word")
    widget.tag_configure("hang", lmargin1=0, lmargin2="1.6c")
    widget.tag_configure("stripe", background=STRIPE)
    widget.tag_lower("stripe")  # match / problem highlights stay on top

    def restyle(_=None):
        widget.tag_add("hang", "1.0", "end")
        if stripes:
            widget.tag_remove("stripe", "1.0", "end")
            last = int(widget.index("end-1c linestart -1c").split(".")[0]) if widget.index("end-1c").endswith(".0") else \
                int(widget.index("end-1c").split(".")[0])  # (no band on the empty line after the text)
            for n in range(2, last + 1, 2):
                widget.tag_add("stripe", f"{n}.0", f"{n}.0 lineend+1c")
    widget.restyle = restyle
    widget.bind("<KeyRelease>", restyle, add="+")
    widget.bind("<<Paste>>", lambda e: widget.after(10, restyle), add="+")
    restyle()
    return widget


def fit_text(label, pad=10, least=0):
    """Re-wrap a label to the width it is actually given, so long text flows onto more lines instead of being cut
    off when the window or pane is narrow. Pack the label with fill="x" (and expand=True when side="left"). least: with
    less room than this it is one line, cut off - not a tower of single words that pushes all else out of the window."""
    label.configure(justify="left")
    now, unseen = [0], set()  # the width it is wrapped for; the ones it had while it was not on the screen

    def fit(_=None):
        width = label.winfo_width()
        if label.winfo_viewable():
            unseen.clear()
        elif width in unseen and width > now[0]:
            # On a page that is not shown, Tk moves the divider of two panes when a text in them wraps differently. That
            # gives the text another width, and so on without end. So there it does not go back to a larger width.
            return
        else:
            unseen.add(width)
        now[0] = width
        label.configure(wraplength=max(width - pad, 60) if width >= least else 0)
    for shown in ("<Expose>", "<Visibility>"):  # (Windows sends no Expose for a text that is outside the window)
        label.bind(shown, lambda e: fit() if now[0] != label.winfo_width() else None, add="+")
    label.bind("<Configure>", fit, add="+")
    return label


TIPS = {
    "Copy collection script": "Copies the commands your rules need, to paste into SolarWinds. Read them before you run them.",
    "Import SolarWinds output...": "Reads the text file you saved from SolarWinds and checks its devices. A device in no group is not checked.",
    "Apply (Ctrl+Enter)": "Saves your result and comment, then goes to the next one. Open and Not Reviewed need a comment.",
    "Use my last comment": "Puts the comment of your last Apply in the box again. You still click Apply.",
    "Open rule": "Shows how the tool checked this one.",
    "Re-run now": "Checks the same output again with the latest rules. Your decisions stay.",
    "Change group of selected devices...": "Select devices in the list first (Ctrl-click for several).",
    "Select all shown": "Selects every row the search and filter leave in the list.",
    "Compare releases...": "What DISA changed between two releases of the selected STIG, and which rules need a look.",
    "New rule": "Write the check for the selected row: a show command, and what its output must say.",
    "Edit rule": "Opens the rule of the selected check.",
    "Manual only": "For checks that show output cannot answer. Click again to undo.",
    "Different version for some groups...": "A copy of the rule that only the device groups you tick will use.",
    "Try drafts on real output...": "Tries every draft rule on real device output at once. Changes nothing by itself.",
    "Save and mark reviewed": "Lets hardening scripts use these commands. Read every line first.",
    "Save without review": "Keeps the text. Hardening scripts leave it out until someone marks it reviewed.",
    "Generate scripts": "Writes text files only. Nothing is sent to a device.",
    "Set the missing site values...": "Fill in names such as <NTP_SERVER_1> that fix commands use.",
    "Save as a test...": "Keeps this sample. The rule is tried on it again every time the rule changes.",
    "Ask an AI to write the conditions...": "Copies a prompt for another AI; you paste its answer.",
    "Use for other checks...": "Lets this rule also answer the same check in another STIG.",
    "This line differs per device": "Turns the line the cursor is on into a pattern that accepts any value.",
    "Copy from the sample output": "Fills the box with the lines from the sample in the rule editor.",
    "Still valid - mark reviewed": "You read the changed check text and the rule still fits it.",
    "Activate selected...": "Device groups use these rules from the next assessment on.",
    "Rule still valid - mark reviewed": "You read the changed check text and the rule still fits it.",
    "Use the assessment import instead": "Tries the drafts on the output already imported for the assessment.",
    "Move to group...": "Select devices in the list first (Ctrl-click for several).",
}


MARKER_TEXT = {  # tag of a row -> what its marker means
    "open": "Open: failed the check.", "not_a_finding": "Not a Finding: passed the check.",
    "not_applicable": "Not Applicable: does not apply to these devices.",
    "not_reviewed": "Not Reviewed: could not be checked.", "manual": "No rule: the tool did not check this one.",
    "changed": "A reviewer changed the result the tool suggested.",
    "expected": "Open on purpose: the rule says this finding is expected.",
    "again": "Confirm again: something changed since this was reviewed.",
    "bad": "Collection failed or incomplete. Collect this device again.",
    "nogroup": "Not in a group, so it is not assessed. Select it, then change its group.",
    "hand": "Added by hand, not by a hostname pattern.",
    "out": "Not a script: lists the fixes that were left out, and why.",
}


class Tips:
    """Small notes under the mouse: what a button does, and the whole text of a list cell that is cut off."""

    def __init__(self, root):
        self.root, self.job, self.window, self.about = root, None, None, None
        for kind in ("TButton", "TMenubutton", "TCombobox", "TRadiobutton"):
            root.bind_class(kind, "<Enter>", self.on_widget, add="+")
        root.bind_class("Treeview", "<Motion>", self.on_cell, add="+")
        for kind in ("TButton", "TMenubutton", "TCombobox", "TRadiobutton", "Treeview"):
            for event in ("<Leave>", "<Destroy>"):
                root.bind_class(kind, event, self.hide, add="+")
        for event in ("<ButtonPress>", "<KeyPress>", "<MouseWheel>", "<FocusOut>"):
            root.bind_all(event, self.hide, add="+")

    def on_widget(self, event):
        w = event.widget
        if w.winfo_class() == "TCombobox":
            room = w.winfo_width() - int(26 * text_scale(w))
            text = w.get() if tkfont.nametofont("TkTextFont").measure(w.get()) > room else ""
        else:
            text = getattr(w, "tip", "") or TIPS.get(str(w.cget("text")), "")
        self.later(w, w, lambda: text)

    def on_cell(self, event):
        tree = event.widget
        where, col = tree.identify_region(event.x, event.y), tree.identify_column(event.x)
        row = tree.identify_row(event.y)
        if (tree, where, row, col) == self.about:
            return
        self.hide()
        if where not in ("cell", "tree", "heading") or not col:
            return
        heading = where == "heading"

        def read():
            if heading:
                return str(tree.heading(col, "text"))
            if not tree.exists(row):
                return ""  # the list was filled again meanwhile
            text = str(tree.item(row, "text") if col == "#0" else tree.set(row, col))
            if col == "#0" and not text:  # the column of the markers
                text = next((MARKER_TEXT[x] for x in map(str, tree.item(row, "tags") or ()) if x in MARKER_TEXT), "")
            return text
        font = tkfont.nametofont("TkHeadingFont" if heading else "TkDefaultFont")
        x = 0 if heading or col != "#0" else (tree.bbox(row, col) or (0,))[0] + int(36 * text_scale(tree))
        cut = font.measure(read()) + 10 > tree.column(col, "width") - x
        self.later(tree, (tree, where, row, col), read if cut else lambda: "")

    def later(self, widget, about, read):
        self.hide()
        self.about = about
        if read():  # timed by the main window: a timer of the widget itself would keep its window from closing
            self.job = self.root.after(600, lambda: self.show(widget, read))

    def usable(self, widget):
        """The mouse is still on it, and no other window waits for an answer."""
        if not widget.winfo_exists() or not widget.winfo_viewable():
            return False
        grab = self.root.tk.eval("grab current")
        return (not grab or str(widget.winfo_toplevel()) == grab) and \
            self.root.tk.eval("winfo containing {} {}".format(*widget.winfo_pointerxy())) == str(widget)

    def watch(self, widget, read, text):
        self.job = None
        if self.usable(widget) and read() == text:
            self.job = self.root.after(250, lambda: self.watch(widget, read, text))
        else:
            self.hide()

    def show(self, widget, read):
        self.job = None
        text = read() if self.usable(widget) else ""
        if not text:
            self.about = None
            return
        self.window = win = Window(widget)
        win.withdraw()
        win.overrideredirect(True)
        tk.Label(win, text=text, bg=FIELD, fg=INK, font=UI_FONT, justify="left", padx=8, pady=5, highlightthickness=1,
                 highlightbackground=MUTED, wraplength=int(420 * text_scale(widget))).pack()
        win.update_idletasks()
        left, top, width, height = screen_area(widget)
        x, y = widget.winfo_pointerxy()
        w, h = win.winfo_reqwidth(), win.winfo_reqheight()
        below = y + int(20 * text_scale(widget))
        win.geometry(f"+{max(left, min(x + 8, left + width - w))}+{below if below + h < top + height else y - h - 8}")
        win.deiconify()
        win.lift()
        self.job = self.root.after(250, lambda: self.watch(widget, read, text))

    def hide(self, _=None):
        self.about = None
        if self.job:
            self.root.after_cancel(self.job)
            self.job = None
        if self.window:
            window, self.window = self.window, None
            try:
                window.destroy()
            except tk.TclError:
                pass  # it went away with the window it belonged to


def help_label(parent, text, more="", padx=6):
    """A light-blue info bar with a blue edge, explaining the screen."""
    bar = tk.Frame(parent, bg=INFO_BG, highlightthickness=1, highlightbackground=BORDER)
    bar.pack(fill="x", padx=padx, pady=(6, 6))
    tk.Frame(bar, bg=ACCENT, width=4).pack(side="left", fill="y")
    if more:
        def toggle():
            full = btn.cget("text") == "More"
            lbl.configure(text=f"{text} {more}" if full else text)
            btn.configure(text="Less" if full else "More")
        btn = ttk.Button(bar, text="More", style="Link.Toolbutton", command=toggle)
        btn.pack(side="right", anchor="n", padx=6, pady=(6, 2))
    lbl = fit_text(tk.Label(bar, text=text, justify="left", anchor="w", bg=INFO_BG, fg=INK, padx=10,
                            pady=6), pad=24)
    lbl.pack(side="left", fill="x", expand=True)
    return lbl


def notice_bar(parent, kind):
    """A bar for something to act on, built like help_label(): a coloured edge says what kind, the text stays dark."""
    back, edge = {"warn": (look.WARN_BG, look.WARN_DOT), "bad": (look.BAD_BG, look.BAD)}[kind]
    bar = tk.Frame(parent, bg=back, highlightthickness=1, highlightbackground=look.BORDER)
    tk.Frame(bar, bg=edge, width=4).pack(side="left", fill="y")
    return bar


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
SEVERITY_LABELS = {"high": "high (CAT I)", "medium": "medium (CAT II)", "low": "low (CAT III)"}


def _sort_key(text):
    """Sort values the way people read them: severity high > low, numbers by value ('12 / 42 decided'), then text."""
    t = str(text).strip()
    if t.lower() in SEVERITY_ORDER:
        return (0, SEVERITY_ORDER[t.lower()], "")
    m = re.match(r"-?\d+(\.\d+)?", t)
    if m:
        return (1, float(m.group(0)), t.lower())
    return (2, 0, t.lower())


def enable_sorting(tree):
    """Click a column heading to sort by it (again to reverse). Rows that hold other rows (a product or a STIG)
    keep their place; the rows under them are sorted. The choice survives refreshes."""
    add_stripes(tree)
    tree._sort = None
    tree._headings = {cid: tree.heading(cid, "text") for cid in ("#0", *tree["columns"])}

    def value(iid, col):
        if col != "#0":
            return tree.set(iid, col)
        return tree.item(iid, "text") or next((x for x in map(str, tree.item(iid, "tags") or ()) if x != "odd"), "")

    def sort_level(parent):
        kids = list(tree.get_children(parent))
        if kids and not any(tree.get_children(k) for k in kids):
            col, reverse = tree._sort
            for i, iid in enumerate(sorted(kids, key=lambda k: _sort_key(value(k, col)), reverse=reverse)):
                tree.move(iid, parent, i)
        for k in kids:
            if tree.get_children(k):
                sort_level(k)
        if not parent:
            tree.restripe()

    def resort():
        tree._pending = False
        if tree._sort and tree.winfo_exists():
            sort_level("")

    def click(col):
        reverse = bool(tree._sort and tree._sort[0] == col and not tree._sort[1])
        tree._sort = (col, reverse)
        for cid, text in tree._headings.items():
            arrow = (" \u25bc" if reverse else " \u25b2") if cid == col else ""
            tree.heading(cid, text=text + arrow)
        resort()
        if tree.selection():
            tree.see(tree.selection()[0])

    insert = tree.insert

    def insert_and_keep_sorted(*args, **kwargs):  # rows added by a refresh go back into the chosen order
        iid = insert(*args, **kwargs)
        if tree._sort and not getattr(tree, "_pending", False):
            tree._pending = True
            tree.after_idle(resort)
        return iid
    tree.insert = insert_and_keep_sorted
    for cid in tree._headings:
        tree.heading(cid, command=lambda c=cid: click(c))
    return tree


def make_tree(parent, columns, height=10, selectmode="browse", tree_column=None):
    """columns: [(id, heading, width)]. tree_column=(heading, width) adds a first column with open / close arrows
    for rows that have rows under them. Returns (frame, tree)."""
    frame, tree = framed(parent, lambda f: ttk.Treeview(
        f, columns=[c[0] for c in columns], show="tree headings" if tree_column else "headings", height=height,
        selectmode=selectmode))
    heading_font = tkfont.nametofont("TkHeadingFont")
    # widths are given for a 96-dpi screen; grow them with the text on a scaled (high-dpi) one
    scale = max(1.0, float(tree.tk.call("tk", "scaling")) / (96 / 72))
    design = []  # (column, width, stretch) as laid out for a roomy window
    if tree_column:
        tree.heading("#0", text=tree_column[0], anchor="w")
        design.append(("#0", int(tree_column[1] * scale), False))
    for cid, heading, width in columns:
        tree.heading(cid, text=heading, anchor="w")
        stretch = width >= 200  # the wide, wordy columns take any spare room
        width = max(int(width * scale), heading_font.measure(heading) + 24)  # never narrower than its heading
        tree.column(cid, anchor="w")
        design.append((cid, width, stretch))
    for cid, width, stretch in design:
        tree.column(cid, width=width, stretch=stretch, minwidth=30)
    fit_columns(tree, design)
    list_scrollbar(frame, tree)
    tree.pack(side="left", fill="both", expand=True)
    enable_sorting(tree)
    def arrived(_):
        focus_first(tree)
        if selectmode == "browse" and not tree.selection() and tree.focus():
            tree.selection_set(tree.focus())  # so it can be seen which row Space and Enter work on
    tree.bind("<FocusIn>", arrived, add="+")

    def extend(step):
        """Shift+Up / Down: this row and the next one too (Tk itself only does that with the mouse)."""
        here = tree.focus()
        there = here and (tree.next(here) if step > 0 else tree.prev(here))
        if there:
            tree.selection_add(here)
            tree.selection_remove(here) if there in tree.selection() else tree.selection_add(there)
            tree.focus(there)
            tree.see(there)
        return "break"
    if selectmode == "extended":
        tree.bind("<Shift-Down>", lambda e: extend(1))
        tree.bind("<Shift-Up>", lambda e: extend(-1))
    return frame, tree


def fit_columns(tree, design):
    """In a list narrower than its design (a small or half-screen window), shrink the columns so none of them
    disappears off the right edge: the wide ones first, since a cut-off title still helps and a cut-off Vuln ID
    does not. With room enough, go back to the designed widths."""
    state = {"job": None, "width": None}
    tree.design = design

    def fit():
        state["job"] = None
        width = tree.winfo_width()
        # (a list on a page that is not shown now: the page follows its lists, so fitting them would never end)
        if width < 50 or width == state["width"] or not tree.winfo_viewable():
            return
        state["width"] = width
        design = tree.design
        spare = getattr(tree, "spare", None)  # a column that goes first when there is no room (the details show it too)
        if spare:
            few = width < 0.65 * sum(w for _, w, _ in design)
            tree.configure(displaycolumns=[c for c in tree["columns"] if not (few and c == spare)])
            design = [d for d in design if not (few and d[0] == spare)]
        total = sum(w for _, w, _ in design)
        if width >= total:
            for cid, w, stretch in design:
                tree.column(cid, width=w, stretch=stretch)
        else:
            limit = 149 * text_scale(tree)
            wide = sum(w for _, w, _ in design if w > limit)
            room = width - (total - wide)
            factor = room / wide if wide else 0
            words = sum(w for _, w, stretch in design if stretch and w > limit)
            rest = wide - words
            if words and rest and room >= 0.45 * words + 0.6 * rest:  # titles first: the tooltip shows them whole
                titles = max(0.45, (room - rest) / words)
                others = (room - titles * words) / rest
                sizes = [w if w <= limit else w * (titles if stretch else others) for _, w, stretch in design]
            elif factor >= (0.1 if spare else 0.35):
                sizes = [w * factor if w > limit else w for _, w, _ in design]
            else:
                fixed = sum(w for cid, w, _ in design if cid == "#0" and w < 60 * text_scale(tree))  # the markers
                sizes = [w if fixed and cid == "#0" else w * (width - 4 - fixed) / (total - fixed) for cid, w, _ in design]
            # the Vuln ID stays whole: without it all rows look the same
            least = [min(w, 135 * text_scale(tree)) if cid == "#0" else w if tree.heading(cid, "text") == "Vuln ID" else 0
                     for cid, w, _ in design]
            over = sum(max(0, low - w) for low, w in zip(least, sizes))
            rest = sum(w for low, w in zip(least, sizes) if not low)
            if over and rest > over:
                sizes = [max(low, w) if low else w * (rest - over) / rest for low, w in zip(least, sizes)]
            sizes = [max(30, int(w)) for w in sizes]
            sizes[-1] += max(0, width - sum(sizes))  # what rounding left over: no white gap at the right edge
            for (cid, _, _), w in zip(design, sizes):
                tree.column(cid, width=w, stretch=False)

    def later(_=None):
        if state["job"] is None:
            state["job"] = tree.after_idle(fit)
    tree.bind("<Configure>", later, add="+")
    tree.bind("<Map>", later, add="+")


def empty_hint(tree, text):
    """What to do, written across an empty list (no text: take it away)."""
    hint = getattr(tree, "hint", None)
    if hint is None:
        hint = tree.hint = tk.Label(tree, bg=FIELD, fg=MUTED, font=UI_FONT, justify="center")
        tree.bind("<Configure>", lambda e: hint.configure(wraplength=max(120, e.width - 40)), add="+")
    if text and not tree.get_children():
        hint.configure(text=text)
        hint.place(relx=0.5, rely=0.5, anchor="center")
    else:
        hint.place_forget()


def focus_first(tree):
    """The arrow keys work as soon as the list has the keyboard."""
    if not tree.focus() and tree.get_children():
        tree.focus((tree.selection() or tree.get_children())[0])


def color_tags(tree, mapping):
    """Put a marker in front of the rows with these tags: {tag: kind of marker}."""
    gap = int(5 * text_scale(tree))
    if "tree" not in str(tree.cget("show")):  # a flat list gets a narrow first column for it
        tree.configure(show="tree headings", style="Marked.Treeview")
        gap, width = 0, int(30 * text_scale(tree))
        tree.column("#0", width=width, minwidth=width, stretch=False)
        tree.design.insert(0, ("#0", width, False))
    for tag, kind in mapping.items():
        tree.tag_configure(tag, image=draw_marker(tree, kind, gap))


def add_stripes(tree):
    """Shade every other row lightly, also after sorting. Rows that hold other rows keep their own colour."""
    tree.tag_configure("odd", background=STRIPE)
    insert, item, job = tree.insert, tree.item, []

    def shade(parent=""):
        n = 0
        for iid in tree.get_children(parent):
            if tree.get_children(iid):
                shade(iid)
                continue
            tags = [str(x) for x in item(iid, "tags") or ()]
            if ("odd" in tags) != bool(n % 2) and not {"family", "stig"} & set(tags):
                item(iid, tags=[x for x in tags if x != "odd"] + (["odd"] if n % 2 else []))
            n += 1

    def run():
        job.clear()
        if tree.winfo_exists():
            shade()

    def later():
        if not job:
            job.append(tree.after_idle(run))

    def insert_(*args, **kw):
        later()
        return insert(*args, **kw)

    def item_(iid, option=None, **kw):
        if "tags" in kw:
            later()
        return item(iid, option, **kw)
    tree.insert, tree.item, tree.restripe = insert_, item_, later


def search_later(widget, var, refresh):
    """Fill the list a moment after the last key, not after every one."""
    waiting = []

    def changed(*_):
        while waiting:
            widget.after_cancel(waiting.pop())
        waiting.append(widget.after(250, lambda: (waiting.clear(), refresh())))
    var.trace_add("write", changed)


class DarkBox(Window):
    """A message box in the dark look: those of Windows are always white. It works the same: Enter presses the marked
    button, the arrow keys go to the other one, Y and N answer, Ctrl+C copies the text, and a Yes/No question has to
    be answered (Escape and the X do nothing)."""
    MARKER = {"error": "bad", "warning": "warn", "info": "info", "question": "info"}

    def __init__(self, parent, title, text, buttons, icon, default):
        super().__init__(parent)
        self.title(title or "")
        self.transient(parent)
        self.answer, scale = None, text_scale(self)
        row = ttk.Frame(self)
        row.pack(side="bottom", anchor="e", padx=int(16 * scale), pady=int(14 * scale))
        made = {}
        for value, name in buttons:
            made[value] = b = ttk.Button(row, text=name, command=lambda v=value: self.close(v),
                                         style="Accent.TButton" if value == default else "TButton")
            b.pack(side="left", padx=(8, 0))
            b.bind("<Left>", lambda e: e.widget.tk_focusPrev().focus_set())
            b.bind("<Right>", lambda e: e.widget.tk_focusNext().focus_set())
            b.bind("<FocusIn>", lambda e: [w.configure(style="Accent.TButton" if w is e.widget else "TButton")
                                           for w in made.values()])  # blue = what Enter presses
            if len(buttons) > 1:
                for key in (name[0].lower(), name[0]):  # (the capital: Caps Lock is on)
                    self.bind(f"<Key-{key}>", lambda e, v=value: self.close(v))
        tk.Label(self, image=draw_marker(self, self.MARKER.get(icon, "info"))).pack(
            side="left", anchor="n", padx=(int(18 * scale), 0), pady=int(20 * scale))
        if text.count("\n") + len(text) / 80 > 24:  # too long for a small screen
            body = ScrolledText(self, wrap="word", font=UI_FONT, width=84, height=22)
            text_set(body, text, readonly=True)
        else:
            body = tk.Label(self, text=text, font=UI_FONT, justify="left", anchor="w", wraplength=int(480 * scale))
        body.pack(side="left", fill="both", expand=True, padx=(int(12 * scale), int(20 * scale)), pady=(int(18 * scale), 4))
        self.bind("<Control-c>", lambda e: (self.clipboard_clear(), self.clipboard_append(f"{title}\n\n{text}")))
        values = [v for v, _ in buttons]
        self.protocol("WM_DELETE_WINDOW", lambda: self.close(False if False in values else values[0])
                      if "Yes" not in [n for _, n in buttons] else None)
        made[default].focus_set()
        if icon in ("error", "warning"):
            self.bell()
        show_modal(self, parent)

    def close(self, value):
        self.answer = value
        self.destroy()


class messagebox:
    """tkinter.messagebox; in the dark look with boxes of its own."""

    @staticmethod
    def show(kind, title, message, buttons, icon, default, options):
        if look.LOOK != "dark":
            return getattr(windows_box, kind)(title, message, **options)
        try:
            parent = (options.get("parent") or tk._default_root).winfo_toplevel()
            if parent.winfo_viewable():
                return DarkBox(parent, title, str(message), buttons, options.get("icon", icon), default).answer
        except (tk.TclError, AttributeError):  # the window it belongs to is gone
            options.pop("parent", None)
        return getattr(windows_box, kind)(title, message, **options)

    @classmethod
    def showinfo(cls, title=None, message=None, **options):
        return cls.show("showinfo", title, message, [("ok", "OK")], "info", "ok", options)

    @classmethod
    def showwarning(cls, title=None, message=None, **options):
        return cls.show("showwarning", title, message, [("ok", "OK")], "warning", "ok", options)

    @classmethod
    def showerror(cls, title=None, message=None, **options):
        return cls.show("showerror", title, message, [("ok", "OK")], "error", "ok", options)

    @classmethod
    def askyesno(cls, title=None, message=None, **options):
        return bool(cls.show("askyesno", title, message, [(True, "Yes"), (False, "No")], "question",
                             options.get("default") != "no", options))

    @classmethod
    def askokcancel(cls, title=None, message=None, **options):
        return bool(cls.show("askokcancel", title, message, [(True, "OK"), (False, "Cancel")], "question",
                             options.get("default") != "cancel", options))


def ask_text(parent, title, prompt):
    """One line of text, or None."""
    dlg = Window(parent)
    dlg.title(title)
    dlg.transient(parent)
    ttk.Label(dlg, text=prompt, wraplength=int(520 * text_scale(dlg)), justify="left").pack(padx=12, pady=(12, 6), anchor="w")
    box = ttk.Entry(dlg, width=50)
    box.pack(padx=12, fill="x")
    result, typed = {}, tk.StringVar(dlg)

    def ok():
        if box.get().strip():
            result["value"] = box.get()
            dlg.destroy()

    row = ttk.Frame(dlg)
    row.pack(pady=10)
    go = ttk.Button(row, text="OK", command=ok, style="Accent.TButton", state="disabled")
    go.pack(side="left", padx=4)
    box.configure(textvariable=typed)
    typed.trace_add("write", lambda *a: go.state(["!disabled" if typed.get().strip() else "disabled"]))
    cancel = ttk.Button(row, text="Cancel", command=dlg.destroy)
    cancel.pack(side="left", padx=4)
    dlg.bind("<Return>", lambda e: dlg.destroy() if dlg.focus_get() is cancel else ok())
    pin_bottom(row, fill="none")
    box.focus_set()
    show_modal(dlg, parent)
    return result.get("value")


def ask_choice(parent, title, prompt, choices, initial=None, must_pick=False):
    """Small modal dialog: a few choices as radio buttons, many in a dropdown. Returns the chosen string or None.
    must_pick: nothing is chosen beforehand, and OK waits for a choice."""
    dlg = Window(parent)
    dlg.title(title)
    dlg.transient(parent)
    ttk.Label(dlg, text=prompt, wraplength=int(520 * text_scale(dlg)), justify="left").pack(padx=12, pady=(12, 6), anchor="w")
    var = tk.StringVar(value=initial if initial in choices else ("" if must_pick or not choices else choices[0]))
    box = None
    if len(choices) <= 7:
        for c in choices:
            b = ttk.Radiobutton(dlg, text=c, value=c, variable=var)
            b.pack(padx=12, pady=2, anchor="w")
            if box is None or c == var.get():
                box = b
    if len(choices) > 7 or not choices:
        box = ttk.Combobox(dlg, textvariable=var, values=choices, state="readonly", width=90)
        box.pack(padx=12, fill="x")
    result = {}

    def ok(_=None):
        if var.get():
            result["value"] = var.get()
            dlg.destroy()

    row = ttk.Frame(dlg)
    row.pack(pady=10)
    go = ttk.Button(row, text="OK", command=ok, style="Accent.TButton", state="normal" if var.get() else "disabled")
    go.pack(side="left", padx=4)
    var.trace_add("write", lambda *a: go.configure(state="normal"))
    cancel = ttk.Button(row, text="Cancel", command=dlg.destroy)
    cancel.pack(side="left", padx=4)
    dlg.bind("<Return>", lambda e: dlg.destroy() if dlg.focus_get() is cancel else ok())
    dlg.bind("<Escape>", lambda e: dlg.destroy())
    pin_bottom(row, fill="none")
    box.focus_set()
    show_modal(dlg, parent)
    return result.get("value")


def right_click_menu(tree, items):
    """Right-click a row to select it and pick from items [(label, command) or None for a line]."""
    menu = tk.Menu(tree, tearoff=0)
    for item in items:
        if item is None:
            menu.add_separator()
        else:
            menu.add_command(label=item[0], command=item[1])

    def popup(event):
        row = tree.identify_row(event.y)
        if row and row not in tree.selection():
            tree.selection_set(row)
        menu.tk_popup(event.x_root, event.y_root)

    def by_key(_):
        x, y, _, high = tree.bbox(tree.focus()) or (0, 0, 0, 0)
        menu.tk_popup(tree.winfo_rootx() + x + 40, tree.winfo_rooty() + y + high)
        return "break"
    tree.bind("<Button-3>", popup)
    for key in ("<Shift-F10>", "<Menu>", "<App>"):  # the menu key has another name on Windows
        try:
            tree.bind(key, by_key)
        except tk.TclError:
            pass
    return menu


def more_button(parent, items, text="More"):
    """A small dropdown button for the less common actions: items [(label, command) or None for a line]."""
    btn = ttk.Menubutton(parent, text=text)
    menu = tk.Menu(btn, tearoff=0)
    for item in items:
        if item is None:
            menu.add_separator()
        else:
            menu.add_command(label=item[0], command=item[1])
    btn["menu"] = menu
    return btn


class ScrollFrame(ttk.Frame):
    """Holds a pane's content. When there is room the content stretches to fill it (parts packed with expand=True
    still grow); when the window is too short the content scrolls instead of being cut off at the bottom."""

    def __init__(self, parent):
        super().__init__(parent)
        self.canvas = tk.Canvas(self, highlightthickness=0, borderwidth=0)
        self.bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview, style="Page.Vertical.TScrollbar")
        self.canvas.configure(yscrollcommand=self.bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner = ttk.Frame(self.canvas)
        self.window = self.canvas.create_window(0, 0, window=self.inner, anchor="nw")
        self._pending = None
        self.canvas.bind("<Configure>", lambda e: self.schedule())
        self.inner.bind("<Configure>", lambda e: self.schedule())

    def schedule(self):
        """Lay out once things settle. The inner frame is given a fixed height, so it gets no <Configure> of its
        own when its content grows (text rewrapping, a list adding lines); the parts inside it do, as the room
        they are given changes. bind_wheel() hooks those up too."""
        if self._pending is None:
            self._pending = self.after_idle(self.layout)

    def layout(self):
        self._pending = None
        width, height, need = self.canvas.winfo_width(), self.canvas.winfo_height(), self.inner.winfo_reqheight()
        self.canvas.itemconfigure(self.window, width=width, height=max(height, need))
        self.canvas.configure(scrollregion=(0, 0, width, max(height, need)))
        if need > height + 1 and not self.bar.winfo_manager():
            self.bar.pack(side="right", fill="y", before=self.canvas)
        elif need <= height + 1 and self.bar.winfo_manager():
            self.bar.pack_forget()
            self.canvas.yview_moveto(0)

    def natural_size(self):
        """Ask for the room the content needs (dialogs size themselves by it; panes are given theirs)."""
        self.update_idletasks()
        self.canvas.configure(width=self.inner.winfo_reqwidth() + self.bar.winfo_reqwidth(), height=self.inner.winfo_reqheight())

    def bind_wheel(self):
        """Mouse wheel over the pane scrolls it (boxes that scroll themselves keep their own wheel). Also re-lays
        out the pane whenever a part inside it changes size."""
        stack = [self.canvas]
        while stack:
            w = stack.pop()
            stack += w.winfo_children()
            if w is not self.canvas and w is not self.inner:
                w.bind("<Configure>", lambda e: self.schedule(), add="+")
            if not isinstance(w, (tk.Text, tk.Listbox, ttk.Treeview, ttk.Scrollbar)):
                w.bind("<MouseWheel>", self.wheel, add="+")
            if not isinstance(w, (ttk.Label, tk.Label, ttk.Frame, tk.Frame, ttk.LabelFrame, ttk.Scrollbar, ttk.Separator,
                                  tk.Canvas)):
                w.bind("<FocusIn>", self.follow, add="+")  # (Tab would stop at a label that has a binding for it)

    def follow(self, event):
        """What gets the keyboard comes into view."""
        self.reveal(event.widget)

    def reveal(self, w):
        if not self.bar.winfo_manager() or w is self.canvas or not isinstance(w, tk.Misc):
            return
        top, room = w.winfo_rooty() - self.inner.winfo_rooty(), self.canvas.winfo_height()
        seen, whole = self.canvas.canvasy(0), max(1, self.inner.winfo_height())
        if top < seen or top + min(w.winfo_height(), room) > seen + room:
            self.canvas.yview_moveto(max(0, top - 20 if top < seen else top + min(w.winfo_height(), room - 20) - room + 20) / whole)

    def wheel(self, event):
        if self.bar.winfo_manager():
            self.canvas.yview_scroll(int(-event.delta / 120) or (-1 if event.delta > 0 else 1), "units")


class FlowFrame(ttk.Frame):
    """A row of filters or buttons that wraps onto more lines when the window is too narrow, instead of pushing
    the last ones out of sight. Create the parts with this frame as parent, then add() them in order; to keep a
    label with its box, put both in a small ttk.Frame and add that. Pack the FlowFrame with fill="x"."""

    def __init__(self, parent, **kw):
        super().__init__(parent, **kw)
        self.items, self.one_row = [], False  # one_row: what does not fit is left out
        self.bind("<Configure>", lambda e: self.reflow())

    def show(self, widgets):
        """Show these of the widgets added before, in this order."""
        for w, _ in self.items:
            if w not in widgets:
                self.leave_out(w)
        self.items = [(w, (0, 4)) for w in widgets]
        self.reflow()

    def leave_out(self, w):
        w.place_forget()
        w.state(["disabled"])  # or the arrow keys would still go there

    def add(self, widget, padx=(0, 8)):
        self.items.append((widget, padx))
        widget.bind("<Configure>", lambda e: self.after_idle(self.reflow), add="+")
        self.reflow()
        return widget

    def reflow(self):
        width = self.winfo_width()
        if width <= 1:  # not laid out yet: one row at its natural width
            width = sum(w.winfo_reqwidth() + sum(p) for w, p in self.items) or 1
        x = y = row_h = 0
        for w, (left, right) in self.items:
            need = w.winfo_reqwidth() + left + right
            if x + need > width and self.one_row:
                self.leave_out(w)
                continue
            if x and x + need > width:
                x, y, row_h = 0, y + row_h + 2, 0
            if self.one_row:
                w.state(["!disabled"])
            w.place(x=x + left, y=y)
            x += need
            row_h = max(row_h, w.winfo_reqheight())
        height = y + row_h
        if int(str(self.cget("height")) or 0) != height:
            self.configure(height=height)
        natural = sum(w.winfo_reqwidth() + sum(p) for w, p in self.items)
        if int(str(self.cget("width")) or 0) != min(natural, 400):
            self.configure(width=min(natural, 400))


def labeled(flow, text, make):
    """A label and its box kept together as one part of a FlowFrame. make(parent) builds the box; returns it."""
    pair = ttk.Frame(flow)
    ttk.Label(pair, text=text).pack(side="left")
    box = make(pair)
    box.pack(side="left", padx=(4, 0))
    flow.add(pair, padx=(0, 12))
    return box


class PaneKeeper:
    """Keep a PanedWindow's dividers at the same proportions when the window is resized.

    Tk otherwise takes all of a shrink from the LAST pane, which can squeeze it to nothing. Dragging a divider
    sets the new proportions. shares: each divider's position as a fraction of the whole (0-1).
    first_min: the first pane's smallest size in pixels (or a function giving it), so a share that suits one
    screen does not squeeze the pane to nothing on another (DPI scaling, a shorter window). cap: the most of the
    whole that minimum may take (so the other panes keep room in a short window).
    """

    def __init__(self, paned, shares, first_min=0, cap=0.6):
        self.paned, self.shares, self.first_min, self.cap = paned, list(shares), first_min, cap
        paned.bind("<Configure>", lambda e: self.apply(), add="+")
        paned.bind("<ButtonRelease-1>", lambda e: (self.remember(), self.apply()), add="+")

    def total(self):
        vertical = str(self.paned.cget("orient")) == "vertical"
        return self.paned.winfo_height() if vertical else self.paned.winfo_width()

    def apply(self):
        total = self.total()
        if total < 50:  # not laid out yet
            return
        for i in range(min(len(self.paned.panes()) - 1, len(self.shares))):
            pos = int(total * self.shares[i])
            if i == 0 and self.first_min:
                least = self.first_min() if callable(self.first_min) else self.first_min
                pos = max(pos, min(least, int(total * self.cap)))
            self.paned.sashpos(i, pos)

    def remember(self):
        total = self.total()
        if total >= 50:
            dividers = len(self.paned.panes()) - 1
            self.shares[:dividers] = [self.paned.sashpos(i) / total for i in range(dividers)]

    def set(self, shares):
        self.shares = list(shares)
        self.apply()


@contextlib.contextmanager
def busy(widget):
    """Hourglass cursor while something slow runs (imports, writing packages), so the window does not look hung."""
    top = widget.winfo_toplevel()
    top.configure(cursor="watch")
    top.update_idletasks()
    try:
        yield
    finally:
        top.configure(cursor="")


def stig_families(app, stig_ids):
    """[(family name, grouped?, [(stig_id, part)])] in name order. 'grouped' is False for a STIG that has no family
    part (an OS or application STIG): it is shown on its own instead of under a heading."""
    families = {}
    for sid in sorted(stig_ids, key=app.short):
        family, part = assess.stig_family(app.short(sid))
        families.setdefault(family, []).append((sid, part))
    return [(name, any(part for _, part in items), items) for name, items in families.items()]


def select_first(parent, what):
    """A button was pressed with nothing selected: say what to select instead of silently doing nothing."""
    messagebox.showinfo("Select first", f"Select {what} first.", parent=parent)


# Every window is sized here. A remote desktop session takes over the display scaling of the PC it is opened from, so
# the same 1080p screen can have room for 1920x1080, 1536x864 or 1280x720 of this program's pixels. A window with a
# fixed size then ends below the taskbar - with its Save button. So: sizes are wishes, never more than fits; and the
# buttons are laid out first (pin_bottom), so a short window shrinks the lists above them.

def screen_area(window):
    """(x, y, width, height) that windows can use on the screen the window is on: without the taskbar."""
    try:
        import ctypes
        from ctypes import wintypes

        class Info(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("monitor", wintypes.RECT), ("work", wintypes.RECT),
                        ("flags", wintypes.DWORD)]
        user32 = ctypes.windll.user32
        user32.MonitorFromWindow.restype = ctypes.c_void_p
        user32.MonitorFromWindow.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        user32.GetMonitorInfoW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        info = Info(size=ctypes.sizeof(Info))
        if user32.GetMonitorInfoW(user32.MonitorFromWindow(window.winfo_id(), 2), ctypes.byref(info)):
            r = info.work
            if r.right - r.left > 200 and r.bottom - r.top > 200:
                return r.left, r.top, r.right - r.left, r.bottom - r.top
    except (ImportError, AttributeError, OSError, ValueError):
        pass  # not Windows
    return 0, 0, window.winfo_screenwidth(), window.winfo_screenheight() - 40


def size_window(window, width=0, height=0, parent=None):
    """Size a window to what was asked for (or what its content needs, if that is more), never more than the
    screen has room for, and put it in the middle of its parent."""
    if isinstance(window, tk.Toplevel) and not window.bind("<Escape>"):
        def escape(_):  # the same as the X: a window that asks about unsaved changes asks here too
            close = window.protocol("WM_DELETE_WINDOW")
            window.tk.call(close) if close else window.destroy()
        window.bind("<Escape>", escape)
    window.update_idletasks()
    scale = text_scale(window)
    left, top, room_w, room_h = screen_area(parent or window)
    room_w, room_h = room_w - 16, room_h - int(40 * scale)  # the window's own border and title bar
    w = min(max(int(width * scale), window.winfo_reqwidth()), room_w)
    h = min(max(int(height * scale), window.winfo_reqheight()), room_h)
    x, y = left + (room_w - w) // 2, top + (room_h - h) // 2
    if parent is not None and parent.winfo_viewable():
        x = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - h) // 3
    x, y = max(left, min(x, left + room_w - w)), max(top, min(y, top + room_h - h))
    window.geometry(f"{w}x{h}+{x}+{y}")
    window.resizable(True, True)
    window.minsize(min(w, int(420 * scale)), min(h, int(260 * scale)))


def first_focus(window):
    """No field of this window asked for the keyboard: the first one gets it. Only some time after the window came up:
    Tk does a focus_set() when that field is on the screen, and until then a box with 'No' marked would look like one
    where nothing is."""
    try:
        if window.winfo_exists() and window.focus_lastfor() in (None, window):
            first = window.tk_focusNext()
            if first is not None and str(first).startswith(f"{window}."):
                first.focus_set()
    except (KeyError, tk.TclError):
        pass


def show_modal(window, parent, width=0, height=0, wait=True):
    """Size a dialog, keep it in front of its parent, and (wait) return when it is closed."""
    size_window(window, width, height, parent)
    try:
        before = window.grab_current()  # the dialog this one was opened from
    except (KeyError, tk.TclError):
        before = None
    try:
        window.wait_visibility()  # a window that is not on screen yet cannot take the input
        window.grab_set()
        window.after(200, lambda: first_focus(window))
    except tk.TclError:
        if not window.winfo_exists():
            return
    if wait:
        parent.wait_window(window)
        try:
            parent.winfo_exists()
        except tk.TclError:
            return  # the whole tool was closed
        if before is not None and before is not window and before.winfo_exists() and before.winfo_viewable():
            before.grab_set()
        if parent.winfo_exists():  # the keyboard goes back to where it was, so Ctrl+S and Escape work at once
            (parent.focus_lastfor() or parent).focus_set()


def pin_bottom(widget, **pack):
    """Give a button row its place at the bottom before anything else in its frame gets any, so it is the last
    thing to disappear when the window is short."""
    others = [w for w in widget.master.pack_slaves() if w is not widget]
    widget.pack(side="bottom", **{"fill": "x", **pack}, **({"before": others[0]} if others else {}))


def maximize(window, width, height, near=None):
    """Start maximised. Only for windows with their own maximise button (not dialogs that belong to another
    window: Windows shows those full screen with no way back). near: a place ("800x600+10+20") on the screen to use."""
    owner = window.master if isinstance(window.master, (tk.Tk, tk.Toplevel)) else None
    size_window(window, width, height, owner)  # on the owner's screen
    if near:
        window.geometry(near[re.search(r"[+-]", near).start():])
    try:
        window.state("zoomed")
    except tk.TclError:
        pass


@contextlib.contextmanager
def progress(parent, text):
    """Gives a callback(done, total). When the work takes longer than a moment, a small window shows how far it is,
    and the program keeps answering Windows (no 'Not responding')."""
    state = {"start": time.monotonic(), "win": None, "last": 0}

    def step(done, total):
        now = time.monotonic()
        if state["win"] is None:
            if now - state["start"] < 0.6 or done >= total:
                return
            win = state["win"] = Window(parent)
            win.title("Working")
            win.transient(parent.winfo_toplevel())
            win.protocol("WM_DELETE_WINDOW", lambda: None)
            state["label"] = ttk.Label(win, text="", padding=(24, 16, 24, 4))
            state["label"].pack()
            state["bar"] = ttk.Progressbar(win, length=int(320 * text_scale(parent)), maximum=total)
            state["bar"].pack(padx=24, pady=(4, 20))
            show_modal(win, parent.winfo_toplevel(), wait=False)
        if now - state["last"] > 0.1 or done == total:
            state["last"] = now
            state["label"].configure(text=f"{text} {done} of {total}")
            state["bar"].configure(value=done)
            state["win"].update()
    with busy(parent):
        try:
            yield step
        finally:
            if state["win"] is not None:
                state["win"].grab_release()
                state["win"].destroy()


def open_folder(path):
    try:
        os.startfile(path)  # Windows
    except FileNotFoundError:
        messagebox.showinfo("Not there any more", f"It was moved, renamed or deleted:\n{path}\n\nFile > Open output folder shows "
                                                  "all packages.")
    except Exception:
        pass


# ---------------------------------------------------------------- application

def use_look(name):
    """Light or dark: the colour names of look.py, here too."""
    look.use_look(name)
    globals().update({key: getattr(look, key) for key in look.COLOURS})


class App(tk.Tk):
    def __init__(self, again=None):
        """again: where to go on after change_look (see there)."""
        super().__init__()
        self.title("STIG Group Assessment Tool")
        self.again, back = None, again or {}
        use_look(back.get("look") or store.load_my_view().get("look"))
        self.configure(background=look.BG)
        if back:  # not seen while it is being built, or it would flash up in light grey
            self.see_through(0)
        if back.get("place") and not back.get("zoomed"):
            self.geometry(back["place"])
        else:
            maximize(self, 1320, 840, back.get("place"))
        left, top, w, h = screen_area(self)  # still usable snapped to half of a 1920x1080 screen at 125% scaling
        self.minsize(min(760, w), min(560, h))
        apply_theme(self)
        look.app_icon(self)
        self.tips = Tips(self)

        self.run, self.run_mtime = None, None
        self.open_editors = set()
        self.status = tk.Label(self, anchor="w", bg=QUIET_BG, fg=MUTED, padx=10, pady=3)
        self.status.pack(side="bottom", fill="x")
        tk.Frame(self, bg=BORDER, height=1).pack(side="bottom", fill="x")
        self.load_data()

        # The sidebar picks the page: running an assessment (most people, most of the time) or setting up (STIGs, rules,
        # groups, fix commands).
        self.mode, self.page = tk.StringVar(value=self.start_mode()), tk.StringVar()
        self.side = Sidebar(self)
        self.side.pack(side="left", fill="y")
        head = ttk.Frame(self)
        head.pack(fill="x", padx=12, pady=(8, 0))
        self.title_label = ttk.Label(head, text="", style="Page.TLabel")
        self.title_label.pack(side="left")
        self.next_step = ttk.Label(head, text="", foreground=HEADING, font=STRONG)
        self.next_step.pack(side="left", padx=(16, 0))
        self.next_step.bind("<Button-1>", lambda e: self.next_page is not None and self.go_to(self.next_page))
        self.next_page = None
        self.steps = StepBar(head, self)

        self.nb = ttk.Notebook(self, style="Pages.TNotebook", takefocus=0)
        self.nb.pack(fill="both", expand=True, padx=(6, 6), pady=(2, 4))
        self.checklists, self.queue, self.groups = ChecklistsTab(self.nb, self), QueueTab(self.nb, self), \
            GroupsTab(self.nb, self)
        self.fixes, self.assess, self.harden = FixTab(self.nb, self), AssessTab(self.nb, self), HardenTab(self.nb, self)
        self.tabs = [self.checklists, self.groups, self.queue, self.fixes, self.assess, self.harden]
        for tab in self.tabs:
            self.nb.add(tab)
        self.modes = {"run": [self.assess, self.harden], "setup": [self.checklists, self.groups, self.queue,
                                                                   self.fixes]}
        self.build_menu()
        self.show_mode()
        # Teammates may have changed things: re-read the shared data whenever a tab is opened.
        self.nb.bind("<<NotebookTabChanged>>", lambda e: (self.show_page(), self.reload()))
        self.bind("<F5>", lambda e: self.reload())
        self.bind("<FocusIn>", lambda e: self.after(50, self.leave_hidden), add="+")  # also after a window was closed
        self.protocol("WM_DELETE_WINDOW", self.quit_app)
        for event in ("<MouseWheel>", "<Button-4>", "<Button-5>"):  # scrolling past a dropdown must not change it
            self.unbind_class("TCombobox", event)
        self.load_newest_run(back.get("run"))
        self.refresh_all()
        if back.get("assess"):
            self.assess.go_back(back["assess"])
            group, mode = back["harden"]
            self.harden.mode.set(mode)
            if group in self.harden.group_box["values"]:
                self.harden.group_var.set(group)
        else:
            self.go_on()
        if back.get("page"):
            self.go_to(getattr(self, back["page"]))
        if back:
            self.update_idletasks()
            self.see_through(1)
        self.after(200, self.warn_unreadable)
        if back.get("run") and (self.run or {}).get("id") != back["run"]:
            self.after(250, lambda: messagebox.showwarning("Assessment run", f"The run you had open ({back['run']}) is not there "
                                                           "any more. The newest one is shown now."))
        self.after(300, self.first_start)
        self.after(600, self.tidy_fixes)

    def first_start(self):
        self.first_start_rules()
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return  # closed, to start again with the shared folder
        if not store.load_my_view().get("quick_start_seen"):
            QuickStart(self)
            store.save_my_view({"quick_start_seen": True})

    def load_newest_run(self, first=None):
        """The newest run that can be read; a damaged file is skipped (and named by warn_unreadable). first: the id of a
        run to prefer."""
        self.bad_runs = []
        runs = store.list_runs()
        for path in [p for p in runs if p == (store.run_path(first) if first else None)] + runs[:20]:
            try:
                mtime = path.stat().st_mtime  # before reading: a save in between then shows as a change
                run = store.load_run(path)
                if run:
                    return self.set_run(run, mtime)
            except OSError as e:
                self.bad_runs.append((str(path), str(e)))

    def warn_unreadable(self):
        bad = store.unreadable() + self.bad_runs
        if bad:
            messagebox.showwarning(
                "Some shared files cannot be read",
                f"{len(bad)} file(s) are damaged or in use. The rest works; what these files hold is missing or "
                "shown as it was last read.\n\n" + "\n\n".join(f"{p}\n   {why[:150]}" for p, why in bad[:5])
                + (f"\n\n... and {len(bad) - 5} more" if len(bad) > 5 else "")
                + "\n\nSettings have daily copies in data/backups. A damaged rule or group can be restored from the "
                  "share's previous versions, or deleted.", parent=self)

    def ask_shared_folder(self):
        """First start with no data: a new teammate must not start a private copy by accident. True: go on here."""
        first = "No - I am setting it up for the first time"
        pick = ask_choice(self, "Welcome", "Is your team already using this tool?\n\nIf so, choose the team's shared folder, "
                                "so you see the same checklists, rules and results.",
                          ["Yes - choose the team's shared folder...", first], initial=first)
        if not pick or pick == first:
            return bool(pick)
        folder = filedialog.askdirectory(title="Choose the team's shared folder (it holds a folder named 'data')")
        if not folder:
            return False
        if os.path.basename(folder.rstrip("/\\")).lower() == "data":
            folder = os.path.dirname(folder.rstrip("/\\"))
        if not os.path.isdir(os.path.join(folder, "data", "rules")):
            messagebox.showerror("Not the shared folder", f"{folder} has no folder 'data' with rules in it.\n\nAsk a "
                                 "teammate for the path in the bottom line of their window, then start the tool again.")
            return False
        (store.paths.root / "shared_data_path.txt").write_text(os.path.normpath(folder) + "\n", encoding="utf-8")
        messagebox.showinfo("Shared folder set", "Done. The tool closes now. Start it again to work with the team's data.")
        self.destroy()
        return False

    def first_start_rules(self):
        """A fresh install with no rules picks up the rules file shipped with the program."""
        bundled = store.bundled_rules_path()
        if self.rules_db["rules"] or not bundled.exists():
            return
        if store.paths.workspace == store.paths.root and not self.ask_shared_folder():
            return
        try:
            rep = store.import_rules(bundled)
        except (ValueError, OSError) as e:
            return messagebox.showwarning("Rules", f"Could not load the shipped rules file: {e}")
        self.reload()
        self.tidy_fixes()
        drafts_ = sum(1 for r in self.rules_db["rules"] if r.get("state") == "draft")
        messagebox.showinfo("Rules loaded", f"This looks like a new install, so the {rep['added']} rules shipped in "
                                            f"{bundled.name} were loaded.\n\nImport your blank checklists (1 "
                                            "Checklists, on the left) - the rules attach to them by STIG and Vuln ID.\n\n"
                                            f"{drafts_} of them are DRAFTS: they check nothing until you have "
                                            "tested and activated them (Rules page > Try drafts on real output).")

    def tidy_fixes(self):
        """One-time tidies of saved rules: fix commands holding the whole DoD banner are shortened to
        <DOD_BANNER> (a team site value); an old 'Extra comment' becomes per-result Reason text."""
        try:
            changed = harden.compact_stored_fixes(self.rules_db["rules"])
            changed += assess.move_extra_comments(self.rules_db["rules"])
            if changed:
                self.reload()
        except (OSError, ValueError):
            pass  # shared data not writable right now - try again next start

    # -- modes and menus
    def start_mode(self):
        saved = store.load_my_view().get("mode")
        if saved in ("run", "setup"):
            return saved
        return "run" if self.index and self.groups_db.get("groups") else "setup"

    def show_mode(self):
        """Go to the first page of the part in self.mode."""
        self.nb.select(self.modes[self.mode.get()][0])
        self.show_page()

    def show_page(self):
        """The page changed: the sidebar and the title follow."""
        tab = self.nametowidget(self.nb.select())
        name = next(n for n in Sidebar.PAGES if getattr(self, n) is tab)
        self.page.set(name)
        self.title_label.configure(text=Sidebar.PAGES[name].lstrip("1234 "))
        self.leave_hidden()
        mode = "run" if tab in self.modes["run"] else "setup"
        self.mode.set(mode)
        if store.load_my_view().get("mode") != mode:
            store.save_my_view({"mode": mode})
        self.show_next_step()

    def leave_hidden(self):
        """What is not on the screen does not keep the keyboard: Ctrl+Enter would save a decision that nobody sees."""
        now = str(self.tk.call("focus"))  # (not focus_get(): that fails on an open dropdown list)
        if now in ("", ".") or not self.winfo_viewable() or str(self.tk.call("winfo", "toplevel", now)) != ".":
            return
        button = self.side.buttons.get(self.page.get())
        if button and not self.tk.getboolean(self.tk.call("winfo", "viewable", now)) and button.winfo_viewable():
            button.focus_set()

    def show_next_step(self):
        """While something is missing, the line next to the title says what to do next."""
        active = any(r.get("state") == "active" for r in self.rules_db["rules"])
        drafts_ = sum(1 for r in self.rules_db["rules"] if r.get("state") == "draft")
        used = {s for g in self.groups_db.get("groups", []) for s in g["stigs"]}
        if used and active:  # (rules of STIGs that no group has do not count)
            active = any(row["automated"] for g in self.groups_db["groups"] for row in assess.coverage(g, self.rules_db, self.index))
        todo = ("import a blank checklist (1 Checklists, on the left)" if not self.index else
                "create a device group (2 Device groups, on the left)" if not self.groups_db.get("groups") else
                ("turn on rules - " + (f"{drafts_} drafts are waiting (3 Rules, on the left)" if drafts_ else
                                       "make the first one (3 Rules, on the left)"))
                if not active else "")
        self.next_page = (self.checklists if not self.index else self.groups if not self.groups_db.get("groups") else self.queue) \
            if todo else None
        self.next_step.configure(text=f"Next: {todo}" if todo else "", cursor="hand2" if todo else "")
        self.steps.show(self.mode.get() == "run" and not todo)

    def go_to(self, tab):
        self.nb.select(tab)

    def build_menu(self):
        # A bar of our own: Windows draws the menu bar of a window itself, white in any look.
        bar = ttk.Frame(self, padding=(4, 2))
        bar.pack(side="top", fill="x", before=self.status)
        came_from = []

        def remember():
            now = self.focus_get()
            if now not in bar.winfo_children():
                came_from[:] = [now]

        def enter(_):
            remember()
            bar.winfo_children()[0].focus_set()
            return "break"

        def leave(_=None):
            if came_from and came_from[0] is not None and came_from[0].winfo_exists():
                came_from[0].focus_set()
        self.bind("<F10>", enter)
        self.menu_bar = bar

        def cascade(label, items):
            button = ttk.Menubutton(bar, text=label, style="Bar.TMenubutton")
            button.pack(side="left")
            sub = tk.Menu(button, tearoff=0)
            button["menu"] = sub

            def drop(_=None):
                remember()
                button.focus_set()
                button.tk.call("ttk::menubutton::Popdown", button)
                return "break"
            button.bind("<Escape>", leave)
            for key in ("<Return>", "<Down>"):  # as in the menu bar of Windows
                button.bind(key, drop)
            self.bind(f"<Alt-{label[0].lower()}>", drop)
            for key, step in (("<Left>", -1), ("<Right>", 1)):
                button.bind(key, lambda e, step=step: (lambda all: all[(all.index(button) + step) % len(all)].focus_set())(
                    bar.winfo_children()))
            for item in items:
                if item is None:
                    sub.add_separator()
                else:
                    sub.add_command(label=item[0], command=lambda do=item[1]: (
                        leave() if self.focus_get() is button else None, do()))
            return sub

        cascade("File", [("Open previous assessment run...", lambda: (self.go_to(self.assess),
                                                                     self.assess.open_run())),
                         ("Open input folder", lambda: open_folder(store.paths.input)),
                         ("Open output folder", lambda: open_folder(store.paths.output)),
                         None, ("Refresh (F5)", self.reload), ("Exit", self.quit_app)])
        cascade("Assessment", [("Show the last collection script", lambda: self.assess.show_script()),
                               ("Re-run the assessment with the latest rules and groups",
                                lambda: (self.go_to(self.assess), self.assess.reevaluate())),
                               ("Write checklist packages for ALL groups...",
                                lambda: (self.go_to(self.assess), self.assess.write(all_groups=True)))])
        cascade("Rules", [("Create starter drafts...", lambda: (self.go_to(self.queue), self.queue.starter_drafts())),
                          ("Try drafts on real output...", lambda: TryRulesWindow.open(self)),
                          None,
                          ("Import rules...", lambda: (self.go_to(self.queue), self.queue.import_rules())),
                          ("Export rules...", self.queue.export_rules)])
        team = cascade("Team settings", [])
        self.fmt_var = tk.StringVar(value=self.settings["output_format"])
        team.add_command(label="Checklist output format:", state="disabled")
        for fmt, label in checklist.FORMAT_LABELS.items():
            team.add_radiobutton(label=f"    {label}", value=fmt, variable=self.fmt_var, command=self.set_format)
        team.add_separator()
        team.add_command(label="Where reasons go in the checklist...", command=lambda: PlacementDialog(self))
        team.add_command(label="Port roles (uplink / downlink / access / trusted / your own)...",
                         command=lambda: PortRolesDialog(self))
        team.add_command(label="Site values (DoD banner, NTP / AAA / syslog servers...)...",
                         command=lambda: SiteValuesDialog(self))
        view = cascade("View", [])
        self.look_var = tk.StringVar(value=look.LOOK)
        for name, label in LOOKS.items():
            view.add_radiobutton(label=f"{label} colours", value=name, variable=self.look_var, command=self.change_look)
        cascade("Help", [("Quick start", lambda: QuickStart(self)),
                         ("Open the README", lambda: open_folder(store.paths.root / "README.md"))])

    def set_format(self):
        fmt = self.fmt_var.get()
        if fmt != self.output_format:
            if not messagebox.askyesno("Checklist format", "Change the checklist format for EVERYONE on the team to "
                                       f"{checklist.FORMAT_LABELS[fmt]}?", default="no", parent=self):
                self.fmt_var.set(self.output_format)
                return
            store.set_setting("output_format", fmt)
            self.reload()

    # -- shared data
    def load_data(self):
        if not store.paths.data.is_dir():  # not the same as 'there are no rules and groups'
            raise store.StoreError(f"The data folder cannot be reached now:\n{store.paths.data}\n\nThe screen still shows what "
                                   "was read last. Try again (F5) when the folder is there.")
        self.settings = store.load_settings()
        engine.set_port_roles(self.settings["port_roles"])
        self.rules_db = store.load_rules()
        self.groups_db = store.load_groups()
        self.index = store.control_index()
        fmt = checklist.FORMAT_LABELS[self.settings["output_format"]]
        if hasattr(self, "fmt_var"):
            self.fmt_var.set(self.settings["output_format"])
            self.show_next_step()
        bad = store.unreadable()
        self.status.configure(fg=BAD if bad else MUTED, text=(
            f"{len(bad)} shared file(s) cannot be read: {', '.join(os.path.basename(p) for p, _ in bad[:3])}     "
            if bad else "") + ("Team data: " if store.paths.workspace != store.paths.root else "Data on THIS PC only: ")
                                   + f"{store.paths.data}     Signed in as {store.current_user()} on "
                                   f"{store.current_host()}     Checklist output: {fmt}     F5 = refresh")

    def reload(self):
        """Re-read rules, groups, settings and templates (picks up teammates' changes)."""
        self.load_data()
        tab = self.nametowidget(self.nb.select()) if hasattr(self, "nb") and self.nb.select() else None
        if tab in getattr(self, "tabs", []):
            tab.refresh()

    def refresh_all(self):
        for tab in self.tabs:
            tab.refresh()

    @property
    def output_format(self):
        return self.settings["output_format"]

    def formats_text(self, stig_id):
        """'.ckl (Viewer 2.x) + .cklb (Viewer 3)' - which checklist files exist for this STIG."""
        s = self.index.get(stig_id)
        if not s:
            return "not imported"
        return " + ".join(FORMAT_SHORT[f] for f in sorted(s["formats"]))

    def stig_label(self, stig_id):
        s = self.index.get(stig_id)
        return f"{s['short']}  {s['release']}  [{self.formats_text(stig_id)}]" if s else f"{stig_id} (not imported)"

    def short(self, stig_id):
        s = self.index.get(stig_id)
        return s["short"] if s else stig_id

    def rule_by_id(self, rule_id):
        return next((r for r in self.rules_db["rules"] if r["id"] == rule_id), None)

    # -- assessment run (one file per run, shared)
    def set_run(self, run, mtime=None):
        self.run, self.run_mtime = run, mtime

    def changed_on_disk(self):
        path = store.run_path(self.run["id"])
        try:
            return bool(self.run_mtime) and abs(path.stat().st_mtime - self.run_mtime) > 0.01
        except OSError:
            return False

    def sync_run(self):
        """Take over what teammates did with this run: a re-run of the whole run, or decisions on some checks."""
        if not self.run:
            return
        try:
            if self.changed_on_disk():
                path = store.run_path(self.run["id"])
                mtime = path.stat().st_mtime
                self.set_run(store.load_run(path), mtime)
            else:
                store.merge_decisions(self.run)
        except OSError:
            pass  # being written right now; the next refresh takes it

    def save_run(self):
        """Write the whole run (after an import or a re-run). Returns False when it was not saved."""
        if self.changed_on_disk():
            pick = ask_choice(self, "Someone else re-ran this run",
                              "A teammate saved this assessment run a moment ago. Both of your review decisions are "
                              "kept either way.",
                              ["Load theirs", "Save mine over theirs", "Cancel - save nothing"])
            if not pick or pick.startswith("Cancel"):
                return False
            if pick.startswith("Load"):
                self.sync_run()
                return False
        self.run_mtime = store.save_run(self.run)
        return True

    def decide(self, gid, picks, tokens):
        """Save the reviewer's decisions of one group's checks: picks {check: (final, comment), None to reset, or
        the fields of an earlier decision to put back},
        tokens {check: which earlier decision the reviewer was looking at}. Returns True when they were saved."""
        controls = lambda: self.run.get("results", {}).get(gid, {}).get("controls", {})
        before = {k: store.decision_basis(controls()[k]) for k in picks}  # what the reviewer was looking at
        self.sync_run()
        moved = [k for k in picks if k not in controls() or store.basis_changed(controls()[k], before[k])]
        if moved:
            self.assess.refresh()
            messagebox.showwarning("Results changed", f"A teammate re-ran this assessment, and the suggested result "
                                   f"or the failing devices of {len(moved)} of these checks changed. Nothing was saved: look at the new "
                                   "result and Apply again.", parent=self)
            return False
        changes = {}
        for k, pick in picks.items():
            c = controls()[k]
            if isinstance(pick, dict):  # an undo - of a decision that new output may have overtaken
                pick = {**pick, "recheck": bool(pick.get("recheck")) or bool(pick.get("decided")) and store.basis_changed(c, pick["decided"]),
                        "final": pick.get("final") if pick.get("reviewer_changed") else c["recommended"]}
            changes[k] = pick if isinstance(pick, dict) else assess.no_decision(c) if pick is None else assess.decision(c, *pick)
        kept = (*assess.no_decision({"recommended": ""}), "decided_by", "decided_at")
        self.replaced = {k: {f: copy.deepcopy(controls()[k].get(f)) for f in kept} for k in picks}  # for 'Undo'
        conflicts, saved = store.save_decisions(self.run["id"], gid, changes, tokens)
        if conflicts:
            shown = [f"{controls()[k]['vuln_id']}: {assess.label(d.get('final'))} by {d.get('decided_by', '?')} at "
                     f"{d.get('decided_at', '?')}\n   {(d.get('reviewer_comment') or '(no comment)')[:120]}"
                     for k, d in list(conflicts.items())[:5]]
            if not messagebox.askyesno(
                    "Decided by someone else", f"A teammate decided {len(conflicts)} of these checks while you had "
                    "them open:\n\n" + "\n".join(shown) + "\n\nReplace their decision with yours?\n(No = nothing is "
                    "saved and theirs stays.)", icon="warning", default="no", parent=self):
                self.assess.refresh()  # shows theirs
                return False
            _, saved = store.save_decisions(self.run["id"], gid, changes, tokens, force=True)
            for k, d in conflicts.items():
                self.replaced[k] = {f: copy.deepcopy(d.get(f)) for f in kept}
        for k, d in saved.items():
            controls()[k].update(d)
        return True

    def destroy(self):
        self.nb.unbind("<<NotebookTabChanged>>")  # tabs going away count as a change of tab
        for job in self.tk.splitlist(self.tk.call("after", "info")):
            self.tk.call("after", "cancel", job)
        self.run = None  # it can be large, and Tk keeps this object for a while
        super().destroy()

    def see_through(self, alpha):
        try:
            self.attributes("-alpha", alpha)
        except tk.TclError:
            pass

    def go_on(self):
        """The same group and filter as when the tool was closed, if it is still the same run."""
        place = store.load_my_view().get("place")
        if isinstance(place, dict) and self.run and place.get("run") == self.run["id"] \
                and all(isinstance(place.get(k), list) for k in ("rows", "ticked")) and place.get("filter") in self.assess.FILTERS:
            self.assess.go_back({"waiting": False, "group": "", **place})

    def change_look(self):
        """Light <-> dark. Colours are read when a window is built, so the main window closes and main.py opens it again
        in the new look, on the same page and with the same run."""
        name = self.look_var.get()
        if name == look.LOOK:
            return
        if not store.paths.data.is_dir():  # the new window could not read anything
            self.look_var.set(look.LOOK)
            return messagebox.showerror("Change the colours?", f"The data folder cannot be reached now:\n{store.paths.data}\n\n"
                                        "Try again when it is back.")
        again = {"look": name, "before": look.LOOK, "page": self.page.get(),
                 "harden": (self.harden.group_var.get(), self.harden.mode.get()), "assess": self.assess.place(), "run": self.run["id"] if self.run else None,
                 "place": self.geometry(), "zoomed": self.state() == "zoomed"}
        if self.quit_app("Change the colours?", "The window has to open again to change its colours. ", "Change anyway?"):
            store.save_my_view({"look": name})
            self.again = again
        else:
            self.look_var.set(look.LOOK)

    def quit_app(self, title="Close the tool?", before="", ask="Close anyway?"):
        """Close, unless a dialog is open or the user wants to save something first. Returns whether it closed."""
        try:
            path = self.tk.eval("grab current").split(" ")[0]  # an open dropdown list belongs to its window
            dialog = self.nametowidget(path.split(".popdown")[0]) if path else None
        except KeyError:
            dialog = None
        if dialog is not None and dialog.winfo_toplevel() is not self:  # Windows lets people close the main window
            dialog.winfo_toplevel().lift()                              # behind an open dialog
            self.bell()
            return False
        unsaved = [f"your changes to rule {e.r.get('id') or '(new)'} for {e.control['vuln_id']}" for e in self.open_editors
                   if not e.readonly and e.changed()]
        if self.fixes.dirty():
            unsaved.append(f"the fix commands of {self.fixes.loaded[0]} are not saved")
        self.assess.remember_unapplied()
        if self.assess.unapplied_count():
            unsaved.append(f"{self.assess.unapplied_count()} review change(s) were not applied: {self.assess.unapplied_names()}")
        if unsaved and not messagebox.askyesno(
                title, before + "Unsaved work will be lost:\n\n- " + "\n- ".join(unsaved) + f"\n\n{ask}",
                icon="warning", default="no"):
            return False
        for editor in list(self.open_editors):
            editor.release()
        if self.run:
            place = self.assess.place()
            store.save_my_view({"place": {"run": self.run["id"], **{k: place[k] for k in ("waiting", "group", "filter", "rows",
                                                                                          "ticked")}}})
        self.destroy()
        return True


# ---------------------------------------------------------------- 1. checklists

def word_diff(widget, old, new):
    """Write old -> new into a Text widget: removed words red + struck out, added words green."""
    a, b = re.split(r"(\s+)", old or ""), re.split(r"(\s+)", new or "")
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op == "equal":
            widget.insert("end", "".join(a[i1:i2]))
            continue
        if i2 > i1:
            widget.insert("end", "".join(a[i1:i2]), "del")
        if j2 > j1:
            widget.insert("end", "".join(b[j1:j2]), "ins")


def diff_text_widget(parent, height=20):
    t = ScrolledText(parent, wrap="word", font=UI_FONT, height=height)
    t.tag_configure("del", background=DEL_BG, overstrike=True)
    t.tag_configure("ins", background=INS_BG, underline=True)
    t.tag_configure("head", font=STRONG, spacing1=8)
    t.tag_raise("sel")
    return t


def show_control_diff(widget, old, new):
    """Fill a diff widget with every compared field of two versions of one control."""
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    if old is None or new is None:
        c = new or old
        widget.insert("end", ("ADDED in the newer release" if old is None else "REMOVED in the newer release")
                      + "\n", "head")
        widget.insert("end", f"{c['title']}\n\nCHECK:\n{c['check']}\n\nFIX:\n{c['fix']}")
    else:
        for field, name in checklist.COMPARE_FIELDS.items():
            same = (checklist.text_hash(old.get(field)) == checklist.text_hash(new.get(field))
                    if field in ("check", "fix") else (old.get(field) or "") == (new.get(field) or ""))
            widget.insert("end", f"{name.upper()}{'  (unchanged)' if same else '  (CHANGED)'}\n", "head")
            if same and field in ("check", "fix"):
                widget.insert("end", "(same as before)\n")
            else:
                word_diff(widget, old.get(field) or "", new.get(field) or "")
                widget.insert("end", "\n")
    widget.configure(state="disabled")


class Sidebar(ttk.Frame):
    """The pages of the tool. In a narrow window a slim strip: icons with a short name under them."""
    PAGES = {"assess": "Assessment", "harden": "Hardening scripts", "checklists": "1 Checklists",
             "groups": "2 Device groups", "queue": "3 Rules", "fixes": "4 Fix commands (optional)"}
    SHORT = ("Assess", "Harden", "1 Checklists", "2 Groups", "3 Rules", "4 Fixes")

    def __init__(self, app):
        super().__init__(app, style="Side.TFrame", padding=(6, 8))
        self.buttons, self.heads, self.wide = {}, [], None
        for name, text in self.PAGES.items():
            if name in ("assess", "checklists"):
                head = ttk.Label(self, text="Run an assessment" if name == "assess" else "Set up and rules",
                                 style="Side.TLabel")
                head.pack(fill="x", padx=4, pady=(4 if name == "assess" else 18, 4))
                self.heads.append(head)
            b = ttk.Radiobutton(self, text=text, value=name, variable=app.page, style="Nav.Toolbutton",
                                image=(icon(self, name, MUTED), "selected", icon(self, name, ACCENT)),
                                command=lambda name=name: app.go_to(getattr(app, name)))
            b.pack(fill="x", pady=1)
            self.buttons[name] = b
        app.bind("<Configure>", lambda e: self.fit(e.width) if e.widget is app else None, add="+")
        self.fit(app.winfo_width())

    def fit(self, width):
        wide = width >= 1500 * text_scale(self)
        if wide == self.wide:
            return
        self.wide = wide
        self.configure(padding=(6, 8) if wide else (3, 4))
        for (name, b), short in zip(self.buttons.items(), self.SHORT):
            b.configure(text=f"  {self.PAGES[name]}" if wide else short, compound="left" if wide else "top",
                        style="Nav.Toolbutton" if wide else "Small.Nav.Toolbutton")
            b.tip = "" if wide else self.PAGES[name]
        for head, text, small in zip(self.heads, ("Run an assessment", "Set up and rules"), ("Run", "Set up")):
            head.configure(text=text if wide else small)


class StepBar(ttk.Frame):
    """Where the assessment stands: Collect > Import > Review > Write. A click goes to that step."""
    NAMES = ("Collect", "Import", "Review", "Write")

    def __init__(self, parent, app):
        super().__init__(parent)
        self.app, self.buttons, self.full = app, [], None
        parent.bind("<Configure>", lambda e: self.fit(), add="+")
        for n, name in enumerate(self.NAMES):
            if n:
                ttk.Label(self, text="\u203a", foreground=MUTED).pack(side="left")
            b = ttk.Button(self, text=name, compound="left", style="Step.Toolbutton", command=lambda n=n: self.go(n))
            b.pack(side="left")
            self.buttons.append(b)

    def show(self, on):
        if on:
            self.pack(side="left", padx=(16, 0))
            self.refresh()
        else:
            self.pack_forget()

    def state_of(self):
        """[(marker, text)] for the four steps, and which one is next."""
        tab, run = self.app.assess, self.app.run
        results = (run or {}).get("results") or {}
        rows = tab.device_rows() if run else []
        failed, nogroup = sum(1 for r in rows if r[4] == "bad"), sum(1 for r in rows if not r[1])
        todo = {g: sum(1 for c in r["controls"].values() if assess.needs_decision(c)) for g, r in results.items()}
        left, stale = sum(todo.values()), bool(tab.stale_bar.winfo_manager())
        wrote = {g: tab.wrote[run["id"], g] for g in results if (run["id"], g) in tab.wrote}
        changed = [g for g, (then, _) in wrote.items() if then != tab.fingerprint(g)]
        unfinished = [g for g, (_, whole) in wrote.items() if not whole]
        done = [bool(run or tab.last_script), bool(results), bool(results) and not left and not stale,
                bool(results) and len(wrote) == len(results) and not changed]
        now = done.index(False) if False in done else None
        if run and left and any(r[4] == "bad" and r[1] for r in rows):
            now = 1  # 'Do this first': collect the failed devices again
        text, kinds = list(self.NAMES), ["good" if d else "empty" for d in done]
        if now is not None:
            kinds[now] = "now"
        if failed or nogroup:
            kinds[1] = "warn"
            text[1] += " (" + ", ".join(([f"{failed} failed"] if failed else [])
                                        + ([f"{nogroup} not in a group"] if nogroup else [])) + ")"
        if tab.waiting:  # a new script was copied: the next assessment has begun
            text[1] = "Import (waiting for the new output)"
            rest = ["empty", "empty"] if False not in done else ["good" if d else "empty" for d in done[2:]]
            return list(zip(["good", "now", *rest], text)), 1
        if stale:
            kinds[2], text[2] = "warn", text[2] + " (out of date)"
        elif left:
            groups = sum(1 for n in todo.values() if n)
            self.per_group = ", ".join(f"{g}: {n}" for g, n in sorted(todo.items()) if n)
            text[2] += f" ({left} to decide" + (f" in {groups} group{'s' if groups > 1 else ''}" if len(results) > 1 else "") + ")"
        elif results and not (wrote and len(wrote) == len(results)):
            blank = sum(1 for r in results.values() for c in r["controls"].values() if not c["rule_id"] and c["final"] is None)
            if blank:
                kinds[2], text[2] = "warn", text[2] + f" ({blank} not checked: no rule)"
        if changed:
            kinds[3], text[3] = "warn", text[3] + f" (write again: {', '.join(changed[:3])}{'...' if len(changed) > 3 else ''})"
        elif wrote and len(wrote) < len(results):
            text[3] += f" ({len(wrote)} of {len(results)} groups written)"
        elif unfinished:
            kinds[3], text[3] = "warn", text[3] + " (written, not finished)"
        return list(zip(kinds, text)), now

    def refresh(self):
        self.full = self.state_of()
        self.show_next_button()
        for (kind, text), b, name in zip(self.full[0], self.buttons, self.NAMES):
            b.configure(image=draw_marker(self, kind))
            b.tip = (f"{text}. " + (f"{self.per_group}. " if name == "Review" and "to decide" in text else "")
                     + "Click to go to this step.") if text != name else ""
        self.fit()

    def show_next_button(self):
        """Only the button of the step that is next is blue."""
        tab, now = self.app.assess, self.full[1]
        ready = bool(tab.results()) and tab.all_decided and now not in (0, 1) and not tab.is_written() \
            and not tab.stale_bar.winfo_manager()
        for b, on in ((tab.change_btn, bool(self.app.run) and not self.app.run.get("results")),
                      (tab.collect_btn, now == 0 and bool(self.app.groups_db.get("groups"))), (tab.import_btn, now == 1),
                      (tab.write_btn, ready)):
            b.configure(style="Accent.TButton" if on else "TButton")

    def fit(self):
        """In a narrow window the counts go (they are in the tooltips), then the names of the steps that are not next."""
        if not self.full or not self.winfo_manager():
            return
        steps, now = self.full
        room, scale = self.master.winfo_width() - self.winfo_x(), text_scale(self)
        font = tkfont.Font(root=self, font=STRONG)
        for texts in ([text for _, text in steps], self.NAMES, [name if n == now else "" for n, name in enumerate(self.NAMES)]):
            if sum(font.measure(x) + 45 * scale for x in texts) < room or room < 50:
                break
        for n, (b, text) in enumerate(zip(self.buttons, texts)):
            b.configure(text=text, style="Now.Step.Toolbutton" if n == now else "Step.Toolbutton")

    def go(self, n):
        tab = self.app.assess
        self.app.nb.select(tab)
        if n == 1 and any(r[4] == "bad" or not r[1] for r in tab.device_rows()):  # the step names them: show them
            tab.open_devices.set(True)
            tab.open_one(tab.open_setup)
            tab.dev_search.set("")
            tab.dev_show.set(tab.DEVICE_SHOW[2 if any(r[4] == "bad" for r in tab.device_rows()) else 1])
            tab.dev_tree.focus_set()
        elif n < 2:
            tab.open_setup.set(True)
            tab.open_one(tab.open_devices)
            (tab.collect_btn if n == 0 else tab.import_btn).focus_set()
        else:
            tab.open_setup.set(False)
            tab.open_devices.set(False)
            tab.arrange()
            (tab.res_tree if n == 2 else tab.reviewer_box).focus_set()


class ChecklistsTab(ttk.Frame):
    COLUMNS = [("release", "Current release", 170), ("formats", "Imported as", 330), ("controls", "Checks", 70),
               ("auto", "Automated", 80), ("manual", "Manual", 65), ("todo", "Not built", 75),
               ("review", "Need review", 85), ("note", "Notes", 420)]

    def __init__(self, nb, app):
        super().__init__(nb)
        self.app = app
        help_label(self, "Import the blank checklist (.ckl or .cklb) of each STIG you assess.",
                   more="Each STIG is one row; the arrow shows every file imported for it. When DISA publishes a "
                        "new quarterly release, import it here too, then select the STIG and click Compare "
                        "releases to see which rules need a look. Right-click a file to remove it.")
        row = ttk.Frame(self)
        row.pack(fill="x", padx=6)
        ttk.Button(row, text="Import checklist file(s)...", command=self.do_import, style="Accent.TButton").pack(side="left")
        ttk.Button(row, text="Compare releases...", command=self.compare).pack(side="left", padx=6)

        frame, self.tree = framed(self, lambda f: ttk.Treeview(f, columns=[c[0] for c in self.COLUMNS],
                                                               show="tree headings"))
        frame.pack(fill="both", expand=True, padx=6, pady=6)
        self.tree.heading("#0", text="STIG", anchor="w")
        scale = text_scale(self)
        heading_font = tkfont.nametofont("TkHeadingFont")
        design = [("#0", int(330 * scale), False)]
        self.tree.column("#0", width=design[0][1], stretch=False)
        for cid, heading, width in self.COLUMNS:
            self.tree.heading(cid, text=heading, anchor="w")
            width = max(int(width * scale), heading_font.measure(heading) + 24)
            self.tree.column(cid, width=width, stretch=cid == "note", anchor="w")
            design.append((cid, width, cid == "note"))
        fit_columns(self.tree, design)
        enable_sorting(self.tree)
        list_scrollbar(frame, self.tree)
        self.tree.pack(side="left", fill="both", expand=True)
        color_tags(self.tree, {"warn": "warn", "ok": "blank"})
        self.tree.tag_configure("file", foreground=MUTED)
        self.tree.tag_configure("family", background=GROUP_BG, font=STRONG)
        self.tree.tag_configure("stig", background=SUBGROUP_BG)
        self.tree.bind("<Double-1>", lambda e: self.compare())
        right_click_menu(self.tree, [("Compare releases...", self.compare), ("Remove this file...", self.do_remove)])

    def refresh(self):
        fmt = self.app.output_format
        opened = {i for top in self.tree.get_children() for i in [top, *self.tree.get_children(top)]
                  if self.tree.item(i, "open")}
        first_fill = not self.tree.get_children()
        keep = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        rows = []
        for family, grouped, items in stig_families(self.app, self.app.index):
            fam_iid = f"F::{family}"
            if grouped:
                self.tree.insert("", "end", iid=fam_iid, text=family, tags=("family",),
                                 open=first_fill or fam_iid in opened)
            rows += [(fam_iid if grouped else "", stig_id, part) for stig_id, part in items]
        totals = {}
        for parent, stig_id, part in rows:
            stig = self.app.index[stig_id]
            counts = {}
            for vuln_id in stig["order"]:
                state = assess.control_state(self.app.rules_db, stig_id, stig["controls"][vuln_id])
                counts[state] = counts.get(state, 0) + 1
            formats = " | ".join(f"{checklist.FORMAT_LABELS[f]} {rel.split(' ')[0]}"
                                 for f, rel in sorted(stig["formats"].items()))
            notes = []
            if fmt not in stig["formats"]:
                notes.append(f"Cannot be written: its {checklist.FORMAT_LABELS[fmt]} file is missing")
            elif stig["formats"][fmt] != stig["release"]:
                notes.append(f"Newest release only imported as the other format - import the "
                             f"{checklist.FORMAT_LABELS[fmt]} file")
            if counts.get("STIG changed - review"):
                notes.append(f"{counts['STIG changed - review']} rule(s) need review after a STIG update")
            pid = f"S|{stig_id}"
            self.tree.insert(parent, "end", iid=pid, text=part or stig["short"], open=pid in opened,
                             tags=("stig", "warn" if notes else "ok"),
                             values=(stig["release"], formats, len(stig["order"]), counts.get("Active", 0)
                                     + counts.get("STIG changed - review", 0), counts.get("Manual only", 0),
                                     counts.get("Needs rule", 0) + counts.get("Draft", 0),
                                     counts.get("STIG changed - review", 0), "; ".join(notes) or "OK"))
            if parent:
                t = totals.setdefault(parent, [0, 0, 0, 0, 0, 0])
                for i, n in enumerate((len(stig["order"]), counts.get("Active", 0)
                                       + counts.get("STIG changed - review", 0), counts.get("Manual only", 0),
                                       counts.get("Needs rule", 0) + counts.get("Draft", 0),
                                       counts.get("STIG changed - review", 0), 1 if notes else 0)):
                    t[i] += n
            current = {f: cat["id"] for f, cat in store.templates_for(stig_id).items()}
            for cat, s in reversed(store.releases_for(stig_id)):
                rel = checklist.release_label(s.get("version"), s.get("release_info"))
                mark = "CURRENT  " if current.get(cat["format"]) == cat["id"] else ""
                self.tree.insert(pid, "end", iid=f"C|{cat['id']}|{stig_id}", tags=("file",),
                                 text=checklist.FORMAT_LABELS[cat["format"]],
                                 values=(rel, cat.get("viewer", ""), len(s["controls"]), "", "", "", "",
                                         f"{mark}imported {cat['imported_at'][:16].replace('T', ' ')} by "
                                         f"{cat.get('imported_by', '?')} from {cat['source_name']}"))
        for fam_iid, (n, auto, manual, todo, review, warn) in totals.items():
            self.tree.item(fam_iid, tags=("family", "warn") if warn else ("family",),
                           values=("", f"{len(self.tree.get_children(fam_iid))} STIG(s)", n, auto, manual, todo,
                                   review, f"{warn} STIG(s) need attention - open to see" if warn else "OK"))
        empty_hint(self.tree, "No checklists yet. Click 'Import checklist file(s)...' and pick the blank checklist of each STIG.\n"
                              "No such file? In STIG Viewer: open the STIG, create a new checklist from it, save it (.ckl or .cklb).")
        focus_first(self.tree)
        keep = [k for k in keep if self.tree.exists(k)]
        if keep:
            self.tree.selection_set(keep)

    def selected_stig(self):
        sel = self.tree.selection()
        if not sel or "|" not in sel[0]:
            return None
        return sel[0].split("|")[-1]

    def do_import(self):
        files = filedialog.askopenfilenames(title="Choose STIG checklist file(s)",
                                            filetypes=[("STIG checklists", "*.ckl *.cklb"), ("All files", "*.*")])
        report, filled = [], []
        for f in files:
            try:
                what = checklist.filled_in(f)
            except Exception:  # the import says what is wrong with it
                continue
            if what:
                filled.append((f, f"{os.path.basename(f)}: {what}"))
        if filled and not messagebox.askyesno(
                "Not a blank checklist", "Already filled in:\n\n" + "\n".join(x for _, x in filled[:8]) + "\n\nThe tool needs a "
                "BLANK checklist: in STIG Viewer, create a new checklist from the STIG and save it. The old answers in this one "
                "would end up in every checklist the tool writes, also for checks it does not do.\n\nImport it anyway?",
                icon="warning", default="no"):
            files = [f for f in files if f not in [x for x, _ in filled]]
        first = not store.list_catalogs()
        with busy(self):
            for f in files:
                try:
                    _, lines = store.import_template(f, self.app.rules_db)
                    report += lines
                except Exception as e:
                    report.append(f"{os.path.basename(f)}: NOT imported - {e}")
        if report:
            self.app.reload()
            formats = {c["format"] for c in store.list_catalogs()}
            if first and len(formats) == 1 and self.app.output_format not in formats:
                fmt = formats.pop()
                store.set_setting("output_format", fmt)  # nothing could be written in the other one
                self.app.reload()
                report.append(f"The tool now writes {checklist.FORMAT_LABELS[fmt]} files, like the file you imported. "
                              "(To change it: Team settings > Checklist output format.)")
            ImportReport(self, "\n\n".join(report))

    def do_remove(self):
        sel = self.tree.selection()
        if not sel or not sel[0].startswith("C|"):
            return messagebox.showinfo("Remove", "Open a STIG, select one file under it, then choose Remove this file.")
        tid = sel[0].split("|")[1]
        cat = next((c for c in store.list_catalogs() if c["id"] == tid), None)
        if cat and messagebox.askyesno("Remove file", f"Remove {cat['source_name']} "
                                                      f"({checklist.FORMAT_LABELS[cat['format']]}) from the tool for "
                                                      "everyone? Rules are kept.", icon="warning", default="no"):
            store.remove_template(cat)
            self.app.reload()

    def compare(self):
        stig_id = self.selected_stig()
        if not stig_id:
            return messagebox.showinfo("Compare releases", "Select a STIG first.")
        ReleaseCompareWindow(self.app, stig_id)


class PlacementDialog(Window):
    """Team setting: which checklist field holds the reason for each result."""

    def __init__(self, app):
        super().__init__(app)
        self.app = app
        self.title("Where reasons go in the checklist")
        self.transient(app)
        f = ttk.Frame(self, padding=12)
        f.pack()
        ttk.Label(f, text="For each result, which checklist field gets the reason (the rule's text, the evidence\n"
                          "found on the devices and the reviewer sign-off). Team setting - applies to everyone.",
                  justify="left").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        self.vars = {}
        current = app.settings["text_placement"]
        for r, status in enumerate(["not_a_finding", "not_applicable", "open", "not_reviewed"], 1):
            ttk.Label(f, text=STATUS_LABELS[status]).grid(row=r, column=0, sticky="w", pady=2)
            var = tk.StringVar(value=assess.FIELD_LABELS[current[status]])
            ttk.Combobox(f, textvariable=var, values=list(assess.FIELD_LABELS.values()), state="readonly",
                         width=18).grid(row=r, column=1, sticky="w", padx=8)
            self.vars[status] = var
        self.opened_with = {k: v.get() for k, v in self.vars.items()}
        ttk.Label(f, text="The reviewer's comment always goes in Comments.",
                  foreground=MUTED).grid(row=6, column=0, columnspan=2, sticky="w", pady=(8, 0))
        b = ttk.Frame(f)
        b.grid(row=7, column=0, columnspan=2, sticky="w", pady=(10, 0))
        ttk.Button(b, text="Save", command=self.save, style="Accent.TButton").pack(side="left")
        ttk.Button(b, text="Cancel", command=self.destroy).pack(side="left", padx=6)
        show_modal(self, app)

    def save(self):
        to_key = {v: k for k, v in assess.FIELD_LABELS.items()}
        mine = {k: to_key[v.get()] for k, v in self.vars.items() if v.get() != self.opened_with[k]}
        store.update_settings(lambda s: s["text_placement"].update(mine))  # (what a teammate changed meanwhile stays)
        self.app.reload()
        self.destroy()


QUICK_START = [
    ("Run an assessment (most people)", [
        ("1  Collect", "Choose the groups, click 'Copy collection script', paste it into SolarWinds 'Execute Command "
                       "Script', run it, and save the output as a text file."),
        ("2  Import", "Click 'Import SolarWinds output...'. Check every device landed in the right group: Show 'Not "
                      "in a group yet', select them, 'Change group of selected devices'."),
        ("3  Review", "The list opens on what needs your decision (Open / Not Reviewed nobody has looked at). For "
                      "each one, type why in Reviewer comment and click Apply (Ctrl+Enter) - to agree, keep the "
                      "result; to change it, pick another first. 'Not automated' checks are not checked by the "
                      "tool - assess them in STIG Viewer after writing, or set them here. Open = failed the check, Not a "
                      "Finding = passed, Not Applicable = does not apply, Not Reviewed = could not be checked."),
        ("4  Write", "Type your full name and click 'Write checklist package'. A folder ending in _REVIEW_REQUIRED "
                     "is not finished: something in it still needs a decision."),
        ("If a yellow bar says the results may be out of date", "Click 'Re-run now'. Nothing is collected again and "
                                                               "your decisions are kept."),
    ]),
    ("Set up and rules (once, by one person)", [
        ("1  Checklists", "Import the blank CKL / CKLB for each STIG. Every quarter, import DISA's new release and use "
                          "'Compare releases' to see which rules need a look."),
        ("2  Device groups", "'New group': a name, the STIGs it gets, and hostname patterns like *-ACCESS. Use 'Add "
                             "devices...' for devices whose names follow no pattern."),
        ("3  Rules", "Open a STIG, pick a check, open its starter draft (or 'New rule'). 'Try drafts on real output' "
                     "tries all of them at once. Test it on real output, save "
                     "a passing and a failing sample as tests, then 'Activate and save'. The same check in another "
                     "STIG: 'Use for other checks...'. Some devices need different logic: add a version and pick "
                     "the device groups that use it."),
        ("4  Fix commands", "Review each fix before hardening scripts use it. Put the DoD banner and server addresses "
                            "in Team settings > Site values once."),
        ("5  Team settings", "Checklist output format, where reasons go, port role keywords, site values."),
    ]),
]


class QuickStart(Window):
    """The two workflows on one page (Help > Quick start; shown once on each PC's first start)."""

    def __init__(self, parent):
        super().__init__(parent)
        self.title("Quick start")
        self.transient(parent)
        t = ScrolledText(self, wrap="word", font=UI_FONT, padx=14, pady=10, relief="flat")
        t.pack(fill="both", expand=True)
        t.tag_configure("h", font=TITLE, foreground=HEADING, spacing1=10, spacing3=6)
        t.tag_configure("step", font=STRONG, lmargin1=10, spacing1=6)
        t.tag_configure("text", lmargin1=36, lmargin2=36, spacing3=4)
        if not store.list_catalogs():
            t.insert("end", "New here? First click '1 Checklists' on the left, then 2 and 3. After that, 'Assessment'. "
                            "The blue line at the top always says what to do next.\n")
        else:
            t.insert("end", "Not sure where to start? Click 'Assessment' on the left and follow steps 1 to 4. If something is missing, "
                            "the blue line at the top says what to do next.\n")
        for head, steps in QUICK_START if store.list_catalogs() else QUICK_START[::-1]:
            t.insert("end", head + "\n", "h")
            for step, text in steps:
                t.insert("end", step + "\n", "step")
                t.insert("end", text + "\n", "text")
        t.insert("end", "\nOpen this again from Help > Quick start. The README has the details.\n")
        t.configure(state="disabled")
        close = ttk.Button(self, text="Close", command=self.destroy, style="Accent.TButton")
        close.pack()
        pin_bottom(close, fill="none", anchor="e", padx=8, pady=8)
        size_window(self, 980, 700, parent)


class ImportReport(Window):
    def __init__(self, parent, text, title="Import results", mono=False):
        super().__init__(parent)
        self.title(title)
        self.transient(parent)
        t = ScrolledText(self, wrap="word", font=MONO if mono else UI_FONT)
        if mono:
            config_wrap(t)
        t.pack(fill="both", expand=True, padx=8, pady=8)
        text_set(t, text, readonly=True)
        close = ttk.Button(self, text="Close", command=self.destroy)
        close.pack()
        pin_bottom(close, fill="none", anchor="e", padx=8, pady=(0, 8))
        size_window(self, 900, 500, parent.winfo_toplevel())


class ReleaseCompareWindow(Window):
    """Side-by-side view of what DISA changed between two releases of one STIG, and its effect on rules."""

    def __init__(self, app, stig_id):
        super().__init__(app)
        self.app, self.stig_id = app, stig_id
        self.title(f"Compare releases - {app.short(stig_id)}")
        maximize(self, 1300, 800)
        releases = {}
        for cat, s in store.releases_for(stig_id):
            releases[checklist.release_label(s.get("version"), s.get("release_info"))] = s
        self.releases = releases
        labels = list(releases)

        top = ttk.Frame(self)
        top.pack(fill="x", padx=8, pady=8)
        fit_text(ttk.Label(top, text=app.short(stig_id), style="Big.TLabel")).pack(fill="x", pady=(0, 4))
        ttk.Label(top, text="Compare").pack(side="left")
        self.old_var = tk.StringVar(value=labels[-2] if len(labels) > 1 else (labels[0] if labels else ""))
        self.new_var = tk.StringVar(value=labels[-1] if labels else "")
        for var, text in ((self.old_var, "with"), (self.new_var, "")):
            box = ttk.Combobox(top, textvariable=var, values=labels, state="readonly", width=24)
            box.pack(side="left", padx=4)
            box.bind("<<ComboboxSelected>>", lambda e: self.refresh())
            if text:
                ttk.Label(top, text=text).pack(side="left")
        self.only_rules = tk.BooleanVar(value=False)
        ttk.Checkbutton(self, text="Only changes that affect rules", variable=self.only_rules,
                        command=self.refresh).pack(anchor="w", padx=8, pady=(0, 4))
        self.summary = ttk.Label(self, text="", foreground=INK)
        self.summary.pack(fill="x", padx=8)

        paned = ttk.PanedWindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=8, pady=8)
        left = ttk.Frame(paned)
        paned.add(left, weight=2)
        lf, self.tree = make_tree(left, [("vuln", "Vuln ID", 85), ("kind", "Change", 75),
                                         ("fields", "What changed", 170), ("rules", "Rules", 160),
                                         ("todo", "Rule status", 150)], height=25)
        lf.pack(fill="both", expand=True)
        color_tags(self.tree, {"review": "warn", "ok": "good", "info": "none"})
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show())
        btns = ttk.Frame(left)
        btns.pack(side="bottom", fill="x", pady=4, before=lf)
        ttk.Button(btns, text="Open rule...", command=self.open_rule).pack(side="left")
        ttk.Button(btns, text="Rule still valid - mark reviewed", command=self.mark_reviewed).pack(side="left",
                                                                                                  padx=4)
        right = ttk.Frame(paned)
        paned.add(right, weight=3)
        PaneKeeper(paned, [0.45])
        ttk.Label(right, text="Struck out (red) = removed by DISA, underlined (green) = added.").pack(anchor="w")
        self.diff = diff_text_widget(right)
        self.diff.pack(fill="both", expand=True)
        self.diffs = {}
        if len(labels) < 2:
            self.summary.configure(text="Only one release of this STIG has been imported - import the newer "
                                        "release on the Checklists page, then compare.")
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        old, new = self.releases.get(self.old_var.get()), self.releases.get(self.new_var.get())
        if not old or not new:
            return
        current = self.app.index.get(self.stig_id)
        if not current:
            self.diffs = {}
            return self.summary.configure(text="The checklist of this STIG is no longer in the tool. Import it again, then compare.")
        is_current = self.new_var.get() == current["release"]
        diffs = checklist.compare_controls(old["controls"], new["controls"])
        self.diffs = {d["vuln_id"]: d for d in diffs}
        need = 0
        for d in diffs:
            rs = assess.rules_for_control(self.app.rules_db, self.stig_id, d["vuln_id"])
            new_hash = d["new"]["check_hash"] if d["new"] else None
            if not rs and d["kind"] == "added":
                todo, tag = "NEW - needs a rule", "review"
            elif not rs:
                todo, tag = "-", "info"
            elif d["kind"] == "removed" and d["vuln_id"] not in current["controls"]:
                todo, tag = "Retire rule (check removed)", "review"
            elif not is_current:
                todo, tag = "(compare with current release)", "info"
            elif any(store.rule_check_hash(r, self.stig_id, d["vuln_id"]) != new_hash
                     for r in rs if r.get("state") == "active"):
                todo, tag = "NEEDS REVIEW", "review"
            else:
                todo, tag = "Reviewed / unaffected", "ok"
            if tag == "review" and rs:
                need += 1
            if self.only_rules.get() and not rs and d["kind"] != "added":
                continue
            self.tree.insert("", "end", iid=d["vuln_id"], tags=(tag,),
                             values=(d["vuln_id"], d["kind"],
                                     ", ".join(checklist.COMPARE_FIELDS[f] for f in d["fields"]) or "-",
                                     ", ".join(f"{r['id']} ({r.get('state')})" for r in rs) or "-", todo))
        counts = {k: sum(1 for d in diffs if d["kind"] == k) for k in ("added", "removed", "changed")}
        self.summary.configure(text=f"{self.old_var.get()} -> {self.new_var.get()}:  {counts['added']} added, "
                                    f"{counts['removed']} removed, {counts['changed']} changed.   "
                                    f"Rules needing review: {need}.")
        self.show()

    def selected(self):
        sel = self.tree.selection()
        return self.diffs.get(sel[0]) if sel else None

    def show(self):
        d = self.selected()
        if d:
            show_control_diff(self.diff, d["old"], d["new"])
        else:
            text_set(self.diff, "Select a check on the left to see what changed.", readonly=True)

    def open_rule(self):
        d = self.selected()
        if not d:
            return select_first(self, "a check in the list")
        if not d["new"] and d["vuln_id"] not in self.app.index.get(self.stig_id, {}).get("controls", {}):
            old = [r for r in assess.rules_for_control(self.app.rules_db, self.stig_id, d["vuln_id"])
                   if r.get("state") == "active" and len(store.rule_targets(r)) == 1]
            if not old:
                return messagebox.showinfo("Open rule", "DISA removed this check, so there is nothing to open in the "
                                                        "current release.", parent=self)
            if messagebox.askyesno("Retire rule", f"DISA removed this check. Retire {', '.join(r['id'] for r in old)}? The rule is "
                                   "kept, but no longer used.", parent=self):
                for r in old:
                    store.modify_rule(r["id"], lambda x: x.update(state="retired", is_default=False))
                self.after_change()
            return
        rs = assess.rules_for_control(self.app.rules_db, self.stig_id, d["vuln_id"])
        control = self.app.index.get(self.stig_id, {}).get("controls", {}).get(d["vuln_id"])
        if control:
            RuleEditor.open(self.app, self.stig_id, control, rs[0] if rs else None, self.after_change)

    def mark_reviewed(self):
        d = self.selected()
        current = self.app.index.get(self.stig_id) or {"release": "none"}
        if not d or not d["new"] or self.new_var.get() != current["release"]:
            return messagebox.showinfo("Mark reviewed", "Select a changed check, comparing against the current "
                                                        f"release ({current['release']}).", parent=self)
        rs = [r for r in assess.rules_for_control(self.app.rules_db, self.stig_id, d["vuln_id"])
              if store.rule_check_hash(r, self.stig_id, d["vuln_id"]) != d["new"]["check_hash"]]
        if not rs:
            return messagebox.showinfo("Mark reviewed", "No rules need review for this check.", parent=self)
        if messagebox.askyesno("Mark reviewed", f"Confirm {', '.join(r['id'] for r in rs)} still check the right "
                                                f"thing after the {current['release']} change?", default="no", parent=self):
            for r in rs:
                store.mark_rule_reviewed(r["id"], self.stig_id, d["vuln_id"], d["new"]["check_hash"],
                                         current["release"])
            self.after_change()

    def after_change(self):
        keep = self.tree.selection()
        self.app.reload()
        self.refresh()
        keep = [k for k in keep if self.tree.exists(k)]
        if keep:
            self.tree.selection_set(keep)
            self.tree.see(keep[0])


# ---------------------------------------------------------------- rules tab

class QueueTab(ttk.Frame):
    STATES = ["All", "Needs rule", "Draft", "Active", "STIG changed - review", "Manual only"]

    def __init__(self, nb, app):
        super().__init__(nb)
        self.app = app
        help_label(self, "Every check needs a rule, or 'Manual only'. Open a STIG, select a check, read it, then "
                         "click New rule or Edit rule.",
                   more="A rule says which show command to run and what its output must say. Use Manual only if "
                        "show output cannot answer the check. If the same check is in another STIG, open the rule"
                        " and click Use for other checks instead of writing it twice.")
        filt = FlowFrame(self)
        filt.pack(fill="x", padx=6)
        self.stig_var = tk.StringVar(value="All")
        self.stig_box = labeled(filt, "STIG:", lambda p: ttk.Combobox(p, textvariable=self.stig_var,
                                                                      state="readonly", width=44))
        self.state_var = tk.StringVar(value="All")
        labeled(filt, "State:", lambda p: ttk.Combobox(p, textvariable=self.state_var, values=self.STATES,
                                                       state="readonly", width=22))
        self.sev_var = tk.StringVar(value="All")
        labeled(filt, "Severity:", lambda p: ttk.Combobox(p, textvariable=self.sev_var, state="readonly", width=16,
                                                          values=["All"] + list(SEVERITY_LABELS.values())))
        self.search_var = tk.StringVar()
        labeled(filt, "Search:", lambda p: ttk.Entry(p, textvariable=self.search_var, width=24))
        for var in (self.stig_var, self.state_var, self.sev_var):
            var.trace_add("write", lambda *a: self.refresh())
        search_later(self, self.search_var, self.refresh)
        prow = ttk.Frame(self)
        prow.pack(fill="x", padx=8, pady=(4, 0))
        # a setup helper: shown only while there are draft rules to try (Rules menu has it always)
        self.try_btn = ttk.Button(prow, text="Try drafts on real output...",
                                  command=lambda: TryRulesWindow.open(self.app))
        self.progress = fit_text(ttk.Label(prow, text="", foreground=INK))
        self.progress.pack(side="left", fill="x", expand=True)

        paned = ttk.PanedWindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=6, pady=6)
        # STIGs grouped under their product (Cisco IOS XE Switch > NDM / RTR / L2S); open a STIG to see its checks
        left, self.tree = make_tree(paned, [("ver", "STIG ID", 135), ("sev", "Severity", 65),
                                            ("state", "State", 170), ("rules", "Rules", 45),
                                            ("title", "Title", 400)], height=24,
                                    tree_column=("STIG / Vuln ID", 240))
        color_tags(self.tree, {k.replace(" ", "_"): v for k, v in STATE_ROW.items()})
        self.tree.tag_configure("family", background=GROUP_BG, font=STRONG)
        self.tree.tag_configure("stig", background=SUBGROUP_BG, font=STRONG)
        paned.add(left, weight=3)
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_control())
        self.tree.bind("<Double-1>", self.double_click)
        self.tree.bind("<Return>", lambda e: self.edit_rule(default=True) if self.current()[1] else None)

        right = ttk.Frame(paned)
        paned.add(right, weight=2)
        PaneKeeper(paned, [0.6])
        ttk.Label(right, text="STIG check and fix text", font=SUBTITLE).pack(anchor="w")
        self.details = ScrolledText(right, height=16, width=50, wrap="word", font=UI_FONT)
        self.details.pack(fill="both", expand=True)
        stig_tags(self.details)
        # the rule list and its buttons are pinned to the bottom; a short window shrinks the check text instead
        rules_label = ttk.Label(right, text="Rules for this check", font=SUBTITLE)
        rules_label.pack(side="bottom", anchor="w", pady=(8, 0), before=self.details)
        rf, self.rule_tree = make_tree(right, [("id", "Rule", 75), ("name", "Name", 150),
                                               ("state", "State", 60), ("ver", "Rev", 40),
                                               ("used", "Used by", 160), ("tests", "Tests", 45),
                                               ("shared", "Shared", 150),
                                               ("by", "Saved by", 150)],
                                       height=5)
        self.bind("<Configure>", lambda e: e.widget is self and self.rule_tree.configure(
            height=2 if e.height < 620 * text_scale(self) else 5))
        rf.pack(side="bottom", fill="x", before=rules_label)
        self.rule_tree.bind("<Double-1>", lambda e: self.edit_rule())
        btns = FlowFrame(right)
        btns.pack(side="bottom", fill="x", pady=(4, 0), before=rf)
        self.rule_btns = {}
        for text, cmd in (("New rule", self.new_rule), ("Edit rule", self.edit_rule),
                          ("Manual only", self.toggle_manual)):
            self.rule_btns[text] = btns.add(ttk.Button(btns, text=text, command=cmd), padx=(2, 2))
        rarely = [("Different version for some groups...", self.copy_rule),
                  ("Make this the default version (all other groups)", self.make_default), None,
                  ("Retire this rule", self.retire_rule), ("Delete this draft", self.delete_rule)]
        btns.add(more_button(btns, rarely, "More..."), padx=(2, 2))
        right_click_menu(self.rule_tree, [("Edit rule", self.edit_rule), None] + rarely)
        self.stig_map = {}

    # -- data
    def refresh(self):
        self.stig_map = {self.app.stig_label(s): s for s in self.app.index}
        self.stig_box["values"] = ["All"] + list(self.stig_map)
        if self.stig_var.get() not in self.stig_box["values"]:
            self.stig_var.set("All")
        want_stig = self.stig_map.get(self.stig_var.get())
        want_state, needle = self.state_var.get(), self.search_var.get().lower().strip()
        want_sev = next((k for k, v in SEVERITY_LABELS.items() if v == self.sev_var.get()), None)
        filtering = bool(want_stig or want_state != "All" or needle or want_sev)
        keep = self.tree.selection()
        was_open = {i for i in self.all_rows() if self.tree.item(i, "open")}
        first_fill = not self.tree.get_children()
        self.tree.delete(*self.tree.get_children())
        families, total = {}, {"checks": 0, "done": 0, "review": 0}
        for stig_id, stig in sorted(self.app.index.items(), key=lambda kv: kv[1]["short"]):
            family, part = assess.stig_family(stig["short"])
            families.setdefault(family, []).append((stig_id, stig, part))
        for family, stigs in families.items():
            grouped = any(part for _, _, part in stigs)  # a STIG with no family part stands on its own
            fam_iid = f"F::{family}"
            if grouped:
                self.tree.insert("", "end", iid=fam_iid, text=family, tags=("family",),
                                 open=first_fill or filtering or fam_iid in was_open)
            fam_counts = {"checks": 0, "done": 0, "review": 0}
            for stig_id, stig, part in stigs:
                counts, rows = {}, []
                for vuln_id in stig["order"]:
                    c = stig["controls"][vuln_id]
                    state = assess.control_state(self.app.rules_db, stig_id, c)
                    counts[state] = counts.get(state, 0) + 1
                    if want_stig and stig_id != want_stig:
                        continue
                    if want_state != "All" and state != want_state:
                        continue
                    if want_sev and c["severity"] != want_sev:
                        continue
                    if needle and needle not in f"{vuln_id} {c['rule_ver']} {c['title']}".lower():
                        continue
                    rows.append((vuln_id, c, state))
                done = counts.get("Active", 0) + counts.get("Manual only", 0)
                review = counts.get("STIG changed - review", 0)
                for key, n in (("checks", len(stig["order"])), ("done", done), ("review", review)):
                    fam_counts[key] += n
                    total[key] += n
                if filtering and not rows:
                    continue
                stig_iid = f"S::{stig_id}"
                self.tree.insert(fam_iid if grouped else "", "end", iid=stig_iid, tags=("stig",),
                                 text=part if grouped else stig["short"],
                                 open=filtering or stig_iid in was_open,
                                 values=(stig["release"], "", f"{done} of {len(stig['order'])} ready", "",
                                         f"{review} to review" if review else ""))
                for vuln_id, c, state in rows:
                    n = len(assess.rules_for_control(self.app.rules_db, stig_id, vuln_id))
                    self.tree.insert(stig_iid, "end", iid=assess.key_of(stig_id, vuln_id), text=vuln_id,
                                     tags=(state.replace(" ", "_"),),
                                     values=(c["rule_ver"], c["severity"], state, n, c["title"]))
            if grouped:
                if not self.tree.get_children(fam_iid):
                    self.tree.delete(fam_iid)
                else:
                    self.tree.item(fam_iid, values=("", "", f"{fam_counts['done']} of {fam_counts['checks']} ready", "",
                                                    f"{fam_counts['review']} to review" if fam_counts["review"] else ""))
        drafts = sum(1 for r in self.app.rules_db["rules"] if r.get("state") == "draft")
        if drafts and not self.try_btn.winfo_manager():
            self.try_btn.pack(side="right", padx=(8, 0), before=self.progress)
        elif not drafts and self.try_btn.winfo_manager():
            self.try_btn.pack_forget()
        self.try_btn.configure(text=f"Try {drafts} draft(s) on real output...")
        self.try_btn.tip = TIPS["Try drafts on real output..."]
        self.progress.configure(
            text=(f"{len(self.app.index)} STIG(s), {total['checks']} checks: {total['done']} ready (active rule, or manual only)"
                  + (f", {total['review']} need review after a STIG update" if total["review"] else "")
                  + ". Open a STIG (click its arrow) to see its checks.") if self.app.index else
            "No checklists imported yet - start on the Checklists page.")
        empty_hint(self.tree, "No checks match this filter." if self.app.index else
                   "No checklists yet. Go to the Checklists page and import the blank checklist of each STIG first.")
        focus_first(self.tree)
        keep = [k for k in keep if self.tree.exists(k)]
        if keep:
            self.tree.selection_set(keep)
            self.tree.see(keep[0])
        self.show_control()

    def all_rows(self, parent=""):
        for iid in self.tree.get_children(parent):
            yield iid
            yield from self.all_rows(iid)

    def double_click(self, event):
        """Double-click a check to open its rule; on a STIG or product row it just opens / closes the row."""
        row = self.tree.identify_row(event.y)
        if row and not row.startswith(("F::", "S::")):
            self.edit_rule(default=True)

    def current(self):
        sel = self.tree.selection()
        if not sel or sel[0].startswith(("F::", "S::")):
            return None, None
        stig_id, vuln_id = sel[0].split("|", 1)
        return stig_id, self.app.index[stig_id]["controls"][vuln_id]

    def show_control(self):
        stig_id, c = self.current()
        self.rule_tree.delete(*self.rule_tree.get_children())
        # blue is what this check needs next: a rule, or a look at the one it has (nothing selected: neither)
        has = bool(c and assess.rules_for_control(self.app.rules_db, stig_id, c["vuln_id"]))
        for text, on in (("New rule", c and not has), ("Edit rule", has)):
            self.rule_btns[text].configure(style="Accent.TButton" if on else "TButton")
        if not c:
            sel = self.tree.selection()
            if sel and sel[0].startswith("S::"):
                sid = sel[0][3:]
                stig = self.app.index.get(sid, {})
                counts = {}
                for vuln_id in stig.get("order", []):
                    state = assess.control_state(self.app.rules_db, sid, stig["controls"][vuln_id])
                    counts[state] = counts.get(state, 0) + 1
                text_set(self.details, f"{self.app.stig_label(sid)}\n\n{len(stig.get('order', []))} checks:\n"
                         + "\n".join(f"   {n:4d}  {state}" for state, n in sorted(counts.items()))
                         + "\n\nClick the arrow next to the STIG to see its checks, then select a check.",
                         readonly=True)
            else:
                text_set(self.details, "Select a check to see its STIG text and its rules." if sel else
                         "Nothing selected.\n\nOn the left, click the arrow next to a STIG (e.g. NDM) to list its "
                         "checks, then click a check. Its STIG check and fix text appear here, and its rules "
                         "below.", readonly=True)
            return
        text_set(self.details, "")
        stig_body(self.details, c, self.app.stig_label(stig_id) + "\n")
        self.details.configure(state="disabled")
        for r in assess.rules_for_control(self.app.rules_db, stig_id, c["vuln_id"], include_retired=True):
            lock = store.lock_holder("rule", r["id"])
            self.rule_tree.insert("", "end", iid=r["id"],
                                  values=(r["id"], r.get("name", ""), r.get("state", "draft"), r.get("version", 1),
                                          assess.used_by_text(r), len(r.get("tests", [])),
                                          self.shared_text(r, stig_id, c["vuln_id"]),
                                          f"EDITING NOW: {lock['user']}" if lock else
                                          f"{r.get('saved_by', r.get('updated_by', ''))} "
                                          f"{(r.get('saved_at') or r.get('updated_at') or '')[:10]}"))

    def shared_text(self, rule, stig_id, vuln_id):
        others = [t for t in store.rule_targets(rule) if (t["stig_id"], t["vuln_id"]) != (stig_id, vuln_id)]
        if not others:
            return ""
        first = others[0]
        return f"{self.app.short(first['stig_id'])} {first['vuln_id']}" + (f" +{len(others) - 1}" if len(others) > 1
                                                                           else "")

    def selected_rule(self):
        sel = self.rule_tree.selection()
        return self.app.rule_by_id(sel[0]) if sel else None

    # -- actions
    def new_rule(self):
        stig_id, c = self.current()
        if not c:
            return select_first(self, "a check in the list on the left")
        have = assess.rules_for_control(self.app.rules_db, stig_id, c["vuln_id"])
        if have:
            options = ["Edit the rule it has", "Make a different version for some device groups"]
            pick = ask_choice(self, "New rule", f"{c['vuln_id']} already has a rule ({', '.join(r['id'] for r in have[:4])}). "
                                                "A second one would not be used by any group on its own.", options)
            if pick:
                self.edit_rule(default=True) if pick == options[0] else self.copy_rule()
            return
        RuleEditor.open(self.app, stig_id, c, None, self.after_save)

    def edit_rule(self, default=False):
        stig_id, c = self.current()
        if not c:
            return select_first(self, "a check in the list on the left")
        r = self.selected_rule()
        rs = assess.rules_for_control(self.app.rules_db, stig_id, c["vuln_id"])
        if r is None and (default or len(rs) == 1):
            r = next((x for x in rs if x.get("is_default")), rs[0] if rs else None)
        if r is None and not rs:
            if default:
                return self.new_rule()
            return messagebox.showinfo("Edit rule", "This check has no rule yet. Click 'New rule' to write one.")
        if r is None:
            return select_first(self, "a rule under 'Rules for this check'")
        RuleEditor.open(self.app, stig_id, c, r, self.after_save)

    def copy_rule(self):
        stig_id, c = self.current()
        if not c:
            return select_first(self, "a check in the list on the left")
        rs = assess.rules_for_control(self.app.rules_db, stig_id, c["vuln_id"])
        if not rs:
            return messagebox.showinfo("Different version", "This check has no rule yet. Click 'New rule' first.")
        r = self.selected_rule() or next((x for x in rs if x.get("is_default")), rs[0])
        dup = copy.deepcopy(r)
        for k in ("id", "history", "review_log", "is_default", "created_at", "created_by", "_rev", "saved_by",
                  "saved_at", "links", "fix_review"):
            dup.pop(k, None)
        dlg = UsedByDialog(self, self.app, [stig_id], [], title="Which device groups need a different version?",
                           only_some=True)
        if dlg.result is None:
            return
        name = ("For " + ", ".join(dlg.result)) if dlg.result else r.get("name", "") + " (copy)"
        dup.update(name=name, state="draft", version=0, groups=dlg.result, is_default=False)
        RuleEditor.open(self.app, stig_id, c, dup, self.after_save, is_copy=True)

    def make_default(self):
        stig_id, c = self.current()
        r = self.selected_rule()
        if not r:
            return select_first(self, "a rule under 'Rules for this check'")
        if r.get("groups"):
            return messagebox.showinfo("Default version", f"{r['id']} is only for {', '.join(r['groups'])}. The "
                                                          "default is the version every OTHER group uses - pick one "
                                                          "that is used by all groups, or open this one and change "
                                                          "'Used by' to all groups.")
        every = assess.rules_for_control(self.app.rules_db, stig_id, c["vuln_id"], include_retired=True)
        before = next((x for x in every if x.get("is_default") and x["id"] != r["id"]), None)
        if before and not messagebox.askyesno(
                "Default version", f"Use {r['id']} instead of {before['id']} for all groups without their own version?\n\n"
                                   f"To undo, make {before['id']} the default again.", default="no"):
            return
        for x in every:
            if bool(x.get("is_default")) != (x["id"] == r["id"]):
                store.modify_rule(x["id"], lambda d, on=x["id"] == r["id"]: d.__setitem__("is_default", on))
        self.after_save()

    def retire_rule(self):
        r = self.selected_rule()
        if not r:
            return select_first(self, "a rule under 'Rules for this check'")
        if r.get("state") == "retired":
            return messagebox.showinfo("Retire rule", f"{r['id']} is already retired.")
        targets = store.rule_targets(r)
        alone = [t["vuln_id"] for t in targets if not any(
            x["id"] != r["id"] and x.get("state") == "active"
            for x in assess.rules_for_control(self.app.rules_db, t["stig_id"], t["vuln_id"]))]
        effect = (f"No other active rule covers {', '.join(alone[:8])}: the tool will no longer check it for any group."
                  if alone and r.get("state") == "active" else "Groups using it will fall back to the default version."
                  if not alone else "It is not active, so no group uses it now.")
        if messagebox.askyesno("Retire rule", f"Stop using {r['id']} '{r.get('name')}'? {effect}"
                                              + (f"\n\nThis rule is shared: it is retired for all {len(targets)} checks it "
                                                 "answers." if len(targets) > 1 else "")
                                              + "\n\nTo undo: open the rule and set State to active.",
                               icon="warning", default="no"):
            store.modify_rule(r["id"], lambda d: d.update(state="retired", is_default=False))
            self.after_save()

    def delete_rule(self):
        r = self.selected_rule()
        if not r:
            return select_first(self, "a rule under 'Rules for this check'")
        if r.get("state") != "draft" or r.get("history"):
            return messagebox.showinfo("Delete", "Only drafts that were never saved as Active can be deleted. "
                                                 "Use Retire instead so the history is kept.")
        if store.lock_holder("rule", r["id"]):
            return messagebox.showinfo("Delete", "Someone has this rule open. Try again when they are done.")
        if messagebox.askyesno("Delete draft", f"Delete draft {r['id']}? This cannot be undone.", icon="warning", default="no"):
            now = store.load_json(store.rule_path(r["id"]), None)
            if now and now.get("_rev", 0) != r.get("_rev", 0):
                messagebox.showwarning("Delete", f"{now.get('saved_by', 'A teammate')} saved {r['id']} meanwhile (it is "
                                       f"{now.get('state', 'draft')} now), so it was not deleted. The list shows it as it is now.")
            else:
                store.delete_rule(r["id"])
            self.after_save()

    def export_rules(self):
        path = filedialog.asksaveasfilename(
            title="Export rules", defaultextension=".json", initialdir=str(store.paths.output),
            initialfile=f"stigtool_rules_{store.stamp()}.json", filetypes=[("STIGTOOL rules", "*.json")])
        if path:
            report = {}
            n = store.export_rules(path, report=report)
            left = report["samples_left_out"]
            if report["secret_conditions"]:
                messagebox.showwarning("Export rules", "These rules have a password, key or community in one of their "
                                       "conditions, and it IS in the file: " + ", ".join(report["secret_conditions"][:20])
                                       + "\n\nReplace such a line with a pattern, e.g. re:snmp-server community .*")
            messagebox.showinfo("Export rules", f"{n} rules (and the manual-only list) written to\n{path}\n\n"
                                "Author names and edit history are left out, and passwords, keys and communities in "
                                "the test samples are masked."
                                + (f" {left} sample(s) only work with the real value and were left out." if left else "")
                                + "\n\nThe samples still hold hostnames, IP addresses and descriptions from your "
                                  "devices: look through the file before it leaves your organisation.")

    def import_rules(self):
        path = filedialog.askopenfilename(title="Import rules", filetypes=[("STIGTOOL rules", "*.json")],
                                          initialdir=str(store.bundled_rules_path().parent))
        if not path:
            return
        try:
            active = sum(1 for r in store.read_rules_export(path).get("rules", [])
                         if isinstance(r, dict) and r.get("state") == "active")
            as_drafts = False
            if active:
                options = ["Import them as drafts - nothing changes until you activate them (safe)",
                           "Keep them active - only for a file from our own team"]
                pick = ask_choice(self, "Import rules", f"{active} of the rules in this file are active: device groups "
                                                        "would use them, and their reviewed fix commands, right away.",
                                  options)
                if not pick:
                    return
                as_drafts = pick == options[0]
            self.app.load_data()  # a teammate may have made the group or port role a rule needs
            rep = store.import_rules(path, as_drafts=as_drafts, check=self.does_not_work)
        except ValueError as e:
            return messagebox.showerror("Import rules", str(e))
        self.app.load_data()
        self.app.tidy_fixes()  # rules from older versions: banner / Extra comment tidies
        self.after_save()
        nothing = f"Nothing was imported: all {rep['skipped']} rule(s) in this file already exist here.\n\n" \
            if rep["skipped"] and not rep["added"] and not rep["manual_added"] else ""
        messagebox.showinfo("Import rules", nothing + f"Added {rep['added']} rule(s). Skipped {rep['skipped']} that already "
                                            f"exist here (not overwritten, also if the file has a newer version of them). {rep['manual_added']} check(s) newly "
                                            "marked Manual only."
                            + (f"\n\n{len(rep['second_rules'])} came in as DRAFTS because the check already has an "
                               "active rule here: " + ", ".join(rep["second_rules"][:15]) if rep["second_rules"] else "")
                            + (f"\n\n{len(rep['problems'])} came in as DRAFTS because they do not work here yet:\n"
                               + "\n".join(rep["problems"][:10]) if rep["problems"] else ""))

    def does_not_work(self, rule):
        """Why an imported rule can not be used as it is with this team's groups and port roles, or ''."""
        roles = engine.unknown_roles(rule)
        if roles:
            return f"it uses the port role(s) {', '.join(roles)}, which are not set here (Team settings > Port roles)"
        groups = {g["id"] for g in self.app.groups_db.get("groups", [])}
        wanted = rule.get("groups") or []
        if wanted and not groups & set(wanted):
            return f"it is only for device group(s) {', '.join(wanted)}, which do not exist here"
        failing = [t.get("name", "?") for t, _, ok in engine.run_tests(rule) if not ok]
        return f"its saved test(s) fail here: {', '.join(failing[:3])}" if failing else ""

    def starter_drafts(self):
        stig_id = self.stig_map.get(self.stig_var.get())
        scope = self.app.short(stig_id) if stig_id else "ALL imported STIGs"
        if not messagebox.askyesno(
                "Create starter drafts",
                f"Create starter DRAFT rules for {scope}?\n\n"
                "Drafts are written from the STIG check text for Catalyst 9300 / 8300 (IOS-XE 17.x) and Nexus 9000 "
                "(NX-OS 9.3/10.x). Only checks with no rule yet get one - existing rules are never touched. "
                "Every draft must be reviewed and tested before it can be made Active."):
            return
        with busy(self):
            report = drafts.create_drafts(self.app.index, self.app.rules_db, [stig_id] if stig_id else None)
        text = drafts.report_text(report)
        path = store.paths.output / f"starter_drafts_report_{store.stamp()}.txt"
        path.write_text(text + "\n", encoding="utf-8")
        self.after_save()
        ImportReport(self, f"Saved to {path}\n\n{text}")
        if report["manual"] and messagebox.askyesno(
                "Manual only?", f"{len(report['manual'])} check(s) need a human or design decision (listed in the "
                                "report). Mark them 'Manual only' now? You can switch any back later."):
            for stig, vuln_id, *_ in report["manual"]:
                sid = next(s for s, v in self.app.index.items() if v["short"] == stig)
                store.set_manual(assess.key_of(sid, vuln_id), True)
            self.after_save()

    def toggle_manual(self):
        stig_id, c = self.current()
        if not c:
            return select_first(self, "a check in the list on the left")
        key = assess.key_of(stig_id, c["vuln_id"])
        store.set_manual(key, key not in self.app.rules_db.get("manual_controls", []))
        self.after_save()

    def after_save(self):
        self.app.load_data()
        self.refresh()


# ---------------------------------------------------------------- rule editor

class ConditionList(ttk.Frame):
    """A rule's conditions as wrapped cards ('Condition 1' / Command / Look in / Passes if it) joined by AND or OR.

    Click a card to select it, double-click to edit. curselection() works like a Listbox's.
    """

    def __init__(self, parent, on_open, min_lines=4, max_lines=16, grow=True, on_delete=None):
        super().__init__(parent)
        self.min_lines, self.max_lines, self.selected, self.count = min_lines, max_lines, None, 0
        self.grow = grow  # False: the list is given its height by the layout instead of sizing itself
        frame, t = framed(self, lambda f: tk.Text(
            f, wrap="word", height=min_lines, width=50, font=UI_FONT, cursor="arrow", takefocus=1, padx=4, pady=4, highlightthickness=0,
            selectbackground=FIELD, selectforeground=INK, inactiveselectbackground=FIELD, tabs=("2.6c",)))
        self.t = t
        frame.pack(fill="both", expand=True)
        sb = ttk.Scrollbar(frame, orient="vertical", command=t.yview)
        t.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")  # before the text, which would leave it no room
        t.pack(side="left", fill="both", expand=True)
        t.tag_configure("card", background=SUBGROUP_BG, lmargin1="0.2c", lmargin2="2.6c", rmargin="0.2c")
        t.tag_configure("head", font=STRONG, foreground=HEADING, spacing1=4, lmargin2="0.2c")
        t.tag_configure("label", foreground=MUTED)
        t.tag_configure("err", foreground=BAD, font=STRONG)
        t.tag_configure("join", justify="center", foreground=WARN, font=STRONG,
                        spacing1=3, spacing3=3)
        t.tag_configure("empty", foreground=MUTED, font=(*UI_FONT, "italic"))
        t.tag_configure("picked", background=NOTE_BG)
        t.tag_configure("line", background=SUBGROUP_BG, lmargin1="0.2c", lmargin2="1.4c", rmargin="0.2c",
                        spacing1=2, spacing3=2, tabs=("1.4c",))
        t.tag_configure("num", font=STRONG, foreground=HEADING)
        t.tag_configure("joinword", font=STRONG, foreground=WARN)
        t.configure(state="disabled")
        t.bind("<Button-1>", self.click)
        t.bind("<FocusIn>", lambda e: (self.move(0), None)[-1], add="+")  # ("break" would stop ScrollFrame.follow)
        t.bind("<Up>", lambda e: self.move(-1))
        t.bind("<Down>", lambda e: self.move(1))
        t.bind("<Double-1>", lambda e: (self.click(e), on_open(), "break")[-1])
        t.bind("<Return>", lambda e: (on_open(), "break")[-1] if self.selected is not None else None)
        if on_delete:
            t.bind("<Delete>", lambda e: (on_delete(), "break")[-1] if self.selected is not None else None)
        t.bind("<Configure>", lambda e: self.after_idle(self.fit))

    def set_items(self, items, joiner, compact=False, one_command=False):
        """items: [((command, where, check), problem or '')]; joiner: 'AND' or 'OR'.

        compact: one wrapped line per condition (for rules with many conditions); one_command leaves out the
        command when the rule only has one.
        """
        t = self.t
        t.configure(state="normal")
        t.delete("1.0", "end")
        if not items:
            t.insert("end", "No conditions yet - click 'Add condition...'.", "empty")
        for i, ((command, where, check), problem) in enumerate(items if compact else []):
            tags = ("line", f"item{i}")
            t.insert("end", f"{joiner:>3}  " if i else "     ", tags + ("joinword",))
            t.insert("end", f"{i + 1}.\t", tags + ("num",))
            t.insert("end", ("" if one_command else f"[{command}] ") + f"{where} {check}", tags)
            t.insert("end", (f"  - Problem: {problem}" if problem else "") + "\n", tags + ("err",))
        for i, ((command, where, check), problem) in enumerate([] if compact else items):
            if i:
                t.insert("end", f"{joiner}\n", "join")
            tags = ("card", f"item{i}")
            t.insert("end", f"Condition {i + 1}\n", tags + ("head",))
            for label, text in (("Command:", command), ("Look in:", where), ("Passes if it:", check)):
                t.insert("end", f"{label}\t", tags + ("label",))
                t.insert("end", f"{text}\n", tags)
            if problem:
                t.insert("end", f"Problem: {problem}\n", tags + ("err",))
        self.count = len(items)
        if self.selected is not None and self.selected >= self.count:
            self.selected = None
        self.paint()
        t.configure(state="disabled")
        self.after_idle(self.fit)

    def fit(self):
        """Grow with the conditions, up to max_lines, then scroll."""
        if not self.grow:
            return
        try:
            lines = self.t.count("1.0", "end", "displaylines")
        except tk.TclError:
            return
        lines = lines[0] if isinstance(lines, tuple) else (lines or 0)
        height = max(self.min_lines, min(self.max_lines, lines))
        if int(self.t.cget("height")) != height:
            self.t.configure(height=height)

    def click(self, event):
        index = self.t.index(f"@{event.x},{event.y}")
        item = next((tag for tag in self.t.tag_names(index) if tag.startswith("item")), None)
        self.selected = int(item[4:]) if item else None
        self.t.focus_set()  # so Delete / Enter act on the selected card
        self.paint()
        return "break"

    def move(self, by):
        """Up / Down: another condition."""
        if self.count:
            self.selected = 0 if self.selected is None else max(0, min(self.count - 1, self.selected + by))
            self.paint()
            self.t.see((self.t.tag_ranges(f"item{self.selected}") or ("1.0",))[0])
        return "break"

    def paint(self):
        self.t.tag_remove("picked", "1.0", "end")
        if self.selected is not None:
            ranges = self.t.tag_ranges(f"item{self.selected}")
            for start, end in zip(ranges[0::2], ranges[1::2]):
                self.t.tag_add("picked", start, end)
            self.t.tag_raise("picked")

    def curselection(self):
        return () if self.selected is None else (self.selected,)


# STIG text: lines that are device commands or config examples, and the sentence that says what is a finding.
PROMPT_RE = re.compile(r"^\s*\S*[#>]\s*")
CLI_LINE = re.compile(r"^(\s*\S*[#>]\s*\S|\s*(show|sh)\s+\S|\s+\S"  # prompt, show command, indented
                      r"|[a-z!<.\u2026].*[^.:\s]\s*$|[!.\u2026]+\s*$)")       # config example: starts lower-case, no full stop
FINDING_RE = re.compile(r"[^.\n]*\bthis is (not )?a finding\b[^.\n]*\.?", re.I)


def stig_tags(t):
    """The styles that stig_body() writes with."""
    t.tag_configure("title", font=SUBTITLE, spacing3=4)
    t.tag_configure("meta", foreground=MUTED)
    t.tag_configure("head", font=STRONG, foreground=HEADING, spacing1=10, spacing3=4)
    t.tag_configure("cli", font=MONO, background=HEAD_BG, lmargin1=12, lmargin2=12)
    t.tag_configure("finding", background=FINDING_BG, font=STRONG)


def stig_body(t, c, meta=""):
    """Write a check of a STIG into a text box: commands in grey, the sentence that says what a finding is marked."""
    t.insert("end", c["title"] + "\n", "title")
    t.insert("end", f"{c['vuln_id']}   {c['rule_ver']}   severity: {c['severity']}\n{meta}", "meta")
    for name, body in (("CHECK", c["check"]), ("FIX", c["fix"])):
        t.insert("end", f"{name}\n", "head")
        for line in (body or "").replace("\r\n", "\n").strip("\n").split("\n"):
            if CLI_LINE.match(line):
                t.insert("end", line + "\n", "cli")
                continue
            pos = 0
            for m in FINDING_RE.finditer(line):
                t.insert("end", line[pos:m.start()])
                t.insert("end", m.group(0), "finding")
                pos = m.end()
            t.insert("end", line[pos:] + "\n")


class TryRulesWindow(Window):
    """Run draft rules against the devices in the current SolarWinds import, all at once: see which drafts pass,
    find problems or cannot run, open one with a device's output loaded, save real samples as tests, and
    activate the ones that are ready."""

    SHOW = ["Ready to save tests (2+ different results)", "All drafts", "Show command not collected"]
    OWN_GROUP = "Each device's own group"

    @classmethod
    def open(cls, app):
        return cls(app)

    @staticmethod
    def copy_draft_script(app, parent):
        """A collection script for the show commands draft rules use (for the STIGs your device groups use)."""
        used = {sid for g in app.groups_db.get("groups", []) for sid in g.get("stigs", [])}
        sources = {}
        for r in app.rules_db["rules"]:
            if r.get("state") != "draft" or (used and not {t["stig_id"] for t in store.rule_targets(r)} & used):
                continue
            for c in r.get("commands") or []:
                sources.setdefault(c.strip(), set()).add(f"{app.short(r['stig_id'])} {r['vuln_id']}")
        if not sources:
            return messagebox.showinfo("Collection script", "No draft rule for your groups' STIGs has a show "
                                                            "command yet.", parent=parent)
        script, sid = collect.build_script(sources, ["DRAFT-TRIAL"])
        store.save_script_record({"script_id": sid, "created": store.now(), "created_by": store.current_user(),
                                  "groups": ["DRAFT-TRIAL"], "commands": sorted(sources)})
        path = store.paths.output / "scripts" / f"collect_draft_trial_{sid}.txt"
        path.write_text(script, encoding="utf-8")
        parent.clipboard_clear()
        parent.clipboard_append(script)
        messagebox.showinfo("Collection script", f"A script for {len(sources)} show command(s) used by the drafts "
                                                 f"is on the clipboard (also saved to {path}).\n\nRun it in "
                                                 "SolarWinds on a few representative devices, save the output, "
                                                 "then click '2. Import SolarWinds output...' in this window.",
                            parent=parent)

    def __init__(self, app):
        super().__init__(app)
        self.app, self.results, self.run, self.devices = app, {}, None, []
        self.ungrouped = self.tried_on = 0
        self.title("Try drafts on real output")
        maximize(self, 1300, 860)
        help_label(self, "Turn draft rules into tested, active rules using real device output. Nothing changes "
                         "until you save tests or activate.",
                   more="The results show what each draft WOULD say. The import in this window is only for trying"
                        " drafts: it does not replace the assessment.")
        steps = ttk.LabelFrame(self, text=" Get real output ")
        steps.pack(fill="x", padx=6, pady=(2, 6))
        r1 = ttk.Frame(steps)
        r1.pack(fill="x", padx=6, pady=3)
        ttk.Button(r1, text="1. Copy collection script for the drafts", command=self.copy_script).pack(side="left")
        fit_text(ttk.Label(r1, foreground=MUTED, text="Run it in SolarWinds on a few devices of one type - "
                                                          "ideally one well configured and one not - and save the "
                                                          "output as a text file.")).pack(
            side="left", fill="x", expand=True, padx=8)
        r2 = ttk.Frame(steps)
        r2.pack(fill="x", padx=6, pady=3)
        ttk.Button(r2, text="2. Import SolarWinds output...", style="Accent.TButton",
                   command=self.import_output).pack(side="left")
        self.use_run_btn = ttk.Button(r2, text="Use the assessment import instead", command=self.use_assessment)
        if app.run and any(d["status"] == "ok" for d in app.run["devices"]):
            self.use_run_btn.pack(side="left", padx=6)
        self.source_label = fit_text(ttk.Label(r2, text="", font=STRONG))
        self.source_label.pack(side="left", fill="x", expand=True, padx=8)
        r3 = ttk.Frame(steps)
        r3.pack(fill="x", padx=6, pady=(3, 6))
        ttk.Label(r3, text="3. Try the drafts as device group:").pack(side="left")
        self.as_group = tk.StringVar(value=self.OWN_GROUP)
        groups = [g["id"] for g in app.groups_db.get("groups", [])]
        box = ttk.Combobox(r3, textvariable=self.as_group, values=[self.OWN_GROUP] + groups, state="readonly", width=30)
        box.pack(side="left", padx=6)
        box.bind("<<ComboboxSelected>>", lambda e: self.compute())
        fit_text(ttk.Label(r3, foreground=MUTED, text="Only drafts for that group's STIGs are tried. Pick a "
                                                          "group if the devices are not in one yet.")).pack(
            side="left", fill="x", expand=True, padx=6)
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=6)
        ttk.Label(bar, text="Show:").pack(side="left")
        self.show_var = tk.StringVar(value=self.SHOW[1])
        ttk.Combobox(bar, textvariable=self.show_var, values=self.SHOW, state="readonly", width=40).pack(
            side="left", padx=4)
        ttk.Label(bar, text="Search:").pack(side="left", padx=(10, 0))
        self.search_var = tk.StringVar()
        ttk.Entry(bar, textvariable=self.search_var, width=22).pack(side="left", padx=4)
        ttk.Label(bar, text="Try on:").pack(side="left", padx=(10, 0))
        self.limit_var = tk.StringVar(value="up to 10 devices")
        self.limit_box = ttk.Combobox(bar, textvariable=self.limit_var, values=["up to 10 devices"],
                                      state="readonly", width=16)
        self.limit_box.pack(side="left", padx=4)
        self.limit_box.bind("<<ComboboxSelected>>", lambda e: self.compute())
        for var in (self.show_var,):
            var.trace_add("write", lambda *a: self.refresh())
        search_later(self, self.search_var, self.refresh)
        self.summary = fit_text(ttk.Label(self, text="", foreground=INK))
        self.summary.pack(fill="x", padx=8)

        b = ttk.Frame(self)
        b.pack(side="bottom", fill="x", padx=6, pady=6)
        ttk.Button(b, text="Open in rule editor", command=self.open_editor).pack(side="left")
        ttk.Button(b, text="Save samples as tests...", command=self.save_tests).pack(side="left", padx=6)
        ttk.Button(b, text="Activate selected...", command=self.activate, style="Accent.TButton").pack(side="left")
        ttk.Button(b, text="Close", command=self.destroy).pack(side="right")
        paned = ttk.PanedWindow(self, orient="vertical")
        paned.pack(fill="both", expand=True, padx=6, pady=6)
        top, self.tree = make_tree(paned, [("results", "Results on devices", 330), ("tests", "Tests", 60),
                                           ("rule", "Rule", 80), ("title", "Title", 300)], height=16,
                                   selectmode="extended", tree_column=("STIG / Vuln ID", 220))
        color_tags(self.tree, {"ready": "good"})
        self.tree.tag_configure("missing", background=QUIET_BG, foreground=MUTED)
        self.tree.tag_configure("family", background=GROUP_BG, font=STRONG)
        self.tree.tag_configure("stig", background=SUBGROUP_BG, font=STRONG)
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
        for event in ("<Double-1>", "<Return>"):
            self.tree.bind(event, lambda e: self.open_editor() if self.selected_rules() else None)
        paned.add(top, weight=3)
        self.detail = ScrolledText(paned, height=8, wrap="word", font=MONO)
        text_set(self.detail, "", readonly=True)
        paned.add(self.detail, weight=1)
        PaneKeeper(paned, [0.7])
        last = store.load_my_view().get("try_drafts_file")
        if last and Path(last).exists():
            self.load_file(last, quiet=True)
        else:
            self.compute()

    # -- where the device output comes from
    def load(self, run, label):
        self.run = run
        self.devices = [d for d in run["devices"] if d["status"] == "ok"]
        self.limit_box["values"] = ["up to 10 devices", f"all {len(self.devices)} devices"]
        self.limit_var.set("up to 10 devices")
        note = ""
        groups = [g["id"] for g in self.app.groups_db.get("groups", [])]
        if self.as_group.get() == self.OWN_GROUP and groups and                 not any(run["membership"].get(d["host"], {}).get("group") for d in self.devices):
            self.as_group.set(groups[0])  # none of these devices is in a group yet: try them as one
            note = f" - none is in a group, so they are tried as {groups[0]} (change it in step 3)"
        self.source_label.configure(text=f"{label}: {len(self.devices)} device(s) with output{note}")
        self.compute()

    def load_file(self, path, quiet=False):
        with busy(self):
            run = assess.import_solarwinds(path, self.app.groups_db, self.app.rules_db, keep_evidence=False)
        if not any(d["status"] == "ok" for d in run["devices"]):
            if not quiet:
                messagebox.showerror("Not SolarWinds output", f"No device output was found in "
                                                              f"{Path(path).name}.", parent=self)
            return
        store.save_my_view({"try_drafts_file": str(path)})
        self.load(run, f"Using {Path(path).name}")

    def import_output(self):
        path = filedialog.askopenfilename(parent=self, title="SolarWinds output to try the drafts on",
                                          initialdir=str(store.paths.input),
                                          filetypes=[("Text files", "*.txt *.log"), ("All files", "*.*")])
        if path:
            self.load_file(path)

    def use_assessment(self):
        run = self.app.run
        if run:
            self.load(run, f"Using the assessment import ({run['source_name']})")

    def drafts(self):
        return [r for r in self.app.rules_db["rules"] if r.get("state") == "draft" and r.get("commands")]

    def stigs_of(self, host):
        """The STIGs a device's group uses: a draft is only tried on devices it is meant for."""
        gid = self.as_group.get()
        if gid == self.OWN_GROUP:
            gid = self.run["membership"].get(host, {}).get("group")
        group = assess.find_group(self.app.groups_db, gid) if gid else None
        return set(group.get("stigs", [])) if group else set()

    def compute(self):
        if not self.run:
            self.results = {}
            self.refresh()
            return
        devices = [d for d in self.devices if self.stigs_of(d["host"])]
        self.ungrouped = len(self.devices) - len(devices)
        devices = devices if self.limit_var.get().startswith("all") else devices[:10]
        self.tried_on = len(devices)
        self.results = {}
        with busy(self):
            for r in self.drafts():
                per = {}
                targets = {t["stig_id"] for t in store.rule_targets(r)}
                for d in devices:
                    if not targets & self.stigs_of(d["host"]):
                        continue  # this device's group does not use the draft's STIG
                    if not all(c in d["outputs"] for c in r["commands"]):
                        per[d["host"]] = ("missing", ["show command not in this import"])
                        continue
                    res = engine.evaluate(r, d["outputs"])
                    per[d["host"]] = (res["status"], res["reasons"])
                self.results[r["id"]] = per
        self.refresh()

    def kinds(self, rid):
        """Distinct results a rule gives (Not a Finding / Open / Not Applicable), ignoring missing output."""
        return {st for st, _ in self.results.get(rid, {}).values() if st in ("not_a_finding", "open", "not_applicable")}

    def refresh(self):
        show, needle = self.show_var.get(), self.search_var.get().lower().strip()
        keep = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        by_stig, ready, missing = {}, 0, 0
        for r in self.drafts():
            per = self.results.get(r["id"], {})
            if not per and not show.startswith("All"):
                continue
            kinds = self.kinds(r["id"])
            is_missing = per and all(st == "missing" for st, _ in per.values())
            ready += len(kinds) >= 2
            missing += bool(is_missing)
            if show.startswith("Ready") and len(kinds) < 2:
                continue
            if show.startswith("Show command") and not is_missing:
                continue
            c = self.app.index.get(r["stig_id"], {}).get("controls", {}).get(r["vuln_id"])
            title = c["title"] if c else ""
            if needle and needle not in f"{r['vuln_id']} {r['id']} {title}".lower():
                continue
            by_stig.setdefault(r["stig_id"], []).append((r, per, kinds, title, is_missing))
        for family, grouped, items in stig_families(self.app, by_stig):
            fam_iid = f"F::{family}"
            if grouped:
                self.tree.insert("", "end", iid=fam_iid, text=family, tags=("family",), open=True)
            for sid, part in items:
                stig_iid = f"S::{sid}"
                self.tree.insert(fam_iid if grouped else "", "end", iid=stig_iid, tags=("stig",), open=True,
                                 text=part or self.app.short(sid), values=(f"{len(by_stig[sid])} draft(s)", "", "", ""))
                for r, per, kinds, title, is_missing in by_stig[sid]:
                    counts = {}
                    for st, _ in per.values():
                        counts[st] = counts.get(st, 0) + 1
                    text = ", ".join(f"{n} {STATUS_LABELS.get(st, 'not collected')}" for st, n in
                                     sorted(counts.items())) or "-"
                    tag = "missing" if is_missing else "ready" if len(kinds) >= 2 else ""
                    self.tree.insert(stig_iid, "end", iid=r["id"], text=r["vuln_id"], tags=(tag,),
                                     values=(text, len(r.get("tests", [])), r["id"], title))
        untried = sum(1 for r in self.drafts() if not self.results.get(r["id"]))
        if not self.run:
            self.summary.configure(text="No device output yet - do steps 1 and 2 above.")
            return
        self.summary.configure(
            text=f"Tried on {self.tried_on} device(s): {ready} draft(s) give 2+ different results (ready to save "
                 f"tests), {missing} cannot run (show command not collected), {untried} not tried (no device in "
                 "this import belongs to a group that uses their STIG)."
                 + (f" {self.ungrouped} device(s) are in no group and were skipped - pick a group in step 3."
                    if self.ungrouped else ""))
        keep = [k for k in keep if self.tree.exists(k)]
        if keep:
            self.tree.selection_set(keep)

    def selected_rules(self):
        return [self.app.rule_by_id(i) for i in self.tree.selection()
                if not i.startswith(("F::", "S::")) and self.app.rule_by_id(i)]

    def show_detail(self):
        rules = self.selected_rules()
        if not rules:
            text_set(self.detail, "Select a draft to see what it found on each device.", readonly=True)
            return
        r = rules[0]
        lines = [f"{r['id']} '{r.get('name', '')}' - {', '.join(r['commands'])}", ""]
        for host, (st, reasons) in sorted(self.results.get(r["id"], {}).items()):
            lines.append(f"{host:<28} {STATUS_LABELS.get(st, 'NOT COLLECTED')}")
            lines += [f"    {x}" for x in reasons[:3]]
        text_set(self.detail, "\n".join(lines), readonly=True)

    def open_editor(self):
        rules = self.selected_rules()
        if not rules:
            return select_first(self, "a draft in the list")
        r = rules[0]
        control = self.app.index.get(r["stig_id"], {}).get("controls", {}).get(r["vuln_id"])
        if not control:
            return messagebox.showinfo("Open", "That STIG is not imported.", parent=self)
        ed = RuleEditor.open(self.app, r["stig_id"], control, r, lambda: (self.app.load_data(), self.compute()))
        if not ed:
            return
        host = next((h for h, (st, _) in self.results.get(r["id"], {}).items() if st != "missing"), None)
        device = next((d for d in self.devices if d["host"] == host), None)
        if device:
            ed.sample = {c: device["outputs"][c]["text"] for c in r["commands"] if c in device["outputs"]}
            ed.switch_command(store_current=False)

    def save_tests(self):
        rules = [r for r in self.selected_rules() if len(self.kinds(r["id"])) >= 1]
        if not rules:
            return select_first(self, "one or more drafts that gave a result (Ctrl-click for several)")
        if not messagebox.askyesno(
                "Save samples as tests",
                f"Save real device output as tests for {len(rules)} rule(s)? Each test expects the result the rule "
                "gives NOW (one sample per different result).\n\nOnly do this for rules whose results you checked "
                "are right: a test that expects a wrong result makes a wrong rule look right.", parent=self):
            return
        run_id, saved, skipped = self.run["id"], 0, []
        for r in rules:
            if store.lock_holder("rule", r["id"]):
                skipped.append(f"{r['id']} (someone has it open)")
                continue
            picks = {}
            for host, (st, _) in self.results[r["id"]].items():
                if st in ("not_a_finding", "open", "not_applicable") and st not in picks:
                    picks[st] = next(d for d in self.devices if d["host"] == host)
            new = [{"name": f"{d['host']} (import {run_id})", "expected": st,
                    "outputs": {c: d["outputs"][c]["text"] for c in r["commands"]},
                    "saved_at": store.now(), "saved_by": store.current_user()} for st, d in picks.items()]

            def change(rule, new=new):
                names = {t["name"] for t in rule.get("tests", [])}
                rule.setdefault("tests", []).extend(t for t in new if t["name"] not in names)
            if store.modify_rule(r["id"], change) is None:
                skipped.append(f"{r['id']} (deleted meanwhile)")
            else:
                saved += len(new)
        self.app.load_data()
        self.refresh()
        messagebox.showinfo("Tests saved", f"{saved} test sample(s) saved." + (
            "\nSkipped: " + ", ".join(skipped) if skipped else ""), parent=self)

    def activate(self):
        rules = self.selected_rules()
        if not rules:
            return select_first(self, "the drafts to activate (Ctrl-click for several)")
        ready, not_ready = [], []
        for r in rules:
            problems = engine.activation_problems(r)
            (not_ready if problems else ready).append((r, problems))
        msg = f"Activate {len(ready)} rule(s)? Device groups start using them in the next assessment."
        if not_ready:
            msg += f"\n\n{len(not_ready)} are not ready and stay drafts, e.g. {not_ready[0][0]['id']}: " \
                   f"{not_ready[0][1][0]}"
        unproven = [r["id"] for r, _ in ready if engine.never_fails(r)]
        if unproven:
            msg += (f"\n\nWARNING: {', '.join(unproven[:8])}{' ...' if len(unproven) > 8 else ''} has no saved sample that "
                    "should be Open, so nothing proves it can find a bad device.")
        if not ready:
            return messagebox.showinfo("Activate", f"None of these can be activated yet. {not_ready[0][0]['id']}: "
                                       f"{not_ready[0][1][0]}\n\nEach needs a sample of a device that passes and one that fails: "
                                       "click 'Save samples as tests', or collect from more devices.", parent=self)
        if not messagebox.askyesno("Activate", msg, parent=self, **({"icon": "warning", "default": "no"} if unproven else {})):
            return
        done, changed = 0, []
        for r, _ in ready:
            def change(rule, seen=r.get("_rev", 0)):
                if rule.get("_rev", 0) != seen:  # not the rule that was tried here
                    raise store.ConflictError(rule)
                rule.setdefault("history", []).append({k: v for k, v in rule.items()
                                                       if k not in ("history", "review_log")})
                rule.update(state="active", version=rule.get("version", 1) + 1)
            try:
                done += store.modify_rule(r["id"], change) is not None
            except store.ConflictError:
                changed.append(r["id"])
        gone = len(ready) - done - len(changed)
        self.app.reload()
        self.compute()
        messagebox.showinfo("Activated", f"{done} rule(s) are now active."
                            + (f" {gone} had been deleted meanwhile." if gone else "")
                            + (f"\n\nA teammate changed {', '.join(changed)} meanwhile, so nothing was done with "
                               f"{'it' if len(changed) == 1 else 'them'}. Look at the new results, then try again."
                               if changed else ""), parent=self)

    def copy_script(self):
        TryRulesWindow.copy_draft_script(self.app, self)


class UsedByDialog(Window):
    """Pick the device groups that use a rule version. result = [] (all groups), [group ids], or None (cancel)."""

    def __init__(self, parent, app, stig_ids, current, title="Which device groups use this version?",
                 only_some=False):
        super().__init__(parent)
        self.title("Used by")
        self.transient(parent)
        self.result = None
        scroll = ScrollFrame(self)
        scroll.pack(fill="both", expand=True)
        f = ttk.Frame(scroll.inner, padding=12)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text=title, font=SUBTITLE).pack(anchor="w")
        fit_text(ttk.Label(f, foreground=MUTED, text=(
            "A version for some groups is used by those groups for this check; every other group keeps the "
            "default version. Only groups that are assessed against this check's STIG are listed."))).pack(
            fill="x", pady=(2, 8))
        self.only_some = only_some
        self.all_var = tk.BooleanVar(value=not current and not only_some)
        if not only_some:
            ttk.Radiobutton(f, text="All device groups (default)", variable=self.all_var, value=True,
                            command=self.toggle).pack(anchor="w")
        ttk.Radiobutton(f, text="Only these device groups:", variable=self.all_var, value=False,
                        command=self.toggle).pack(anchor="w", pady=(4, 0))
        box = ttk.Frame(f, padding=(22, 2, 0, 0))
        box.pack(fill="both", expand=True)
        groups = [g for g in app.groups_db.get("groups", []) if set(g.get("stigs", [])) & set(stig_ids)]
        self.vars, self.boxes = {}, []
        for g in groups:
            var = tk.BooleanVar(value=g["id"] in (current or []))
            cb = ttk.Checkbutton(box, text=g["id"] + (f"   - {g['description']}" if g.get("description") else ""),
                                 variable=var)
            cb.pack(anchor="w")
            self.vars[g["id"]], self.boxes = var, self.boxes + [cb]
        for gid in current or []:
            if gid not in self.vars:  # a group that no longer uses this STIG (or was deleted): keep it visible
                var = tk.BooleanVar(value=True)
                cb = ttk.Checkbutton(box, text=f"{gid}   (does not use this STIG now)", variable=var)
                cb.pack(anchor="w")
                self.vars[gid], self.boxes = var, self.boxes + [cb]
        if not self.vars:
            ttk.Label(box, text="No device group uses this STIG yet.", foreground=MUTED).pack(anchor="w")
        b = ttk.Frame(self)
        ttk.Button(b, text="OK", style="Accent.TButton", command=self.ok).pack(side="left")
        ttk.Button(b, text="Cancel", command=self.destroy).pack(side="left", padx=6)
        pin_bottom(b, padx=12, pady=(4, 12))
        self.toggle()
        scroll.natural_size()
        scroll.bind_wheel()
        show_modal(self, parent, 560)

    def toggle(self):
        for cb in self.boxes:
            cb.state(["disabled"] if self.all_var.get() else ["!disabled"])

    def ok(self):
        if self.all_var.get():
            self.result = []
        else:
            picked = [gid for gid, var in self.vars.items() if var.get()]
            if not picked:
                return messagebox.showinfo("Used by", "Tick at least one device group." if self.only_some else
                                           "Tick at least one group, or choose 'All device groups'.",
                                           parent=self)
            self.result = picked
        self.destroy()


class RuleEditor(Window):
    @classmethod
    def open(cls, app, stig_id, control, rule, on_saved, is_copy=False):
        """Open the editor, respecting a teammate's edit lock on the rule."""
        readonly = False
        if rule is None:  # 'New rule' clicked twice
            already = next((e for e in app.open_editors if e.brand_new and e.stig_id == stig_id
                            and e.control["vuln_id"] == control["vuln_id"]), None)
            if already:
                already.deiconify()
                already.lift()
                already.focus_set()
                return None
        if rule and rule.get("id") and not is_copy:
            already = next((e for e in app.open_editors if e.original and e.original["id"] == rule["id"]), None)
            if already:
                already.deiconify()
                already.lift()
                already.focus_set()  # (not focus_force: it can crash Tk itself after a dialog was closed)
                return None
            try:
                holder = store.acquire_lock("rule", rule["id"])
            except PermissionError:  # no right to write in the data folder: looking at the rule needs none
                holder, readonly = None, True
                messagebox.showwarning("Read-only", f"You can not write in the data folder, so {rule['id']} opens read-only.")
            if holder:
                focus = app.focus_get()
                pick = ask_choice(focus.winfo_toplevel() if focus else app, "Rule is being edited",
                                  f"{holder['user']} (on {holder['host']}) has opened {rule['id']} for editing "
                                  f"since {holder['since'][11:16]}. If you both edit it, one of you will lose "
                                  "changes.", ["Open read-only", "Edit anyway (they have finished)", "Cancel"])
                if not pick or pick == "Cancel":
                    return None
                if pick.startswith("Edit"):
                    store.acquire_lock("rule", rule["id"], force=True)
                else:
                    readonly = True
            # always edit the latest saved copy, not what the list showed a minute ago
            rule = store.load_json(store.rule_path(rule["id"]), rule)
        return cls(app, stig_id, control, rule, on_saved, is_copy, readonly)

    def __init__(self, app, stig_id, control, rule, on_saved, is_copy=False, readonly=False):
        super().__init__(app)
        self.app, self.stig_id, self.control, self.on_saved = app, stig_id, control, on_saved
        self.readonly = readonly
        self.original = rule if (rule and not is_copy) else None
        self.r = copy.deepcopy(rule) if rule else {
            "name": "Default", "state": "draft", "version": 0, "commands": [],
            "pass_logic": {"mode": "ALL", "conditions": []}, "na_enabled": False,
            "na_logic": {"mode": "ALL", "conditions": []}, "notes": "", "tests": []}
        self.r.setdefault("na_logic", {"mode": "ALL", "conditions": []})
        self.r.setdefault("tests", [])
        if self.original is None:
            self.r.update(stig_id=stig_id, vuln_id=control["vuln_id"])
        self.unmanual = set()  # Manual-only controls this rule was just shared with; cleared on save
        self.clear_choices = set()  # groups whose own choice for this check is removed on save (see 'Used by')
        name = app.short(stig_id)
        self.title(f"Rule - {name} {control['vuln_id']} {control['rule_ver']}"
                   + (f" - {self.r['id']}" if self.r.get("id") else " - new") + ("  (READ-ONLY)" if readonly else ""))
        maximize(self, 1420, 900)
        self.sample, self.cur_cmd, self._job, self._loading = {}, None, None, False
        self.sample_typed = False  # output was pasted or typed that is in no saved test
        self.known_cmds = []
        self.brand_new = rule is None
        app.open_editors.add(self)

        top = ttk.Frame(self)
        top.pack(fill="x", padx=8, pady=(8, 0))
        fit_text(ttk.Label(top, text=f"{name} {control['vuln_id']} ({control['rule_ver']}, {control['severity']}): "
                                     f"{control['title']}", font=STRONG)).pack(fill="x")
        share = ttk.Frame(top)
        share.pack(fill="x", pady=(2, 0))
        ttk.Button(share, text="Use for other checks...", command=self.share).pack(side="left")
        self.share_label = fit_text(ttk.Label(share, text=""))
        self.share_label.pack(side="left", fill="x", expand=True, padx=8)
        self.show_shared()
        self.show_stig_var = tk.BooleanVar(value=True)
        self.stig_check = ttk.Checkbutton(share, text="Show the STIG requirement on the left",
                                          variable=self.show_stig_var, command=self.toggle_stig)
        self.stig_check.pack(side="right", before=self.share_label)
        self._auto_hid = False
        self.bind("<Configure>", lambda e: self.after_idle(self.fit_width) if e.widget is self else None, add="+")
        if harden.has_fix(self.r):
            fit_text(ttk.Label(top, foreground=MUTED,
                      text=f"Fix commands: {harden.FIX_STATUS[harden.fix_status(self.r)].lower()} (edited and "
                           "reviewed on the Fix commands page). Changing this rule's commands or conditions sends "
                           "them back for review.")).pack(fill="x")
        if readonly:
            tk.Label(top, text="READ-ONLY: someone else is editing this rule, or you may not write in the data folder. You can test it "
                               "but not save.",
                     bg=WARN_BG, anchor="w", padx=6).pack(fill="x", pady=(4, 0))
        if self.original and (store.rule_check_hash(self.original, stig_id, control["vuln_id"])
                              != control["check_hash"]):
            self._changed_banner(top)
        self.foot = ttk.Frame(self)  # packed before the columns: always visible, and the same place in every window
        self.foot.pack(side="bottom", fill="x", padx=8, pady=(0, 8))
        self.paned = paned = ttk.PanedWindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=8, pady=8)
        self.stig_pane, left, right = ttk.Frame(paned), ttk.Frame(paned), ttk.Frame(paned)
        for pane in (self.stig_pane, left, right):
            paned.add(pane, weight=1)
        self._build_stig(self.stig_pane)
        self._build_left(left)
        self.right_scroll = ScrollFrame(right)
        self.right_scroll.pack(fill="both", expand=True)
        self._build_right(self.right_scroll.inner)
        self.right_scroll.bind_wheel()
        self.foot.lift()  # Tab gets to Save after the three columns, as on the screen
        self.show_stig_var.set(store.load_my_view().get("editor_stig_text", True))
        self.pane_keeper = PaneKeeper(paned, [0.30, 0.64])
        self.after(100, self._place_sashes)
        self._load_form()
        if self.r["tests"]:
            self.load_test(self.r["tests"][0])
        self.run_all_tests(quiet=True)
        self.schedule()
        self._baseline = self.fingerprint()
        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.cmd_text.focus_set()
        self.after(150, lambda: self.winfo_exists() and self.rule_scroll.canvas.yview_moveto(0))  # (it scrolled there while small)

    def _changed_banner(self, parent):
        old_rel, old = store.find_control_version(
            self.stig_id, self.control["vuln_id"],
            store.rule_check_hash(self.original, self.stig_id, self.control["vuln_id"]))
        self.banner = notice_bar(parent, "bad")
        self.banner.pack(fill="x", pady=(4, 0))
        buttons = tk.Frame(self.banner, bg=BAD_BG)
        buttons.pack(side="right")
        fit_text(tk.Label(self.banner, bg=BAD_BG, anchor="w", padx=6,
                 text=f"DISA changed this check's text in {self.app.index[self.stig_id]['release']}"
                      + (f" (this rule was written against {old_rel})" if old_rel else "")
                      + ". Check the rule still fits. Saving the rule marks it reviewed.")).pack(
            side="left", fill="x", expand=True)
        if old:
            ttk.Button(buttons, text="What changed?",
                       command=lambda: self._show_change(old_rel, old)).pack(side="left", padx=4)
        ttk.Button(buttons, text="Still valid - mark reviewed", command=self._mark_reviewed).pack(side="left")

    def stig_release(self):
        return self.app.index.get(self.stig_id, {}).get("release", "(checklist removed)")

    def _show_change(self, old_rel, old):
        win = Window(self)
        win.title(f"{self.control['vuln_id']}: {old_rel} -> {self.stig_release()}")
        ttk.Label(win, text="Struck out (red) = removed by DISA, underlined (green) = added.").pack(anchor="w", padx=8, pady=4)
        t = diff_text_widget(win)
        t.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        show_control_diff(t, old, self.control)
        size_window(win, 1000, 700, self)

    def _mark_reviewed(self):
        if self.readonly:
            return
        unchanged, opened = self._baseline == self.fingerprint(), self.original.get("_rev", 0)
        saved = store.mark_rule_reviewed(self.original["id"], self.stig_id, self.control["vuln_id"],
                                         self.control["check_hash"], self.stig_release())
        if not saved:
            return messagebox.showwarning("Rule deleted", f"{self.original['id']} was deleted by a teammate, so there is nothing to "
                                                          "mark.", parent=self)
        for d in (self.original, self.r):
            store.set_rule_check_hash(d, self.stig_id, self.control["vuln_id"], self.control["check_hash"])
            d["review_log"] = saved.get("review_log", [])
            if saved["_rev"] == opened + 1:  # (else a teammate saved it too: Save has to find that out)
                d["_rev"] = saved["_rev"]
        if unchanged:
            self._baseline = self.fingerprint()
        self.banner.destroy()
        self.tell_opener()

    # -- STIG requirement pane
    def _build_stig(self, f):
        head = ttk.Frame(f)
        head.pack(fill="x")
        ttk.Label(head, text="STIG requirement", style="Big.TLabel").pack(side="left")
        ttk.Label(head, text="Find:").pack(side="left", padx=(14, 2))
        self.find_var = tk.StringVar()
        find = ttk.Entry(head, textvariable=self.find_var, width=16)
        find.pack(side="left")
        find.bind("<Return>", lambda e: self.find_in_stig(next_hit=True))
        self.find_var.trace_add("write", lambda *a: self.find_in_stig())
        self.find_count = ttk.Label(head, text="", foreground=MUTED)
        self.find_count.pack(side="left", padx=6)
        fit_text(ttk.Label(f, foreground=MUTED,
                           text="Commands are in grey. Right-click a 'show' command to add it to the rule.")).pack(
            side="bottom", fill="x", pady=(4, 0))
        t = ScrolledText(f, wrap="word", font=UI_FONT, padx=8, pady=6, width=40)
        t.pack(fill="both", expand=True, pady=(4, 0))
        stig_tags(t)
        t.tag_configure("hit", background=FOUND_BG)
        t.tag_raise("sel")  # selected text shows on coloured lines too
        c = self.control
        stig_body(t, c, f"release {self.app.index[self.stig_id]['release']}\n")
        t.configure(state="disabled")
        t.bind("<Button-3>", self.stig_menu)
        self.stig_text, self._hit = t, -1

    def _place_sashes(self):
        if self.show_stig_var.get() and str(self.stig_pane) in self.paned.panes():
            self.pane_keeper.set([0.30, 0.64])
        else:
            if str(self.stig_pane) in self.paned.panes():
                self.paned.forget(self.stig_pane)
            self.pane_keeper.set([0.5])

    NARROW = 1150  # below this width the three columns are too cramped: hide the STIG text column

    def fit_width(self):
        """Hide the STIG requirement column while the window is narrow (half a screen, a small laptop), and bring
        it back when there is room. The person's own choice (the checkbox) is not changed."""
        if not self.winfo_exists():
            return
        narrow = self.winfo_width() < self.NARROW
        shown = str(self.stig_pane) in self.paned.panes()
        if narrow and shown and not self._auto_hid:
            self._auto_hid = True
            self.paned.forget(self.stig_pane)
            self.pane_keeper.set([0.5])
            self.stig_check.configure(text="Show the STIG requirement on the left (hidden: window too narrow)")
        elif not narrow and self._auto_hid:
            self._auto_hid = False
            self.stig_check.configure(text="Show the STIG requirement on the left")
            if self.show_stig_var.get() and not shown:
                self.paned.insert(0, self.stig_pane, weight=1)
                self.after(50, self._place_sashes)

    def toggle_stig(self):
        if self._auto_hid:  # ticked by hand while the window is narrow: show it anyway
            self._auto_hid = False
            self.stig_check.configure(text="Show the STIG requirement on the left")
        show = self.show_stig_var.get()
        store.save_my_view({"editor_stig_text": show})
        if show and str(self.stig_pane) not in self.paned.panes():
            self.paned.insert(0, self.stig_pane, weight=1)
        self.after(50, self._place_sashes)

    def find_in_stig(self, next_hit=False):
        t, needle = self.stig_text, self.find_var.get().strip()
        t.tag_remove("hit", "1.0", "end")
        # (not Tk's own search: an emoji in the Find box crashes it, and the whole tool with it)
        hits = []
        for m in re.finditer(re.escape(needle), t.get("1.0", "end-1c"), re.I) if needle else ():
            hits.append(f"1.0+{m.start()}c")
            t.tag_add("hit", hits[-1], f"1.0+{m.end()}c")
        self.find_count.configure(text=f"{len(hits)} found" if needle else "")
        if hits:
            self._hit = (self._hit + 1) % len(hits) if next_hit else 0
            t.see(hits[self._hit])

    def stig_menu(self, event):
        t = self.stig_text
        try:
            text = t.get("sel.first", "sel.last")
        except tk.TclError:
            text = t.get(f"@{event.x},{event.y} linestart", f"@{event.x},{event.y} lineend")
        first = text.strip().splitlines()[0] if text.strip() else ""
        cmd = PROMPT_RE.sub("", first).strip()
        menu = tk.Menu(self, tearoff=0)
        if re.match(r"(show|sh)\s", cmd, re.I):
            menu.add_command(label=f"Add '{cmd[:70]}' as a show command", command=lambda: self.add_command(cmd))
        menu.add_command(label="Copy", command=lambda: (self.clipboard_clear(), self.clipboard_append(text)))
        menu.tk_popup(event.x_root, event.y_root)

    def add_command(self, cmd):
        cmds = self.commands()
        if cmd not in cmds:
            text_set(self.cmd_text, "\n".join(cmds + [cmd]))
            self.commands_changed()

    # -- layout
    def _build_left(self, f):
        btns = self.foot
        self.save_btn = ttk.Button(btns, text="Save rule (Ctrl+S)", command=self.save, style="Accent.TButton")
        self.activate_btn = ttk.Button(btns, text="Activate and save", style="Accent.TButton", command=self.activate)
        self.save_btn.pack(side="left")
        for key in ("<Control-s>", "<Control-S>"):  # (S: with Caps Lock on)
            self.bind(key, lambda e: (self.save(), "break")[-1])
        ttk.Button(btns, text="Cancel", command=self.cancel).pack(side="left", padx=6)
        self.ready_label = fit_text(ttk.Label(btns, text="", foreground=MUTED))
        self.ready_label.pack(side="left", fill="x", expand=True, padx=(10, 0))
        self.rule_scroll = ScrollFrame(f)  # a short window scrolls this pane instead of cutting off its bottom
        self.rule_scroll.pack(fill="both", expand=True)
        f = self.rule_scroll.inner

        ttk.Label(f, text="Rule", style="Big.TLabel").pack(anchor="w")
        row = ttk.Frame(f)
        row.pack(fill="x", pady=(4, 0))
        ttk.Label(row, text="Rule name:").pack(side="left")
        # State and revision claim their room first; on a narrow pane they go under the name
        state = ttk.Frame(f)
        self.rev_label = ttk.Label(state, text="")
        self.rev_label.pack(side="right", padx=(10, 0))
        self.state_var = tk.StringVar()
        state_box = ttk.Combobox(state, textvariable=self.state_var, values=RULE_STATES, state="readonly", width=9)
        state_box.pack(side="right", padx=4)
        state_box.bind("<<ComboboxSelected>>", lambda e: self.show_readiness())
        ttk.Label(state, text="State:").pack(side="right", padx=(10, 0))
        self.name_var = tk.StringVar()
        name_box = ttk.Entry(row, textvariable=self.name_var, width=12)
        name_box.pack(side="left", fill="x", expand=True, padx=4)
        state.lift()
        used = ttk.Frame(f)

        def fit_state(_=None, row=row):
            if row.winfo_width() < 460 * text_scale(self):
                state.pack(in_=f, side="top", anchor="w", padx=0, pady=(4, 0), after=row)
            else:
                state.pack(in_=row, side="right", pady=0, before=name_box)
        row.bind("<Configure>", fit_state)
        used.pack(fill="x", pady=(4, 0))
        ttk.Label(used, text="Used by:").pack(side="left")
        ttk.Button(used, text="Change...", command=self.change_used_by).pack(side="right")
        self.used_label = fit_text(ttk.Label(used, text="", font=STRONG))
        self.used_label.pack(side="left", fill="x", expand=True, padx=(12, 4))

        fit_text(ttk.Label(f, text="Show commands to collect (one per line, exactly as typed on the device):")).pack(
            fill="x", pady=(8, 0))
        self.cmd_text = config_wrap(tk.Text(f, height=3, width=50, font=MONO))
        self.cmd_text.pack(fill="x")
        self.cmd_text.bind("<KeyRelease>", lambda e: self.commands_changed())
        self.cmd_text.bind("<FocusIn>", lambda e: setattr(self, "cmds_before", self.commands()), add="+")
        self.cmd_text.bind("<FocusOut>", lambda e: self.after_idle(self.command_renamed), add="+")
        ai = ttk.Frame(f)
        ai.pack(fill="x", pady=(4, 0))
        ttk.Button(ai, text="Ask an AI to write the conditions...", command=lambda: AiHandoffDialog(self)).pack(
            side="left")

        self.compact_var = tk.BooleanVar(value=store.load_my_view().get("compact_conditions", False))
        self.pass_box, self.pass_mode = self._condition_block(
            f, "NOT A FINDING when", "...of the conditions below are true. Anything else = OPEN.", "pass_logic", height=6, grow=True)
        na_head = ttk.Frame(f)
        na_head.pack(fill="x", pady=(10, 0))
        self.na_var = tk.BooleanVar()
        ttk.Checkbutton(na_head, text="Use a Not Applicable check", variable=self.na_var,
                        command=self.toggle_na).pack(side="left")
        fit_text(ttk.Label(na_head, text="(looked at first)", foreground=MUTED)).pack(
            side="left", fill="x", expand=True, padx=4)
        self.na_box, self.na_mode = self._condition_block(
            f, "NOT APPLICABLE when", "...of the conditions below are true.", "na_logic", height=2)
        self.na_head, self.na_frame = na_head, self.na_box.master

        extra = ttk.Notebook(f)
        extra.pack(fill="x", pady=(8, 0))
        fd = ttk.Frame(extra, padding=4)
        extra.add(fd, text=" Reason text ")
        row = ttk.Frame(fd)
        row.pack(fill="x")
        ttk.Label(row, text="When the result is").pack(side="left")
        self.outcome_pick = tk.StringVar(value="Open")
        box = ttk.Combobox(row, textvariable=self.outcome_pick, values=list(OUTCOMES), state="readonly", width=15)
        box.pack(side="left", padx=4)
        box.bind("<<ComboboxSelected>>", lambda e: self.switch_outcome())
        self.outcome_where = fit_text(ttk.Label(fd, text="", foreground=MUTED))
        self.outcome_where.pack(fill="x")
        self.outcome_box = tk.Text(fd, height=3, width=50, wrap="word", font=UI_FONT)
        self.outcome_box.pack(fill="x", pady=2)
        self.outcome_box.bind("<KeyRelease>", lambda e: (self.store_outcome(), self.schedule()))
        self.expected_var = tk.BooleanVar()
        ttk.Checkbutton(fd, variable=self.expected_var, command=self.schedule,
                        text="Open is INTENTIONAL for this rule").pack(anchor="w")
        fit_text(ttk.Label(fd, foreground=MUTED, text="A known finding, e.g. you recommend risk acceptance. "
                                                       "Reviewers see 'Open (expected)'.")).pack(fill="x", padx=(22, 0))
        nt = ttk.Frame(extra, padding=4)
        extra.add(nt, text=" Reviewer guidance ")
        ttk.Label(nt, text="Notes for reviewers and rule authors (not written to the checklist):",
                  foreground=MUTED).pack(anchor="w")
        self.notes_text = tk.Text(nt, height=4, width=50, wrap="word", font=UI_FONT)
        self.notes_text.pack(fill="x")
        self.after_idle(self.rule_scroll.bind_wheel)

    def toggle_na(self):
        self.show_na()
        self.schedule()
        if self.na_var.get():  # its boxes open under the tick: on a small screen that is below what can be seen
            self.after(80, lambda: self.winfo_exists() and self.rule_scroll.reveal(self.na_frame))

    def show_na(self):
        """Most rules have no Not Applicable check: its boxes take room only when it is used (or has conditions)."""
        if self.na_var.get() or self.r["na_logic"].get("conditions"):
            self.na_frame.pack(fill="x", pady=(8, 0), after=self.na_head)
            self.na_frame.about.configure(text="...of the conditions below are true." if self.na_var.get() else
                                          "SWITCHED OFF: these conditions are kept but not used. Tick the box above to use them.")
        else:
            self.na_frame.pack_forget()

    def _condition_block(self, parent, head, tail, logic_key, height, grow=False):
        frame = ttk.LabelFrame(parent, text="")
        frame.pack(fill="both" if grow else "x", expand=grow, pady=(8, 0))
        hdr = ttk.Frame(frame)  # (in the frame: Tab comes here before the conditions)
        frame.configure(labelwidget=hdr)
        ttk.Label(hdr, text=head, font=STRONG, foreground=HEADING).pack(side="left")
        mode = tk.StringVar(value="ALL")
        box = ttk.Combobox(hdr, textvariable=mode, values=["ALL", "ANY"], state="readonly", width=5)
        box.pack(side="left", padx=4)
        box.bind("<<ComboboxSelected>>", lambda e: (self.render_conditions(), self.schedule()))
        if grow:  # packed before the wrapping text so it always keeps its room
            ttk.Checkbutton(hdr, text="Compact", variable=self.compact_var,
                            command=self.toggle_compact).pack(side="right")
        frame.about = fit_text(ttk.Label(frame, text=tail, foreground=MUTED))
        frame.about.pack(fill="x")
        lb = ConditionList(frame, on_open=lambda: self.edit_condition(logic_key, lb), min_lines=height, grow=not grow,
                           on_delete=lambda: self.remove_condition(logic_key, lb))
        lb.pack(fill="both" if grow else "x", expand=grow)
        b = ttk.Frame(frame)
        b.pack(fill="x", pady=4)
        ttk.Button(b, text="Add condition...", command=lambda: self.edit_condition(logic_key, lb, new=True)).pack(
            side="left")
        ttk.Button(b, text="Edit...", width=7,
                   command=lambda: self.edit_condition(logic_key, lb)).pack(side="left", padx=6)
        ttk.Button(b, text="Remove", width=8,
                   command=lambda: self.remove_condition(logic_key, lb)).pack(side="left")
        return lb, mode

    def _build_right(self, f):
        ttk.Label(f, text="Test against sample output", style="Big.TLabel").pack(anchor="w")
        row = ttk.Frame(f)
        row.pack(fill="x", pady=4)
        ttk.Label(row, text="Output of command:").pack(side="left")
        self.cmd_pick = tk.StringVar()
        self.cmd_box = ttk.Combobox(row, textvariable=self.cmd_pick, state="readonly")
        self.cmd_box.pack(side="left", padx=(4, 0), fill="x", expand=True)
        self.cmd_box.bind("<<ComboboxSelected>>", lambda e: self.switch_command())
        fill = ttk.Frame(f)
        fill.pack(fill="x", pady=(0, 2))
        more_button(fill, [("Copy it from a device in the last SolarWinds import...", self.load_from_device), None,
                           ("EMPTY - the command ran and printed nothing (counts as evidence)", self.set_empty),
                           ("MISSING - the command did not run (always Not Reviewed)", self.set_missing)],
                    "Fill sample").pack(side="left")
        fit_text(ttk.Label(fill, foreground=MUTED, text="...or paste real device output into the box below.")).pack(
            side="left", fill="x", expand=True, padx=6)
        self.sample_state = fit_text(ttk.Label(f, text="", foreground=MUTED))
        self.sample_state.pack(fill="x")

        # packed last so the widgets below it always get their space
        tf, self.sample_text = framed(f, lambda frame: config_wrap(tk.Text(
            frame, height=12, width=50, font=MONO, undo=True, highlightthickness=0), stripes=False), "EDGE")
        ys = ttk.Scrollbar(tf, orient="vertical", command=self.sample_text.yview)
        self.sample_text.configure(yscrollcommand=ys.set)
        self.sample_text.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        tf.rowconfigure(0, weight=1)
        tf.columnconfigure(0, weight=1)
        for tag, color in HIGHLIGHT.items():
            self.sample_text.tag_configure(tag, background=color, underline=tag == "problem", overstrike=tag == "skipped")
        self.sample_text.tag_raise("sel")
        self.sample_text.bind("<<Modified>>", self.sample_modified)

        legend = ttk.Frame(f)

        for tag, text in (("match", "matched"), ("problem", "problem"),
                          ("section", "section OK"), ("skipped", "skipped")):
            tk.Label(legend, text=f"  {text}  ", bg=HIGHLIGHT[tag], font=(
                *UI_FONT, *(["underline"] if tag == "problem" else ["overstrike"] if tag == "skipped" else []))).pack(side="left", padx=2)

        verdict = ttk.Frame(f)
        ttk.Button(verdict, text="Save as a test...", command=self.save_test).pack(side="right")
        self.result_label = tk.Label(verdict, text="", font=TITLE, anchor="w")
        self.result_label.pack(side="left", fill="x", expand=True)

        self.explain = ScrolledText(f, height=5, width=50, wrap="word", font=MONO)
        text_set(self.explain, "", readonly=True)


        tests = ttk.LabelFrame(f, text="Saved tests (re-run every time the rule changes)")

        tfr, self.test_tree = make_tree(tests, [("name", "Test name", 240), ("exp", "Expected", 120),
                                                ("got", "Rule gives", 120), ("res", "Result", 70)], height=4)
        tfr.pack(fill="x")
        color_tags(self.test_tree, {"pass": "good", "fail": "bad"})
        self.test_tree.bind("<Double-1>", lambda e: self.load_selected_test())
        right_click_menu(self.test_tree, [("Load this test into the sample", self.load_selected_test),
                                          ("Change what it should be...", self.change_expected), None,
                                          ("Delete test", self.delete_test)])
        self.test_tree.bind("<Return>", lambda e: self.load_selected_test())
        more_button(tests, [("Load this test into the sample", self.load_selected_test),
                            ("Change what it should be...", self.change_expected), None,
                            ("Delete test", self.delete_test)], "Selected test...").pack(anchor="w", pady=(4, 2))
        tests.pack(side="bottom", fill="x", pady=(6, 0))
        self.explain.pack(side="bottom", fill="x")
        verdict.pack(side="bottom", fill="x", pady=(6, 0))
        legend.pack(side="bottom", fill="x", pady=2)
        tf.pack(fill="both", expand=True)

    # -- form <-> rule
    def _load_form(self):
        self.name_var.set(self.r.get("name", ""))
        self.show_used_by()
        self.state_var.set(self.r.get("state", "draft"))
        self.rev_label.configure(text=f"Revision {self.r.get('version', 0)}" if self.r.get("version") else "New rule")
        text_set(self.cmd_text, "\n".join(self.r.get("commands", [])))
        self.pass_mode.set(self.r["pass_logic"].get("mode", "ALL"))
        self.na_mode.set(self.r["na_logic"].get("mode", "ALL"))
        self.na_var.set(bool(self.r.get("na_enabled")))
        self.show_na()
        text_set(self.notes_text, self.r.get("notes", ""))
        self.outcomes = dict(self.r.get("outcome_text") or {})
        self.cur_outcome = "open"
        self.outcome_pick.set("Open")
        text_set(self.outcome_box, self.outcomes.get("open", ""))
        self.show_outcome_where()
        self.expected_var.set(bool(self.r.get("expected_open")))
        self.commands_changed()

    def commands(self):
        seen = []
        for line in text_get(self.cmd_text).splitlines():
            if line.strip() and line.strip() not in seen:
                seen.append(line.strip())
        return seen

    def collect(self):
        self.r["name"] = self.name_var.get().strip()
        self.r["state"] = self.state_var.get()
        self.r["commands"] = self.commands()
        self.r["pass_logic"]["mode"] = self.pass_mode.get()
        self.r["na_logic"]["mode"] = self.na_mode.get()
        self.r["na_enabled"] = self.na_var.get()
        self.store_outcome()
        self.r["outcome_text"] = {k: v.strip() for k, v in self.outcomes.items() if v.strip()}
        self.r["expected_open"] = self.expected_var.get()
        self.r["notes"] = text_get(self.notes_text).strip()
        return self.r

    def store_outcome(self):
        if hasattr(self, "outcomes"):
            self.outcomes[self.cur_outcome] = text_get(self.outcome_box)

    def switch_outcome(self):
        self.store_outcome()
        self.cur_outcome = OUTCOMES[self.outcome_pick.get()]
        text_set(self.outcome_box, self.outcomes.get(self.cur_outcome, ""))
        self.show_outcome_where()

    def show_outcome_where(self):
        field = assess.FIELD_LABELS[self.app.settings["text_placement"][self.cur_outcome]]
        self.outcome_where.configure(text=f"this text goes in {field.upper()} (team setting).  "
                                          "{devices} = the device names.")

    def show_used_by(self):
        self.used_label.configure(text=assess.used_by_text(self.r))

    def change_used_by(self):
        if self.readonly:
            return
        targets = [t["stig_id"] for t in store.rule_targets(self.r)]
        dlg = UsedByDialog(self, self.app, targets, self.r.get("groups") or [])
        if dlg.result is None:
            return
        self.r["groups"] = dlg.result
        if dlg.result:
            self.r["is_default"] = False  # a version for some groups is never the all-groups default
        else:  # back to all groups: it is the default unless another all-groups version already is
            others = [x for x in assess.rules_for_control(self.app.rules_db, self.stig_id, self.control["vuln_id"])
                      if x.get("id") != self.r.get("id") and not x.get("groups") and x.get("is_default")]
            self.r["is_default"] = not others
        self.show_used_by()

    def ask_about_group_choices(self, rule):
        """A group that picked a version for this check by hand keeps that choice over 'Used by'. Say so, and offer
        to remove the choice so the group uses this version."""
        key = assess.key_of(self.stig_id, self.control["vuln_id"])
        blocked = [g["id"] for g in self.app.groups_db.get("groups", [])
                   if g["id"] in (rule.get("groups") or []) and (g.get("rule_choices") or {}).get(key)
                   and (g.get("rule_choices") or {}).get(key) != rule.get("id")]
        self.clear_choices = set()
        if rule.get("state") != "active":
            return  # a draft is used by nobody: until it is active the group needs the version it picked
        if blocked and messagebox.askyesno(
                "Group has its own choice",
                f"{', '.join(blocked)} already picked a version for this check by hand (Device groups > Rule "
                "versions), and that choice wins over 'Used by'.\n\nRemove that choice, so "
                f"{', '.join(blocked)} use{'s' if len(blocked) == 1 else ''} this version?", parent=self):
            self.clear_choices = set(blocked)

    def toggle_compact(self):
        store.save_my_view({"compact_conditions": self.compact_var.get()})
        self.render_conditions()

    def render_conditions(self):
        for lb, key, mode in ((self.pass_box, "pass_logic", self.pass_mode), (self.na_box, "na_logic", self.na_mode)):
            items = []
            for c in self.r[key]["conditions"]:
                errs = engine.condition_problems(c, self.commands())
                command, where, check = engine.describe_parts(c)
                items.append(((command, where, check + engine.clarify(c)), errs[0] if errs else ""))
            lb.set_items(items, "AND" if mode.get() == "ALL" else "OR", compact=self.compact_var.get(),
                         one_command=len(self.commands()) <= 1)

    def command_renamed(self):
        """One command was corrected: the conditions and saved tests that use it can follow."""
        before, now = getattr(self, "cmds_before", []), self.commands()
        gone, new = [c for c in before if c not in now], [c for c in now if c not in before]
        self.cmds_before = now
        conds = [c for k in ("pass_logic", "na_logic") for c in self.r[k]["conditions"] if c.get("command") in gone]
        tests = [x for x in self.r["tests"] if set(x.get("outputs") or {}) & set(gone)]
        if len(gone) != 1 or len(new) != 1 or not (conds or tests) or not messagebox.askyesno(
                "Show command", f"'{gone[0]}' is now '{new[0]}'. Use the new command in {len(conds)} condition(s) and "
                f"{len(tests)} saved test(s) too?", parent=self):
            return
        for c in conds:
            c["command"] = new[0]
        for x in tests:
            x["outputs"] = {new[0] if k == gone[0] else k: v for k, v in x["outputs"].items()}
        self.commands_changed()
        self.run_all_tests()

    def commands_changed(self):
        cmds = self.commands()
        self.cmd_box["values"] = cmds
        if self.cur_cmd not in cmds and cmds:
            # The sample goes along when its command is typed or corrected
            added = [c for c in cmds if c not in self.known_cmds and c not in self.sample]
            typed, pick = text_get(self.sample_text), cmds[0]
            if added and (typed.strip() or self.cur_cmd in self.sample):
                pick = added[0]
                self.sample.pop(self.cur_cmd, None)
                self.sample[pick] = typed
            self.cur_cmd = None
            self.cmd_pick.set(pick)
            self.switch_command(store_current=False)
        if cmds:
            self.known_cmds = cmds
        self.render_conditions()
        self.schedule()

    # -- conditions
    def edit_condition(self, key, lb, new=False):
        if not self.commands():
            return messagebox.showinfo("Commands first", "Type at least one show command first.", parent=self)
        idx = None
        if not new:
            sel = lb.curselection()
            if not sel:
                return select_first(self, "a condition (click its card)")
            idx = sel[0]
        start = None if new else self.r[key]["conditions"][idx]
        self.store_sample()
        dlg = ConditionDialog(self, self.commands(), start, default_cmd=self.cur_cmd, sample=self.sample)
        if dlg.result is None:
            return
        if new:
            self.r[key]["conditions"].append(dlg.result)
        else:
            self.r[key]["conditions"][idx] = dlg.result
        if key == "na_logic":
            self.na_var.set(True)
            self.show_na()
        self.render_conditions()
        self.schedule()

    def remove_condition(self, key, lb):
        sel = lb.curselection()
        if not sel:
            return select_first(self, "a condition (click its card)")
        del self.r[key]["conditions"][sel[0]]
        self.render_conditions()
        self.schedule()

    # -- sample handling
    def switch_command(self, store_current=True):
        if store_current:
            self.store_sample()
        self.cur_cmd = self.cmd_pick.get() or None
        self._loading = True
        text_set(self.sample_text, self.sample.get(self.cur_cmd, ""))
        self.sample_text.edit_modified(False)
        self._loading = False
        self.schedule()

    def store_sample(self):
        # Typing anything (or pressing Empty output) makes the sample count as collected evidence.
        if self.cur_cmd and (self.cur_cmd in self.sample or text_get(self.sample_text)):
            self.sample[self.cur_cmd] = text_get(self.sample_text)

    def sample_modified(self, _=None):
        if self.sample_text.edit_modified():
            self.sample_text.edit_modified(False)
            if not self._loading and self.cur_cmd:
                now = text_get(self.sample_text)
                if now != self.sample.get(self.cur_cmd, ""):
                    self.sample_typed = bool(now.strip())
                self.sample[self.cur_cmd] = now
                self.schedule()

    def may_replace_sample(self):
        """Ask before sample output that was pasted or typed here, and not saved as a test, is lost."""
        if self.sample_typed and not messagebox.askyesno(
                "Sample output", "The sample output you pasted or typed was not saved as a test. Throw it away?",
                icon="warning", default="no", parent=self):
            return False
        self.sample_typed = False
        return True

    def set_empty(self):
        if self.cur_cmd and self.may_replace_sample():
            self.sample[self.cur_cmd] = ""
            self.switch_command(store_current=False)

    def set_missing(self):
        if self.cur_cmd and self.may_replace_sample():
            self.sample.pop(self.cur_cmd, None)
            self.switch_command(store_current=False)

    def load_from_device(self):
        run = self.app.run
        devices = [d for d in (run or {}).get("devices", []) if d["status"] == "ok"]
        if not devices:
            return messagebox.showinfo("No devices", "Import a SolarWinds output file (Run an assessment) first, "
                                                     "or paste sample output into the box.", parent=self)
        cmds = self.commands()
        if not cmds:
            return messagebox.showinfo("Commands first", "Type at least one show command first.", parent=self)
        have = {d["host"]: sum(1 for c in cmds if c in d["outputs"]) for d in devices}
        not_collected = ("The last SolarWinds import (run {}) has no output for this rule's command(s): {}.\n\n"
                         "A collection script only includes the commands of ACTIVE rules, so a draft's commands "
                         "are usually missing. Use Rules > 'Try drafts on real output...' (it copies a script "
                         "with the drafts' commands), or paste the output into the box by hand.")
        if not any(have.values()):
            return messagebox.showinfo("Not collected yet", not_collected.format(run["id"], ", ".join(cmds)),
                                       parent=self)
        devices = sorted(devices, key=lambda d: -have[d["host"]])  # devices with the output first
        choices = [f"{d['host']}  ({have[d['host']]}/{len(cmds)} commands)" for d in devices]
        pick = ask_choice(self, "Load sample", "Load this rule's command output from which device "
                                               f"(run {run['id']})?", choices)
        if not pick:
            return
        device = devices[choices.index(pick)]
        if not have[device["host"]]:
            return messagebox.showinfo("Not collected yet", not_collected.format(run["id"], ", ".join(cmds)),
                                       parent=self)
        if not self.may_replace_sample():
            return
        for c in cmds:
            if c in device["outputs"]:
                self.sample[c] = device["outputs"][c]["text"]
            else:
                self.sample.pop(c, None)
        self.switch_command(store_current=False)

    def sample_outputs(self):
        return {c: {"status": engine.output_status(self.sample[c]), "text": self.sample[c]}
                for c in self.commands() if c in self.sample}

    # -- testing
    def schedule(self, *_):
        if self._job:
            self.after_cancel(self._job)
        self._job = self.after(300, self.run_test)

    def run_test(self):
        self._job = None
        rule = self.collect()
        outputs = self.sample_outputs()
        res = engine.evaluate(rule, outputs)
        for tag in HIGHLIGHT:
            self.sample_text.tag_remove(tag, "1.0", "end")
        for idx, tag in res["marks"].get(self.cur_cmd, {}).items():
            self.sample_text.tag_add(tag, f"{idx + 1}.0", f"{idx + 1}.end+1c")
        status = res["status"]
        expected = status == "open" and rule.get("expected_open")
        nothing = status == "not_a_finding" and res.get("no_sections")
        self.result_label.configure(text=f"Result: {STATUS_LABELS[status].upper()}"
                                         + ("  (EXPECTED - intentional finding)" if expected else
                                            " - but nothing was checked" if nothing else ""),
                                    fg=WARN if expected or nothing else RESULT_COLOR[status])
        added = engine.outcome_text(rule, status, ["<device>"])
        field = assess.FIELD_LABELS[self.app.settings["text_placement"][status]]
        tips = [f"Condition {n} found no section to check in this sample. Check the 'section first line' and the port roles "
                "(Team settings > Port roles), or choose 'Any port'.\n" for n in (res.get("no_sections") or []) if nothing]
        tips += self.other_place(rule, outputs) if status == "open" else []
        text_set(self.explain, "".join(tips) + "\n".join(res["reasons"]) +
                 (f"\n\nEvidence lines that would go into {field}:\n" + "\n".join(res["evidence"])
                  if res["evidence"] else "") + f"\n\nThe reason for {STATUS_LABELS[status]} goes in the checklist's {field}"
                 + (f", starting with:\n{added}" if added else "."), readonly=True)
        if self.cur_cmd is None:
            state = "Add a show command on the left first."
        elif self.cur_cmd not in self.sample:
            state = "No sample yet - paste output below. Until then the command counts as MISSING (Not Reviewed)."
        elif outputs.get(self.cur_cmd, {}).get("status") == "invalid":
            state = "The device rejected this command (% Invalid ...) - counts as INVALID evidence (Not Reviewed)."
        elif not self.sample[self.cur_cmd].strip():
            state = "Sample is EMPTY output (the command ran and printed nothing)."
        else:
            state = f"Sample: {len(engine.split_lines(self.sample[self.cur_cmd]))} lines. Paste or type to change it."
        self.sample_state.configure(text=state)
        self.run_all_tests(quiet=True)
        return status

    @staticmethod
    def other_place(rule, outputs):
        """The text of a failed condition is there, but not at the start of a line: say so."""
        out = []
        for c in (rule.get("pass_logic") or {}).get("conditions") or []:
            if c.get("how") != "starts with" or c.get("check") not in ("has", "count", "number") or not c.get("text", "").strip():
                continue
            lines = [l.strip().lower() for l in engine.split_lines(outputs.get(c["command"], {}).get("text") or "")]
            text = c["text"].strip().lower()
            n = sum(1 for l in lines if text in l)
            if n and not any(l.startswith(text) for l in lines):
                out.append(f"'{c['text']}' is on {n} line(s), but not at the start. Change 'starts with' to 'contains'.\n")
        return out

    def show_readiness(self):
        """Next to Save: is this rule active, ready to activate, or what is still missing?"""
        rule = self.collect()
        problems = engine.activation_problems(rule)
        ready = not problems and rule.get("state") != "active" and not self.readonly
        siblings = [r for r in assess.rules_for_control(self.app.rules_db, self.stig_id, self.control["vuln_id"])
                    if r["id"] != rule.get("id")]
        spare = not rule.get("groups") and siblings and not rule.get("is_default", self.original is None)
        if rule.get("state") == "active" and problems:
            text, colour = "This rule cannot be saved as Active: " + problems[0], BAD
        elif rule.get("state") == "active":
            text, colour = "Active - groups use this rule.", GOOD
        elif problems:
            text = "Not ready to activate yet: " + problems[0] + (f" (+{len(problems) - 1} more)"
                                                                   if len(problems) > 1 else "")
            colour = MUTED
        else:
            text, colour = "Ready: all tests pass. Activate it so groups start using it.", GOOD
        if not problems and spare:
            text, colour = "No group will use this version yet. Click 'Change...' next to 'Used by'.", WARN
        elif not problems and engine.never_fails(rule):
            text, colour = (text.split(".")[0] + ". But no saved sample should be Open, so nothing proves this rule can find "
                            "a bad device. Save a sample from a BAD device."), WARN
        self.ready_label.configure(text=text, foreground=colour)
        self.save_btn.configure(style="TButton" if ready else "Accent.TButton")
        if ready and not self.activate_btn.winfo_manager():
            # (not in the place of Save: a second click there would activate the rule)
            self.activate_btn.pack(side="left", padx=(6, 0), after=self.save_btn)
        elif not ready and self.activate_btn.winfo_manager():
            self.activate_btn.pack_forget()

    def activate(self):
        self.state_var.set("active")
        self.save()

    def run_all_tests(self, quiet=False):
        keep = self.test_tree.selection()
        self.test_tree.delete(*self.test_tree.get_children())
        for i, (t, actual, ok) in enumerate(engine.run_tests(self.collect())):
            self.test_tree.insert("", "end", iid=str(i), tags=("pass" if ok else "fail",),
                                  values=(t["name"], STATUS_LABELS.get(t["expected"], t["expected"]),
                                          STATUS_LABELS.get(actual, actual), "PASS" if ok else "FAIL"))
        self.test_tree.selection_set([i for i in keep if self.test_tree.exists(i)])
        self.show_readiness()

    def save_test(self):
        self.store_sample()
        if not self.sample_outputs():
            return messagebox.showinfo("Nothing to save", "Load or paste sample output first.", parent=self)
        name = ask_text(self, "Save test", "Name this test (e.g. 'good config', 'telnet enabled'):")
        if not name:
            return
        expected = self.ask_expected()
        if not expected:
            return
        self.r["tests"].append({"name": name.strip(), "expected": expected,
                                "outputs": {c: self.sample[c] for c in self.commands() if c in self.sample},
                                "saved_at": store.now(), "saved_by": store.current_user()})
        self.sample_typed = False
        self.run_all_tests()

    EXPECTED = {"GOOD device - should be Not a Finding": "not_a_finding", "BAD device - should be Open": "open",
                "The check does not apply - should be Not Applicable": "not_applicable",
                "Cannot be checked - should be Not Reviewed": "not_reviewed"}

    def ask_expected(self):
        """What a sample should give. Never pre-filled: agreeing with the rule would make a wrong rule look right."""
        pick = ask_choice(self, "Expected result", "Is this sample from a good or a bad device?", list(self.EXPECTED),
                          must_pick=True)
        return self.EXPECTED.get(pick)

    def change_expected(self):
        t = self.selected_test()
        if not t:
            return select_first(self, "a saved test")
        expected = self.ask_expected()
        if expected:
            t["expected"] = expected
            self.run_all_tests()

    def selected_test(self):
        sel = self.test_tree.selection()
        return self.r["tests"][int(sel[0])] if sel else None

    def load_test(self, t):
        self.sample = dict(t.get("outputs", {}))
        self.switch_command(store_current=False)

    def load_selected_test(self):
        t = self.selected_test()
        if not t:
            return select_first(self, "a saved test")
        if self.may_replace_sample():
            self.load_test(t)

    def delete_test(self):
        t = self.selected_test()
        if not t:
            return select_first(self, "a saved test")
        if messagebox.askyesno("Delete test", f"Delete test '{t['name']}'?", default="no", parent=self):
            self.r["tests"].remove(t)
            self.test_tree.selection_set([])
            self.run_all_tests()

    # -- sharing with other controls
    def home(self):
        return self.r["stig_id"], self.r["vuln_id"]

    def show_shared(self):
        here = (self.stig_id, self.control["vuln_id"])
        others = [t for t in store.rule_targets(self.r) if (t["stig_id"], t["vuln_id"]) != here]
        if not others:
            text = ("Used for this check only. If another check tests the same thing, share this rule with it "
                    "instead of writing it again.")
        else:
            names = ", ".join(f"{self.app.short(t['stig_id'])} {t['vuln_id']}" for t in others)
            text = f"SHARED - this rule also answers {len(others)} other check(s): {names}. Changes apply to all."
        unsaved = self.original is not None and (self.r.get("links") or []) != (self.original.get("links") or [])
        self.share_label.configure(text=text + ("   (not saved yet - click Save rule)" if unsaved else ""),
                                   foreground=WARN if others else MUTED)

    def share(self):
        dlg = ShareDialog(self)
        if not dlg.result:
            return
        action, picked = dlg.result
        picked = [k for k in picked if k[1] in self.app.index.get(k[0], {}).get("controls", {})]  # (a checklist removed meanwhile)
        if action == "copy":
            return self._copy_to(picked)
        old = {(t["stig_id"], t["vuln_id"]): t for t in self.r.get("links") or []}
        manual = set(self.app.rules_db.get("manual_controls", []))
        self.r["links"] = [old.get(k) or {"stig_id": k[0], "vuln_id": k[1],
                                          "check_hash": self.app.index[k[0]]["controls"][k[1]]["check_hash"]}
                           for k in picked if k != self.home()]
        # (checks of a STIG that is not imported now are not in the list, so nobody took their tick away)
        self.r["links"] += [t for k, t in old.items() if k[0] not in self.app.index]
        self.unmanual = {assess.key_of(*k) for k in picked if assess.key_of(*k) in manual
                         and (k not in old or assess.key_of(*k) in self.unmanual)}
        self.show_shared()

    def _copy_to(self, picked):
        base = {k: v for k, v in copy.deepcopy(self.collect()).items()
                if k not in ("id", "history", "review_log", "is_default", "_rev", "links", "saved_by", "saved_at",
                             "created_at", "created_by", "imported_at", "fix_review")}
        made = []
        for sid, vid in picked:
            control = self.app.index[sid]["controls"][vid]
            siblings = assess.rules_for_control(store.load_rules(), sid, vid)
            rule = {**copy.deepcopy(base), "id": store.new_rule_id(), "stig_id": sid, "vuln_id": vid, "version": 1,
                    "state": "draft", "check_hash": control["check_hash"], "history": [], "links": [],
                    "name": f"{base.get('name') or 'Default'} (copied from {self.app.short(self.stig_id)} "
                            f"{self.control['vuln_id']})",
                    "is_default": not any(x.get("is_default") for x in siblings),
                    "created_at": store.now(), "created_by": store.current_user()}
            store.save_rule(rule, check=False)
            made.append(f"{self.app.short(sid)} {vid} -> {rule['id']}")
        self.tell_opener()
        messagebox.showinfo("Copied", f"Created {len(made)} DRAFT rule(s):\n\n" + "\n".join(made) +
                            "\n\nEach copy is separate from now on. Check it against its own STIG text, then set it "
                            "Active.", parent=self)

    # -- save
    def save(self):
        if self.readonly:
            return messagebox.showinfo("Read-only", "Someone else is editing this rule, or you may not write in the data folder, so it cannot "
                                                    "be saved here.",
                                       parent=self)
        if any(w.typed() for w in self.ai_windows()) and not messagebox.askyesno(
                "Save", "The window for another AI still holds text you typed or pasted. Saving closes it too. Save now?",
                parent=self):
            return
        self.command_renamed()  # (Ctrl+S and a click on Save leave the keyboard in the command box)
        rule = copy.deepcopy(self.collect())  # a save that is cancelled leaves the editor as it was
        if not rule["name"]:
            return messagebox.showerror("Name needed", "Give this rule a name (e.g. 'Default', or 'Core switches').",
                                        parent=self)
        if rule["state"] == "active":
            problems = engine.activation_problems(rule)
            if problems:
                was = self.original is not None and self.original.get("state") == "active"
                others = len(store.rule_targets(rule)) - 1
                if not messagebox.askyesno("This rule would stop" if was else "Cannot activate yet",
                                           "This rule cannot be Active yet:\n\n- " + "\n- ".join(problems) +
                                           (f"\n\nSaving it as a Draft STOPS this rule: groups no longer use it for "
                                            f"{self.control['vuln_id']}" + (f" and {others} other check(s)" if others else "")
                                            + ". Choose No to keep editing.\n\nSave as Draft and stop using it?" if was else
                                            "\n\nSave it as a Draft instead?"), parent=self,
                                           **({"icon": "warning", "default": "no"} if was else {})):
                    if not was:
                        self.state_var.set("draft")
                        self.show_readiness()
                    return
                rule["state"] = "draft"
            elif engine.never_fails(rule) and (self.original or {}).get("state") != "active" and not messagebox.askyesno(
                    "No bad sample", "No saved test of this rule should be Open, so nothing proves that it can find a bad "
                    "device: with a typing mistake in it, every device would pass.\n\nBetter: paste output of a BAD device "
                    "and save it as a test.\n\nActivate anyway?", icon="warning", default="no", parent=self):
                self.state_var.set("draft" if self.original is None else self.original.get("state", "draft"))
                self.show_readiness()
                return
        self.ask_about_group_choices(rule)
        content_keys = ("name", "state", "commands", "pass_logic", "na_enabled", "na_logic", "notes",
                        "outcome_text", "expected_open", "groups",
                        "tests", "links")
        if self.original is not None:
            before = {k: self.original.get(k) for k in content_keys}
            after = {k: rule.get(k) for k in content_keys}
            if json.dumps(before, sort_keys=True) != json.dumps(after, sort_keys=True):
                snapshot = {k: v for k, v in self.original.items() if k not in ("history", "review_log")}
                rule.setdefault("history", []).append(snapshot)
                rule["version"] = self.original.get("version", 1) + 1
            store.set_rule_check_hash(rule, self.stig_id, self.control["vuln_id"], self.control["check_hash"])
            self._take_fix_from_disk(rule)
            try:
                store.save_rule(rule)
            except store.ConflictError as e:
                pick = ask_choice(self, "Changed by someone else",
                                  f"{e.current.get('saved_by')} saved {rule['id']} at {e.current.get('saved_at')} "
                                  "while you were editing.",
                                  ["Save mine as a separate new version (keeps both)",
                                   "Overwrite theirs with mine", "Cancel - keep editing"])
                if not pick or pick.startswith("Cancel"):
                    return
                if pick.startswith("Overwrite"):
                    rule["_rev"] = e.current.get("_rev", 0)
                    store.save_rule(rule)
                else:
                    self._save_new({**rule, "name": f"{rule['name']} ({store.current_user()})", "state": "draft",
                                    "history": [], "is_default": False})
                    self.clear_choices = set()
        else:
            self._save_new(rule)
        for key in self.unmanual:
            store.set_manual(key, False)
        check_key = assess.key_of(self.stig_id, self.control["vuln_id"])
        for gid in self.clear_choices:
            store.modify_group(gid, lambda g: (g.get("rule_choices") or {}).pop(check_key, None))
        self.close()
        self.tell_opener()

    def tell_opener(self):
        """Let the window this editor was opened from show the change - it may have been closed meanwhile."""
        try:
            self.on_saved()
        except tk.TclError:
            self.app.reload()

    def _take_fix_from_disk(self, rule):
        """Fix commands are edited on the Fix commands page. Keep what is saved there; if that is all that changed
        on disk since this editor opened, it is not a conflict."""
        disk = store.load_json(store.rule_path(rule["id"]), None)
        if not disk:
            return
        for k in ("fix", "fix_review"):
            if k in disk:
                rule[k] = disk[k]
            else:
                rule.pop(k, None)
        ignore = ("fix", "fix_review", "history", "_rev", "saved_by", "saved_at")
        if {k: v for k, v in disk.items() if k not in ignore} ==                 {k: v for k, v in self.original.items() if k not in ignore}:
            rule["_rev"] = disk.get("_rev", 0)

    def _save_new(self, rule):
        rule = {k: v for k, v in rule.items() if k not in ("_rev", "review_log")}
        siblings = assess.rules_for_control(store.load_rules(), self.stig_id, self.control["vuln_id"])
        rule.update(id=store.new_rule_id(), stig_id=self.stig_id, vuln_id=self.control["vuln_id"], version=1,
                    check_hash=self.control["check_hash"], created_at=store.now(), created_by=store.current_user())
        rule["links"] = [t for t in rule.get("links") or []
                         if (t["stig_id"], t["vuln_id"]) != (self.stig_id, self.control["vuln_id"])]
        rule.setdefault("is_default", not any(s.get("is_default") for s in siblings))
        rule.setdefault("history", [])
        store.save_rule(rule, check=False)

    def release(self):
        if self.original and not self.readonly:
            store.release_lock("rule", self.original["id"])
        self.app.open_editors.discard(self)

    def close(self):
        self.release()
        self.destroy()

    def ai_windows(self):
        return [w for w in self.winfo_children() if isinstance(w, AiHandoffDialog)]

    def fingerprint(self):
        """Everything the editor would save, to tell whether anything changed since it opened."""
        return json.dumps(self.collect(), sort_keys=True, default=str)

    def changed(self):
        self.store_sample()
        pasted = self.original is None and any((v or "").strip() for v in [*self.sample.values(), text_get(self.sample_text)])
        return not (getattr(self, "_baseline", None) == self.fingerprint() and not self.unmanual and not pasted
                    and not any(w.typed() for w in self.ai_windows()))

    def cancel(self):
        self.store_sample()
        changed = any(w.typed() for w in self.ai_windows()) if self.readonly else self.changed()
        if changed and not messagebox.askyesno("Close", "Close without saving your changes?", icon="warning", default="no", parent=self):
            return
        if changed or self.may_replace_sample():
            self.close()


# ---------------------------------------------------------------- share a rule with other controls

SIMILAR_CHECK = 80  # % of check-text words in common that makes a control a likely match


class AiHandoffDialog(Window):
    """Rule editor: copy a prompt for another AI to write the conditions, then read its answer back in.

    Nothing is sent from the tool. The person pastes the prompt into whichever AI their organisation allows,
    and the answer is checked (every condition must be one the engine can run) before it touches the rule."""

    def __init__(self, editor):
        super().__init__(editor)
        self.editor, self.answer = editor, None
        self.title(f"Ask an AI - {editor.control['vuln_id']} {editor.control['rule_ver']}")
        self.transient(editor)
        bar = notice_bar(self, "warn")
        bar.pack(fill="x", padx=8, pady=(8, 0))
        fit_text(tk.Label(bar, bg=WARN_BG, fg=INK, anchor="w", padx=8, pady=5,
                 text="Nothing is sent from this tool: it copies a prompt, you paste it into an AI your "
                      "organisation approves. Passwords, keys and SNMP communities are masked, but hostnames, "
                      "IP addresses and descriptions are not - check the prompt (Preview) before sending it, and "
                      "use made-up examples if the output is sensitive."), pad=20).pack(side="left", fill="x", expand=True)

        # grids: in a short window only the rows with a weight (the text boxes) shrink, never the buttons
        scroll = ScrollFrame(self)
        scroll.pack(fill="both", expand=True)
        body = ttk.Frame(scroll.inner)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        for r in (0, 1):
            body.rowconfigure(r, weight=1)
        one = ttk.LabelFrame(body, text=" 1. Describe what you want and copy the prompt ", padding=6)
        one.grid(row=0, column=0, sticky="nsew", padx=8, pady=6)
        one.columnconfigure(0, weight=1)
        one.rowconfigure(2, weight=1)
        ttk.Label(one, text="What should the rule check? Plain words, e.g. 'every port that is not an uplink, "
                            "downlink or trusted port must have dot1x, or be shut down in vlan 2':").grid(sticky="w")
        self.goal = tk.Text(one, height=3, wrap="word", font=UI_FONT)
        self.goal.grid(row=1, sticky="we", pady=(2, 6))
        ex = ttk.Frame(one)
        ex.grid(row=2, sticky="nsew")
        ex.columnconfigure(0, weight=1)
        ex.columnconfigure(1, weight=1)
        ex.rowconfigure(1, weight=1)
        ttk.Label(ex, text="Example that should PASS (e.g. a good interface):").grid(row=0, column=0, sticky="w")
        ttk.Label(ex, text="Example that should FAIL (e.g. a bad interface):").grid(row=0, column=1, sticky="w",
                                                                                    padx=(8, 0))
        self.good = tk.Text(ex, height=5, wrap="none", font=MONO)
        self.good.grid(row=1, column=0, sticky="nsew")
        self.bad = tk.Text(ex, height=5, wrap="none", font=MONO)
        self.bad.grid(row=1, column=1, sticky="nsew", padx=(8, 0))
        opts = ttk.Frame(one)
        opts.grid(row=3, sticky="we", pady=(6, 0))
        # the buttons first: in a narrow window the ticks are cut off, never these
        ttk.Button(opts, text="Preview prompt...", command=self.preview).pack(side="right")
        ttk.Button(opts, text="Copy prompt", style="Accent.TButton", command=self.copy).pack(side="right", padx=6)
        editor.store_sample()
        self.samples = {c: t for c, t in editor.sample.items() if c in editor.commands() and t.strip()}
        lines = sum(len(engine.split_lines(t)) for t in self.samples.values())
        self.with_sample = tk.BooleanVar(value=bool(self.samples))
        cb = ttk.Checkbutton(opts, variable=self.with_sample,
                             text=f"Include the sample output from the test box ({lines} lines)" if self.samples
                             else "Include sample output (none in the test box yet)")
        cb.pack(side="left")
        if not self.samples:
            cb.state(["disabled"])
        self.mask = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text="Mask passwords and keys", variable=self.mask).pack(side="left", padx=12)

        two = ttk.LabelFrame(body, text=" 2. Paste the AI's answer and check it ", padding=6)
        two.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 6))
        two.columnconfigure(0, weight=1)
        for r in (0, 2):
            two.rowconfigure(r, weight=1)
        self.reply = tk.Text(two, height=7, wrap="none", font=MONO)
        self.reply.grid(row=0, sticky="nsew")
        row = ttk.Frame(two)
        row.grid(row=1, sticky="we", pady=4)
        ttk.Button(row, text="Check answer", command=self.check).pack(side="left")
        self.add_mine = tk.BooleanVar(value=True)
        self.add_ai_tests = tk.BooleanVar(value=True)
        self.w_mine = ttk.Checkbutton(row, text="Save my pass / fail examples as tests", variable=self.add_mine)
        self.w_mine.pack(side="left", padx=(12, 0))
        ttk.Checkbutton(row, text="Add the AI's test samples (named 'AI: ...')",
                        variable=self.add_ai_tests).pack(side="left", padx=(12, 0))
        self.result = ScrolledText(two, height=9, wrap="word", font=UI_FONT)
        self.result.grid(row=2, sticky="nsew")
        self.result.tag_configure("bad", foreground=BAD)
        self.result.tag_configure("head", font=STRONG)
        text_set(self.result, "The checked answer appears here: each condition in plain words, and anything "
                              "that is wrong with it.", readonly=True)

        b = ttk.Frame(self)
        b.pack(fill="x", padx=8, pady=(0, 8))
        self.replace_btn = ttk.Button(b, text="Replace the rule's conditions", style="Accent.TButton",
                                      command=lambda: self.apply(replace=True))
        self.add_btn = ttk.Button(b, text="Add to the rule's conditions", command=lambda: self.apply(replace=False))
        for w in (self.replace_btn, self.add_btn):
            w.pack(side="left", padx=(0, 6))
            w.state(["disabled"])
        ttk.Button(b, text="Close", command=self.close).pack(side="right")
        pin_bottom(b)
        self.bind("<Escape>", lambda e: self.close())
        scroll.natural_size()
        scroll.bind_wheel()
        size_window(self, 1100, 860, editor)

        self.opened_with = self.texts()
        self.protocol("WM_DELETE_WINDOW", self.close)

    def texts(self):
        return [text_get(w).strip() for w in (self.goal, self.good, self.bad, self.reply)]

    def typed(self):
        return self.texts() != self.opened_with

    def close(self):
        if not self.typed() or messagebox.askyesno("Close", "Close this window? What you typed and pasted in it will be "
                                                            "lost.", icon="warning", default="no", parent=self):
            self.destroy()

    def prompt(self):
        ed = self.editor
        platform = drafts.PLATFORM_LABEL.get(drafts.platform_of(ed.stig_id) or "", "")
        return llm_handoff.build_prompt(ed.control, ed.collect(), platform, text_get(self.goal),
                                        text_get(self.good), text_get(self.bad),
                                        self.samples if self.with_sample.get() else None, mask=self.mask.get())

    def copy(self):
        text = self.prompt()
        self.clipboard_clear()
        self.clipboard_append(text)
        messagebox.showinfo("Prompt copied", f"Copied {len(text):,} characters. Paste it into the AI, then paste "
                                             "its whole answer into box 2 and click 'Check answer'.", parent=self)

    def preview(self):
        win = Window(self)
        win.title("Prompt preview")
        t = ScrolledText(win, wrap="word", font=MONO)
        t.pack(fill="both", expand=True)
        text_set(t, self.prompt(), readonly=True)
        size_window(win, 1000, 760, self)

    def examples_as_tests(self, commands):
        """My pass / fail examples, as tests of the rule's only command (several commands: cannot tell which)."""
        if len(commands) != 1:
            return []
        return [{"name": name, "expected": expected, "outputs": {commands[0]: text}}
                for name, expected, text in (("My example (should pass)", "not_a_finding", text_get(self.good)),
                                             ("My example (should fail)", "open", text_get(self.bad)))
                if text.strip()]

    def check(self):
        self.answer = None
        for w in (self.replace_btn, self.add_btn):
            w.state(["disabled"])
        t = self.result
        t.configure(state="normal")
        t.delete("1.0", "end")
        try:
            answer, problems = llm_handoff.parse_answer(text_get(self.reply))
        except ValueError as e:
            t.insert("end", f"Cannot use this answer: {e}\n", "bad")
            t.configure(state="disabled")
            return
        t.insert("end", "Commands: " + ", ".join(answer["commands"]) + "\n", "head")
        for key, mode, label in (("pass_conditions", "pass_mode", "NOT A FINDING when"),
                                 ("na_conditions", "na_mode", "NOT APPLICABLE when")):
            if answer[key]:
                t.insert("end", f"\n{label} {answer[mode]} of:\n", "head")
                for n, c in enumerate(answer[key], 1):
                    t.insert("end", f"  {n}. {engine.describe(c)}\n")
        if answer["explanation"]:
            t.insert("end", "\nThe AI says: ", "head")
            t.insert("end", answer["explanation"] + "\n")
        trial = {"commands": answer["commands"], "pass_logic": {"mode": answer["pass_mode"],
                                                                "conditions": answer["pass_conditions"]},
                 "na_enabled": bool(answer["na_conditions"]),
                 "na_logic": {"mode": answer["na_mode"], "conditions": answer["na_conditions"]},
                 "tests": self.examples_as_tests(answer["commands"]) + answer["tests"]}
        if trial["tests"]:
            t.insert("end", "\nTried against the examples and the AI's samples:\n", "head")
            for test, actual, ok in engine.run_tests(trial):
                t.insert("end", f"  {'PASS' if ok else 'FAIL'}  {test['name']}: expected "
                                f"{STATUS_LABELS[test['expected']]}, the rule gives {STATUS_LABELS[actual]}\n",
                         () if ok else ("bad",))
        if problems:
            t.insert("end", "\nChanges made and problems found (fix problems in the AI or in the editor after "
                            "using it):\n", "head")
            for p in problems:  # automatic changes are notes, not errors
                t.insert("end", f"  - {p}\n", () if " changed to role:" in p else ("bad",))
        t.configure(state="disabled")
        self.answer = answer
        self.w_mine.state(["!disabled"] if len(answer["commands"]) == 1 else ["disabled"])
        if not self.editor.readonly:
            for w in (self.replace_btn, self.add_btn):
                w.state(["!disabled"])

    def apply(self, replace):
        ed, a = self.editor, self.answer
        if not a:
            return
        r = ed.r
        # (replaced conditions use the answer's commands only: one left over would count as missing output)
        commands = a["commands"] if replace and a["commands"] else \
            ed.commands() + [c for c in a["commands"] if c not in ed.commands()]
        if replace:
            r["pass_logic"] = {"mode": a["pass_mode"], "conditions": a["pass_conditions"]}
            r["na_logic"] = {"mode": a["na_mode"], "conditions": a["na_conditions"]}
            ed.pass_mode.set(a["pass_mode"])
            ed.na_mode.set(a["na_mode"])
            ed.na_var.set(bool(a["na_conditions"]))
        else:
            r["pass_logic"]["conditions"] += a["pass_conditions"]
            r["na_logic"]["conditions"] += a["na_conditions"]
            if a["na_conditions"]:
                ed.na_var.set(True)
        tests = self.examples_as_tests(a["commands"]) if self.add_mine.get() else []
        tests += [{**t, "name": f"AI: {t['name']}"} for t in a["tests"]] if self.add_ai_tests.get() else []
        for t in tests:
            r["tests"].append({**t, "saved_at": store.now(), "saved_by": store.current_user()})
        if a["explanation"]:
            notes = text_get(ed.notes_text).strip()
            text_set(ed.notes_text, (notes + "\n\n" if notes else "") + "AI notes: " + a["explanation"])
        text_set(ed.cmd_text, "\n".join(commands))
        ed.commands_changed()
        ed.run_all_tests()
        self.destroy()
        messagebox.showinfo("Conditions added", "The AI's conditions are in the editor (not saved yet). Check "
                                                "each one against the STIG text and the tests, then Save.",
                            parent=ed)


class ShareDialog(Window):
    """Pick the other checks a rule should answer. result = ("share" | "copy", [(stig_id, vuln_id)]) or None."""

    def cancel(self):
        if self.ticked == self.opened_with or messagebox.askyesno(
                "Close", "Close without keeping your ticks?", icon="warning", default="no", parent=self):
            self.destroy()

    def __init__(self, editor):
        super().__init__(editor)
        self.editor, self.app, self.result = editor, editor.app, None
        self.title("Use this rule for other checks")
        self.transient(editor)
        home = editor.home()
        self.mine = editor.control  # the check this rule is being looked at from
        refs = [editor.control, self.app.index.get(home[0], {}).get("controls", {}).get(home[1], editor.control)]
        self.ticked = {(t["stig_id"], t["vuln_id"]) for t in store.rule_targets(editor.r)} - {home}
        self.os = assess.platform(self.app.short(home[0]))
        self.rows = []
        for sid, stig in self.app.index.items():
            for vid in stig["order"]:
                if (sid, vid) == home:
                    continue
                c = stig["controls"][vid]
                same = assess.text_similarity(self.mine["check"], c["check"])
                why = assess.match_reason(c, refs) or ("similar check text" if same >= SIMILAR_CHECK else "")
                if why and assess.platform(stig["short"]) != self.os:
                    why += f", other OS ({assess.platform(stig['short'])})"
                self.rows.append(((sid, vid), why, stig["short"], c,
                                  assess.control_state(self.app.rules_db, sid, c), same))
        self.rows.sort(key=lambda r: (not r[1], "other OS" in r[1], -r[5], r[2], r[0][1]))

        fit_text(ttk.Label(self,
                  text="Several STIGs check the same thing (for example the same requirement in the Switch and the "
                       "Router STIG). Share this ONE rule with those checks: write it once, test it once, fix it "
                       "once. Likely matches are listed first. Click a row to compare its check text with this one "
                       "below, then click 'Share with ...' (or the row's Shared box). Ctrl-click / Shift-click to "
                       "pick several rows at once."
                  )).pack(fill="x", padx=10, pady=(10, 4))
        filt = ttk.Frame(self)
        filt.pack(fill="x", padx=10)
        ttk.Label(filt, text="Search:").pack(side="left")
        self.search = tk.StringVar()
        ttk.Entry(filt, textvariable=self.search, width=30).pack(side="left", padx=4)
        self.only = tk.BooleanVar(value=any(r[1] for r in self.rows))
        ttk.Checkbutton(filt, text="Likely matches only", variable=self.only).pack(side="left", padx=10)
        self.count = ttk.Label(filt, text="")
        self.count.pack(side="left", padx=10)
        for var in (self.search, self.only):
            var.trace_add("write", lambda *a: self.refresh())

        paned = ttk.PanedWindow(self, orient="vertical")
        paned.pack(fill="both", expand=True, padx=10, pady=6)
        PaneKeeper(paned, [0.42])
        frame, self.tree = make_tree(paned, [("tick", "Shared", 60), ("same", "Check text same", 105),
                                             ("why", "Why suggested", 150), ("stig", "STIG", 180),
                                             ("vuln", "Vuln ID", 80), ("ver", "STIG ID", 135),
                                             ("state", "State now", 140), ("title", "Title", 450)], height=10,
                                     selectmode="extended")
        paned.add(frame, weight=1)
        self.tree.bind("<ButtonRelease-1>", self.click)
        self.tree.bind("<Double-1>", lambda e: self.toggle(self.tree.identify_row(e.y)))
        self.tree.bind("<space>", lambda e: self.tick_selected())
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.compare())

        box = ttk.Frame(paned)
        paned.add(box, weight=2)
        bar = ttk.Frame(box)
        bar.pack(fill="x")
        self.what = tk.StringVar(value="check")
        for value, text in (("check", "Check text"), ("fix", "Fix text")):
            ttk.Radiobutton(bar, text=text, value=value, variable=self.what, command=self.compare).pack(side="left")
        self.loose = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="Ignore case, punctuation and switch / router wording", variable=self.loose,
                        command=self.compare).pack(side="left", padx=12)
        self.tick_btn = ttk.Button(bar, text="Share with...", command=self.tick_selected)
        self.tick_btn.pack(side="left", padx=6)
        self.compare_head = fit_text(ttk.Label(box, text="", font=STRONG))
        self.compare_head.pack(fill="x", pady=(4, 2))
        self.diff = diff_text_widget(box, height=14)
        self.diff.pack(fill="both", expand=True)

        btns = ttk.Frame(self)
        btns.pack(side="bottom", fill="x", padx=10, pady=(0, 10), before=paned)
        share = ttk.Button(btns, text="Save: share with the checks marked Yes", command=self.share, style="Accent.TButton")
        share.pack(side="left")
        copy_btn = ttk.Button(btns, text="Make separate copies instead...", command=self.copy)
        copy_btn.pack(side="left", padx=6)
        ttk.Button(btns, text="Cancel", command=self.cancel).pack(side="left")
        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.opened_with = set(self.ticked)
        fit_text(ttk.Label(btns, foreground=MUTED,
                           text="Copies are independent drafts. Use them only when a check needs different logic; "
                                "copies have to be fixed one by one.")).pack(side="left", fill="x", expand=True,
                                                                             padx=12)
        if editor.readonly:
            share.state(["disabled"])
            copy_btn.state(["disabled"])
        self.refresh()
        first = self.tree.get_children()
        if first:
            self.tree.selection_set(first[0])
            self.tree.focus(first[0])
        else:
            self.compare()
        show_modal(self, editor, 1300, 900)

    def refresh(self):
        needle, keep = self.search.get().lower().strip(), self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for key, why, short, c, state, same in self.rows:
            on = key in self.ticked
            if not on and self.only.get() and not why:
                continue
            if not on and needle and needle not in f"{short} {c['vuln_id']} {c['rule_ver']} {c['title']}".lower():
                continue
            self.tree.insert("", "end", iid=assess.key_of(*key), tags=("on",) if on else (),
                             values=("Yes" if on else "", f"{same}%", why, short, c["vuln_id"], c["rule_ver"],
                                     state, c["title"]))
        self.count.configure(text=f"Shared with {len(self.ticked)} other check(s)")
        self.tree.selection_set([k for k in keep if self.tree.exists(k)])
        self.compare()  # (or the button would still name a row that is not highlighted any more, and do nothing)

    def click(self, event):
        if self.tree.identify_column(event.x) == "#1":  # the Shared box
            self.toggle(self.tree.identify_row(event.y))

    def toggle(self, iid):
        if not iid or not self.tree.exists(iid):
            return
        key = tuple(iid.split("|", 1))
        self.ticked ^= {key}
        on = key in self.ticked
        self.tree.item(iid, tags=("on",) if on else ())
        self.tree.set(iid, "tick", "Yes" if on else "")
        self.count.configure(text=f"Shared with {len(self.ticked)} other check(s)")
        self.compare()

    def tick_selected(self):
        """Tick every highlighted row; if they are all ticked already, untick them."""
        sel = [i for i in self.tree.selection() if self.tree.exists(i)]
        keys = [tuple(i.split("|", 1)) for i in sel]
        on = not all(k in self.ticked for k in keys)
        for iid, key in zip(sel, keys):
            if on:
                self.ticked.add(key)
            else:
                self.ticked.discard(key)
            self.tree.item(iid, tags=("on",) if on else ())
            self.tree.set(iid, "tick", "Yes" if on else "")
        self.count.configure(text=f"Shared with {len(self.ticked)} other check(s)")
        self.compare()
        return "break"

    def compare(self):
        """Word diff of this rule's check (or fix) text against the highlighted control's."""
        sel = self.tree.selection()
        shown = self.tree.focus() if self.tree.focus() in sel else (sel[-1] if sel else None)
        row = next((r for r in self.rows if shown and assess.key_of(*r[0]) == shown), None)
        self.diff.configure(state="normal")
        self.diff.delete("1.0", "end")
        if not row:
            self.compare_head.configure(text="Click a row above to compare it with this rule's check.")
            self.tick_btn.state(["disabled"])
            self.diff.configure(state="disabled")
            return
        key, _why, short, c, _state, _same = row
        field = self.what.get()
        mine_name = f"{self.app.short(self.editor.stig_id)} {self.mine['vuln_id']}"
        other_name = f"{short} {c['vuln_id']}"
        same = assess.text_similarity(self.mine[field], c[field])
        self.tick_btn.state(["!disabled"])
        keys = [tuple(i.split("|", 1)) for i in sel]
        verb = "Stop sharing with" if all(k in self.ticked for k in keys) else "Share with"
        self.tick_btn.configure(text=f"{verb} {c['vuln_id']}" if len(sel) == 1 else
                                f"{verb} the {len(sel)} highlighted checks")
        self.compare_head.configure(
            text=(f"{len(sel)} highlighted - comparing the one you clicked last. " if len(sel) > 1 else "")
                 + f"{field.capitalize()} text: {mine_name} (this rule)  vs  {other_name}  -  {same}% the same.   "
                 f"Red struck-out = only in {mine_name}.  Green underlined = only in {other_name}.")
        parts = assess.text_diff(self.mine[field], c[field], loose=self.loose.get())
        if all(kind == "same" for kind, _ in parts):
            self.diff.insert("end", "No differences" + (" (ignoring case, punctuation and switch / router wording)"
                                                        if self.loose.get() else "") + ".\n\n", "head")
        for kind, text in parts:
            self.diff.insert("end", text, {"mine": "del", "other": "ins"}.get(kind, ()))
        self.diff.configure(state="disabled")

    def share(self):
        picked = sorted(self.ticked)
        already = {(t["stig_id"], t["vuln_id"]) for t in store.rule_targets(self.editor.r)}
        notes = []
        for key, _why, short, c, state, _same in self.rows:
            if key not in self.ticked or key in already:
                continue
            if assess.platform(short) != self.os:
                notes.append(f"{short} {c['vuln_id']} is {assess.platform(short)}, not {self.os}: the same show "
                             "commands may not work there. Check its tests pass, or make a copy instead.")
            if state == "Manual only":
                notes.append(f"{short} {c['vuln_id']} stops being Manual only.")
            elif state == "Draft":
                notes.append(f"{short} {c['vuln_id']} has a draft rule of its own. Delete that draft if this "
                             "rule replaces it.")
            elif state != "Needs rule":
                notes.append(f"{short} {c['vuln_id']} already has its own active rule and keeps using it. Retire "
                             "that rule if this one should replace it.")
        if not picked and len(already) < 2:
            return messagebox.showinfo("Share rule", "No check is marked Yes. Select a check, then click 'Share with ...' "
                                                     "first.", parent=self)
        msg = (f"This rule will answer {len(picked)} other check(s) besides its own."
               if picked else "This rule will no longer be shared.")
        if notes:
            msg += "\n\n" + "\n".join(notes)
        if messagebox.askokcancel("Share rule", msg + "\n\nClick Save rule in the editor to keep the change.",
                                  parent=self):
            self.result = ("share", picked)
            self.destroy()

    def copy(self):
        here = (self.editor.stig_id, self.editor.control["vuln_id"])
        picked = [k for k in sorted(self.ticked) if k != here]
        if not picked:
            return messagebox.showinfo("Copy", "Pick the checks to copy this rule to first (Share with...).",
                                       parent=self)
        if messagebox.askokcancel("Make copies", f"Create {len(picked)} separate DRAFT rule(s) from what is in the "
                                                 "editor now? They will not follow later changes to this rule.",
                                  parent=self):
            self.result = ("copy", picked)
            self.destroy()


# ---------------------------------------------------------------- condition dialog

CHECK_HELP = {
    "has": "Passes when at least one line matches. Example: has a line that starts with 'login block-for'.",
    "lacks": "Passes when NO line matches. Example: has NO line that contains 'transport input telnet'.",
    "number": "Finds matching line(s) and reads the first number after your text. "
              "Example: a line containing 'exec-timeout' with a number at most 10.",
    "count": "Counts matching lines. Example: at least 2 lines that start with 'ntp server'.",
    "pattern": "Advanced: a regular expression searched across the whole text. Use \\n to span lines.",
    "no_pattern": "Advanced: passes when the regular expression is NOT found anywhere.",
    "exact": "Drift check: passes when the configuration has exactly these lines. The result lists every line that is "
             "missing and every line that is extra. Paste the lines as they are on the device (with their "
             "indentation; for a section, without its first line). Comments and lines the device rewrites by itself "
             "are ignored. For a line that differs per device, start it with re: and write a pattern for the whole line, "
             "e.g. re:description .* or re:ip address .* - it stands for one line. re*: stands for any number of "
             "such lines, also none.",
}
SCOPE_HELP = ("A section is a line plus the indented lines under it, e.g. 'interface GigabitEthernet1/0/1' and "
              "its settings. Port roles come from the interface description (Team settings > Port roles); a port "
              "with no role label is not in any role, so 'every port EXCEPT uplink, trusted' still checks "
              "unlabelled ports. The 'also' boxes take one filter per line, matched at the START of a line (so "
              "'shutdown' is not 'no shutdown'); start a line with re: for a regex.")
PORT_MODES = {"all": "Any port (no role filter)", "only": "Only ports with these roles:",
              "except": "Every port EXCEPT these roles:"}
SECTION_PRESETS = [
    ("Every interface", "interface", "starts with"),
    ("Front-panel switch ports, IOS-XE (no Vlan / Loopback / Port-channel / AppGig)",
     r"^interface (?!AppGig)\S*(Ethernet|GigE)\d", "regex"),
    ("Ethernet ports, NX-OS", r"^interface Ethernet\d", "regex"),
    ("vty lines", "line vty", "starts with"),
    ("Console line", "line con", "starts with"),
]


# Worked examples for the condition dialog: (menu text, condition fields)
CONDITION_EXAMPLES = [
    ("A line must be there - e.g. 'service password-encryption'",
     {"scope": "all", "check": "has", "how": "starts with", "text": "service password-encryption"}),
    ("A line must NOT be there - e.g. 'ip http server'",
     {"scope": "all", "check": "lacks", "how": "whole line", "text": "ip http server"}),
    ("Every 'line vty' section must have a setting - e.g. 'transport input ssh'",
     {"scope": "every", "section": "line vty", "section_how": "starts with", "if_none": "fail", "check": "has",
      "how": "whole line", "text": "transport input ssh"}),
    ("Every access port must have a setting (port role, shut ports skipped) - e.g. BPDU Guard",
     {"scope": "every", "section": "interface", "section_how": "starts with", "only": "role:access",
      "exclude": "shutdown", "if_none": "pass", "check": "has", "how": "starts with",
      "text": "spanning-tree bpduguard enable"}),
    ("Every live port that is not an uplink / downlink / trusted must have 802.1x",
     {"scope": "every", "section": "interface", "section_how": "starts with", "only": "",
      "exclude": "role:uplink, downlink, trusted\n"
                 "re:^\\s*(shutdown|switchport mode trunk|no switchport|channel-group)\\b",
      "if_none": "pass", "check": "has", "how": "whole line", "text": "dot1x pae authenticator"}),
    ("Shut ports without 802.1x must be parked in a VLAN - e.g. vlan 2",
     {"scope": "every", "section": "interface", "section_how": "starts with", "only": "shutdown",
      "exclude": "role:uplink, downlink, trusted\ndot1x pae authenticator\n"
                 "re:^\\s*(switchport mode trunk|no switchport|channel-group)\\b",
      "if_none": "pass", "check": "has", "how": "whole line", "text": "switchport access vlan 2"}),
    ("No port (except trusted ones) may have open authentication",
     {"scope": "every", "section": "interface", "section_how": "starts with", "exclude": "role:trusted",
      "if_none": "pass", "check": "lacks", "how": "regex",
      "text": "^\\s*(authentication open|(authentication|access-session) port-control force-authorized)\\b"}),
    ("A number must be at most / at least N - e.g. vty exec-timeout at most 10",
     {"scope": "every", "section": "line vty", "section_how": "starts with", "if_none": "fail", "check": "number",
      "how": "starts with", "text": "exec-timeout", "op": "<=", "value": "10"}),
    ("No vty line may have the time-out switched off - 'exec-timeout 0 0'",
     {"scope": "every", "section": "line vty", "section_how": "starts with", "if_none": "fail", "check": "lacks",
      "how": "whole line", "text": "exec-timeout 0 0"}),
    ("A section must be exactly like our baseline (drift check) - e.g. the vty lines",
     {"scope": "every", "section": "line vty", "section_how": "starts with", "if_none": "fail", "check": "exact",
      "text": "exec-timeout 10 0\nlogging synchronous\ntransport input ssh"}),
    ("At least N matching lines - e.g. 2 'ntp server' lines",
     {"scope": "all", "check": "count", "how": "starts with", "text": "ntp server", "op": ">=", "value": "2"}),
    ("One of two values must be there - e.g. one of our two NTP servers",
     {"scope": "all", "check": "has", "how": "regex", "text": r"^ntp server (192\.0\.2\.1|192\.0\.2\.2)\b"}),
    ("Nothing else than our values may be there - e.g. no other NTP server",
     {"scope": "all", "check": "lacks", "how": "regex", "text": r"^ntp server (?!(192\.0\.2\.1|192\.0\.2\.2)\b)"}),
    ("The banner must have our text - e.g. 'Authorized users only'",
     {"scope": "all", "check": "pattern", "text": r"banner login \^C+\s*Authorized users only"}),
    ("Exactly N neighbors - e.g. 3 OSPF neighbors in FULL (show ip ospf neighbor)",
     {"scope": "all", "check": "count", "how": "contains", "text": "FULL", "op": "==", "value": "3"}),
]


OP_LABELS = {k: f"{v} ({k})" for k, v in engine.OP_WORDS.items()}


class ConditionDialog(Window):
    def __init__(self, parent, commands, cond, default_cmd=None, sample=None):
        super().__init__(parent)
        self.title("Condition")
        self.transient(parent)
        self.sample = sample or {}  # {command: output} from the test box, to copy a baseline from
        self.result = None
        c = {**engine.NEW_CONDITION, **(cond or {})}
        if not c["command"]:
            c["command"] = default_cmd if default_cmd in commands else commands[0]
        self.v = {k: tk.StringVar(value=str(c[k])) for k in
                  ("command", "section", "section_how", "text", "how", "value")}
        self.scope_labels = {v: k for k, v in engine.SCOPES.items()}
        self.check_labels = {v: k for k, v in engine.CHECKS.items()}
        self.v["scope"] = tk.StringVar(value=engine.SCOPES[c["scope"]])
        self.v["check"] = tk.StringVar(value=engine.CHECKS[c["check"]])
        self.v["op"] = tk.StringVar(value=OP_LABELS.get(c["op"], c["op"]))
        self.v["if_none"] = tk.StringVar(value="counts as FAIL" if c["if_none"] == "fail" else "counts as PASS")
        self.ignore = tk.BooleanVar(value=bool(c["ignore_case"]))

        wrap = int(560 * text_scale(self))
        scroll = self.scroll = ScrollFrame(self)
        scroll.pack(fill="both", expand=True)
        f = ttk.Frame(scroll.inner, padding=12)
        f.pack(fill="both")
        f.columnconfigure(1, weight=1)
        r = 0
        top = ttk.Frame(f)
        top.grid(row=r, column=0, columnspan=4, sticky="we", pady=(0, 8))
        more_button(top, [(text, lambda ex=ex: self.use_example(ex)) for text, ex in CONDITION_EXAMPLES],
                    "Start from an example").pack(side="left")
        ttk.Label(top, text="  fills in the form; then change the text to what your check needs.",
                  foreground=MUTED).pack(side="left")
        r += 1

        self.section_rows = []  # shown only when the condition looks in sections

        def row(label, widget, colspan=3):
            nonlocal r
            name = ttk.Label(f, text=label)
            name.grid(row=r, column=0, sticky="w", pady=3, padx=(0, 8))
            if label.startswith("   ...") and any(w in label for w in ("section", "ports")):
                self.section_rows += [name, widget]
            widget.grid(row=r, column=1, columnspan=colspan, sticky="we", pady=3)
            r += 1
            return widget

        row("In the output of:", ttk.Combobox(f, textvariable=self.v["command"], values=commands,
                                              state="readonly", width=60))
        row("Look in:", ttk.Combobox(f, textvariable=self.v["scope"], values=list(engine.SCOPES.values()),
                                     state="readonly", width=60))
        sec = ttk.Frame(f)
        self.w_section_how = ttk.Combobox(sec, textvariable=self.v["section_how"], values=engine.HOWS,
                                          state="readonly", width=11)
        self.w_section_how.pack(side="left")
        self.w_section = ttk.Entry(sec, textvariable=self.v["section"], width=36)
        self.w_section.pack(side="left", fill="x", expand=True, padx=4)
        self.w_section_pick = more_button(sec, [(label, lambda s=s, h=h: (self.v["section"].set(s),
                                                                          self.v["section_how"].set(h)))
                                                for label, s, h in SECTION_PRESETS], "Pick")
        self.w_section_pick.pack(side="left")
        row("   ...section first line:", sec)

        # Port roles and shut ports as plain choices; they are stored as role: / shutdown filter lines
        split = engine.split_port_filters(c.get("only"), c["exclude"])
        self.port_mode = tk.StringVar(value=PORT_MODES[split["mode"]])
        self.role_vars = {name: tk.BooleanVar(value=name in split["roles"]) for name in engine.PORT_ROLES}
        for name in split["roles"]:  # a role the rule uses that is no longer a team role: keep it visible
            self.role_vars.setdefault(name, tk.BooleanVar(value=True))
        self.skip_shut = tk.BooleanVar(value=split["skip_shut"])
        ports = FlowFrame(f)  # a team can have many roles of its own
        self.w_port_mode = ttk.Combobox(ports, textvariable=self.port_mode, values=list(PORT_MODES.values()),
                                        state="readonly", width=30)
        ports.add(self.w_port_mode, padx=(0, 6))
        self.w_roles = []
        for name, var in self.role_vars.items():
            cb = ttk.Checkbutton(ports, text=name, variable=var)
            self.w_roles.append(ports.add(cb, padx=(0, 6)))
        row("   ...which ports (by role):", ports)
        self.w_skip_shut = row("", ttk.Checkbutton(f, text="Skip shut-down ports / sections ('shutdown', not "
                                                           "'no shutdown')", variable=self.skip_shut))
        self.section_rows.append(self.w_skip_shut)
        # Anything else: one filter per line
        self.w_only = row("   ...also only sections with a line starting:", self.filter_box(f, split["only"]))
        self.w_exclude = row("   ...also skip sections with a line starting:", self.filter_box(f, split["exclude"]))
        self.w_if_none = row("   ...if no sections found:",
                             ttk.Combobox(f, textvariable=self.v["if_none"], state="readonly",
                                          values=["counts as FAIL", "counts as PASS"]))
        about = ttk.Label(f, text=SCOPE_HELP, foreground=MUTED, wraplength=wrap)
        about.grid(row=r, column=1, columnspan=3, sticky="w")
        self.section_rows.append(about)
        r += 1
        ttk.Separator(f).grid(row=r, column=0, columnspan=4, sticky="we", pady=8)
        r += 1
        row("It:", ttk.Combobox(f, textvariable=self.v["check"], values=list(engine.CHECKS.values()),
                                state="readonly", width=60))
        txt = ttk.Frame(f)
        self.w_how = ttk.Combobox(txt, textvariable=self.v["how"], values=engine.HOWS, state="readonly", width=11)
        self.w_how.pack(side="left")
        self.w_text = ttk.Entry(txt, textvariable=self.v["text"], width=46)
        self.w_text.pack(side="left", fill="x", expand=True, padx=(4, 0))
        row("   ...text:", txt)
        self.w_txt = txt
        base = self.w_base = ttk.Frame(f)  # shown instead of the text row for the drift check
        self.block = tk.Text(base, height=9, width=60, wrap="none", font=MONO, undo=True)
        self.block.pack(fill="both", expand=True)
        under = ttk.Frame(base)
        under.pack(fill="x", pady=(2, 0))
        ttk.Button(under, text="Copy from the sample output", command=self.fill_baseline).pack(side="left")
        ttk.Button(under, text="This line differs per device", command=self.any_value).pack(side="left", padx=(6, 0))
        self.same_order = tk.BooleanVar(value=c.get("order") == "same")
        ttk.Checkbutton(under, text="Lines must be in the same order", variable=self.same_order).pack(side="left",
                                                                                                      padx=10)
        base.grid(row=r - 1, column=1, columnspan=3, sticky="we", pady=3)
        if c["check"] == "exact":
            self.block.insert("1.0", c["text"])
            self.v["text"].set("")
        self.block.bind("<KeyRelease>", lambda e: self.update_view(), add="+")
        self.block.bind("<<Paste>>", lambda e: self.after_idle(self.update_view), add="+")
        num = ttk.Frame(f)
        self.w_op = ttk.Combobox(num, textvariable=self.v["op"], values=list(OP_LABELS.values()), state="readonly", width=12)
        self.w_op.pack(side="left")
        self.w_value = ttk.Entry(num, textvariable=self.v["value"], width=12)
        self.w_value.pack(side="left", padx=4)
        row("   ...number is:", num)
        row("", ttk.Checkbutton(f, text="Ignore upper/lower case", variable=self.ignore))
        self.help = ttk.Label(f, text="", foreground=MUTED, wraplength=wrap)
        self.help.grid(row=r, column=1, columnspan=3, sticky="w")
        r += 1
        says = ttk.Frame(self, padding=(12, 0))  # under the part that scrolls: what it means, and what is wrong with it
        says.columnconfigure(1, weight=1)
        ttk.Separator(says).grid(row=0, column=0, columnspan=2, sticky="we", pady=(0, 6))
        ttk.Label(says, text="Reads as:", font=STRONG).grid(row=1, column=0, sticky="nw", padx=(0, 12))
        self.preview = fit_text(ttk.Label(says, text=""))
        self.preview.grid(row=1, column=1, sticky="we")
        self.tip = ttk.Frame(says)  # a condition that works, but probably not the way it is meant
        self.tip.grid(row=2, column=1, sticky="w")
        self.tip_text = tk.Label(self.tip, text="", bg=WARN_BG, fg=WARN, wraplength=wrap, justify="left", padx=6,
                                 pady=3)
        self.tip_text.pack(anchor="w")
        self.tip_btn = ttk.Button(self.tip, text="", command=self.every_section)
        self.errors = fit_text(ttk.Label(says, text="", foreground=BAD))
        self.errors.grid(row=3, column=1, sticky="we")
        pin_bottom(says)
        b = ttk.Frame(self)
        pin_bottom(b, padx=8, pady=(6, 10))
        ttk.Button(b, text="OK", command=self.ok, style="Accent.TButton").pack(side="left", padx=4)
        ttk.Button(b, text="Cancel", command=self.cancel).pack(side="left", padx=4)

        for var in list(self.v.values()) + [self.ignore, self.port_mode, self.skip_shut, self.same_order] + list(self.role_vars.values()):
            var.trace_add("write", lambda *a: self.update_view())
        self.commands = commands
        self.update_view()
        self.opened_with = json.dumps(self.current(), sort_keys=True)
        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.bind("<Escape>", lambda e: self.cancel())
        for entry in (self.w_text, self.w_value, self.w_section):
            entry.bind("<Return>", lambda e: self.ok())
        (self.block if c["check"] == "exact" else self.w_text).focus_set()
        scroll.natural_size()
        scroll.bind_wheel()
        show_modal(self, parent)

    def cancel(self):
        if json.dumps(self.current(), sort_keys=True) == self.opened_with or messagebox.askyesno(
                "Condition", "Close without keeping your changes to this condition?", icon="warning", default="no",
                parent=self):
            self.destroy()

    def any_value(self):
        """The baseline line the cursor is on, with any value in place of its last part."""
        line = self.block.get("insert linestart", "insert lineend")
        if not line.strip() or line.strip().startswith("re"):
            return messagebox.showinfo("This line differs per device", "Click the line in the box first, e.g. "
                                       "'router-id 192.0.2.1'. It becomes 're:router-id .*'.", parent=self)
        words = line.strip().split(" ")
        self.block.delete("insert linestart", "insert lineend")
        first = next((i for i, w in enumerate(words) if i and re.search(r"\d", w)), max(1, len(words) - 1))
        self.block.insert("insert", line[:len(line) - len(line.lstrip())] + "re:"
                          + " ".join(re.escape(w).replace("\\-", "-") for w in words[:first]) + " .*")
        self.update_view()

    def every_section(self):
        self.v["section"].set(self.hidden)
        self.v["section_how"].set("starts with")
        self.v["scope"].set(engine.SCOPES["every"])

    def likely_mistake(self, c):
        """(what is probably not meant, the section text for the button or None)"""
        inside = engine.hidden_section(c, self.sample.get(c["command"], ""))
        if inside:
            return (f"This line stands inside '{inside[0]}'. As written, ONE section with it is enough, even if the others "
                    "are wrong."), inside[1]
        if c["check"] == "number" and c["op"] in ("<=", "<") and c["text"].strip().startswith("exec-timeout"):
            return ("'exec-timeout 0 0' means it NEVER times out, and 0 is a low number. Add a second condition that forbids "
                    "it (see 'Start from an example')."), None
        text = c["text"].strip()
        if c["check"] not in ("exact", "pattern", "no_pattern") and c["how"] != "regex":
            if "\n" in text:
                return "Each line of the output is looked at by itself, so a text of several lines never matches.", None
            if re.search(r"\.[*+]|\\[dswb]|\(.*\|.*\)", text):
                return "Characters like .* and (a|b) are taken literally here. Choose 'regex' if they are meant as a pattern.", None
            if re.search(r"<[A-Z][A-Z0-9_]*>", text):
                return "Site values like <NTP_1> only work in fix commands. Type the real value here.", None
            if c["how"] in ("starts with", "contains") and re.search(r"\d\.\d+\.\d+\.\d{1,2}$", text):
                return (f"This also matches longer addresses, like {text.split()[-1]}9. If nothing follows the address on the line, "
                        "choose 'whole line'."), None
        if c["check"] == "exact":
            for line in c["text"].splitlines():
                s = line.strip()
                pattern = re.match(r"re\*?:(.*)", s, re.I)
                if (pattern and not re.search(r"[.\\\[(]", pattern.group(1))) or (not pattern and s.endswith("*")):
                    words = (pattern.group(1) if pattern else s).rstrip("* ").strip()
                    return f"'{s}' matches only that exact text. Did you mean re:{words} .* ?", None
        return "", None

    def fill_baseline(self):
        """The baseline as it is on the sample device: one section's lines, or the whole output."""
        c = self.current()
        text = self.sample.get(c["command"], "")
        if not text.strip():
            return messagebox.showinfo("Copy from the sample output", f"There is no sample output for "
                                       f"'{c['command']}' in the editor's test box. Load one there first, or paste "
                                       "the lines here.", parent=self)
        lines = engine.split_lines(text)
        if c["scope"] != "all":
            try:
                rx = engine.matcher(c["section"], c["section_how"], c["ignore_case"])
            except engine.re.error as e:
                return messagebox.showerror("Section", f"The section text is not a valid pattern: {e}", parent=self)
            found = {lines[head].strip(): [lines[i] for i in body]
                     for head, body in engine.find_sections(lines, rx) if c["section"].strip() and body}
            if not found:
                return messagebox.showinfo("Copy from the sample output", "No section in the sample matches the "
                                           "'section first line' above.", parent=self)
            pick = next(iter(found)) if len(found) == 1 else ask_choice(
                self, "Copy from the sample output", "Which section is the way it should be?", list(found))
            if not pick:
                return
            lines = found[pick]
            depth = min(len(l) - len(l.lstrip()) for l in lines)
            lines = [l[depth:] for l in lines]
        text_set(self.block, "\n".join(l.rstrip() for l in lines).strip("\n"))
        self.update_view()

    def filter_box(self, parent, value):
        box = tk.Text(parent, height=2, width=60, wrap="none", font=UI_FONT, undo=True)
        box.insert("1.0", value or "")
        box.bind("<KeyRelease>", lambda e: self.update_view(), add="+")
        box.bind("<<Paste>>", lambda e: self.after_idle(self.update_view), add="+")
        return box

    def use_example(self, example):
        c = {**engine.NEW_CONDITION, "command": self.v["command"].get(), **example}
        split = engine.split_port_filters(c["only"], c["exclude"])
        for box, k in ((self.w_only, "only"), (self.w_exclude, "exclude")):
            text_set(box, split[k])
        self.port_mode.set(PORT_MODES[split["mode"]])
        for name, var in self.role_vars.items():
            var.set(name in split["roles"])
        self.skip_shut.set(split["skip_shut"])
        self.v["op"].set(OP_LABELS[c["op"]])
        for k in ("section", "section_how", "text", "how", "value"):
            self.v[k].set("" if k == "text" and c["check"] == "exact" else str(c[k]))
        if c["check"] == "exact":
            text_set(self.block, c["text"])
        self.same_order.set(c.get("order") == "same")
        self.v["scope"].set(engine.SCOPES[c["scope"]])
        self.v["check"].set(engine.CHECKS[c["check"]])
        self.v["if_none"].set("counts as FAIL" if c["if_none"] == "fail" else "counts as PASS")
        self.ignore.set(bool(c["ignore_case"]))
        self.update_view()
        self.scroll.natural_size()
        size_window(self, 0, 0, self.master.winfo_toplevel())
        self.scroll.layout()  # (or the next line would scroll by the old height)
        change = self.block if c["check"] == "exact" else self.w_text  # what has to be changed now
        change.focus_set()
        self.after(80, lambda: self.winfo_exists() and (self.scroll.layout(), self.scroll.reveal(change)))

    def port_choice(self):
        mode = next(k for k, v in PORT_MODES.items() if v == self.port_mode.get())
        return mode, [name for name, var in self.role_vars.items() if var.get()]

    def current(self):
        mode, roles = self.port_choice()
        only, exclude = engine.join_port_filters(mode, roles, self.skip_shut.get(), text_get(self.w_only),
                                                 text_get(self.w_exclude))
        check = self.check_labels[self.v["check"].get()]
        out = {
            "command": self.v["command"].get(), "scope": self.scope_labels[self.v["scope"].get()],
            "section": self.v["section"].get(), "section_how": self.v["section_how"].get(),
            "only": only, "exclude": exclude,
            "if_none": "fail" if "FAIL" in self.v["if_none"].get() else "pass",
            "check": check, "text": self.v["text"].get(),
            "how": self.v["how"].get(), "ignore_case": self.ignore.get(),
            "op": next((k for k, v in OP_LABELS.items() if v == self.v["op"].get()), self.v["op"].get()), "value": self.v["value"].get().strip(),
        }
        if check == "exact":
            out.update(text=text_get(self.block).rstrip(), order="same" if self.same_order.get() else "any")
        return out

    def problems(self, c):
        errs = engine.condition_problems(c, self.commands)
        mode, roles = self.port_choice()
        if c["scope"] != "all" and mode != "all" and not roles:
            errs.append("tick at least one port role (or choose 'Any port')")
        return errs

    def update_view(self):
        c = self.current()
        sectioned = c["scope"] != "all"
        self.w_section.configure(state="normal" if sectioned else "disabled")
        for w in (self.w_only, self.w_exclude):
            w.configure(state="normal" if sectioned else "disabled", background=FIELD if sectioned else QUIET_BG,
                        foreground=INK if sectioned else FAINT)
        for w in (self.w_section_how, self.w_if_none, self.w_port_mode):
            w.configure(state="readonly" if sectioned else "disabled")
        mode, _ = self.port_choice()
        for w in self.w_roles:
            w.configure(state="normal" if sectioned and mode != "all" else "disabled")
        for w in (self.w_skip_shut, self.w_section_pick):
            w.configure(state="normal" if sectioned else "disabled")
        numeric = c["check"] in ("number", "count")
        self.w_op.configure(state="readonly" if numeric else "disabled")
        self.w_value.configure(state="normal" if numeric else "disabled")
        self.w_how.configure(state="disabled" if c["check"] in ("pattern", "no_pattern") else "readonly")
        if c["check"] == "exact":
            self.w_txt.grid_remove()
            self.w_base.grid()
        else:
            self.w_base.grid_remove()
            self.w_txt.grid()
        for w in self.section_rows:
            w.grid() if sectioned else w.grid_remove()
        text, self.hidden = self.likely_mistake(c)
        self.tip_text.configure(text=text)
        self.tip_btn.configure(text=f"Check EVERY '{self.hidden}' section")
        self.tip_btn.pack(anchor="w", pady=4) if self.hidden else self.tip_btn.pack_forget()
        self.tip.grid() if text else self.tip.grid_remove()
        self.help.configure(text=CHECK_HELP[c["check"]])
        self.preview.configure(text=engine.describe(c) + engine.clarify(c))
        self.errors.configure(text="\n".join(f"- {e}" for e in self.problems(c)))

    def ok(self):
        c = self.current()
        errs = self.problems(c)
        if errs:
            return messagebox.showerror("Fix the condition", "\n".join(errs), parent=self)
        self.result = c
        self.destroy()


# ---------------------------------------------------------------- 3. groups

class GroupsTab(ttk.Frame):
    def __init__(self, nb, app):
        super().__init__(nb)
        self.app = app
        help_label(self, "A device group is a set of devices that get the same STIG checklists, e.g. CAMPUS-ACCESS"
                         " (NDM + RTR + L2S).",
                   more="Click New group and answer three questions: its name, which STIGs apply, and which "
                        "devices belong to it. Devices are matched by hostname pattern; what the pattern gets "
                        "wrong can be moved by hand in the device list below.")
        b = ttk.Frame(self)
        b.pack(fill="x", padx=6)
        ttk.Button(b, text="New group...", command=self.new_group, style="Accent.TButton").pack(side="left", padx=(0, 6))
        ttk.Button(b, text="Edit group...", command=self.edit_group).pack(side="left", padx=(0, 6))
        group_more = [("Copy group...", self.copy_group),
                      ("Rule versions (when a check has more than one)...", self.choose_rules), None,
                      ("Delete group", self.delete_group)]
        more_button(b, group_more, "More...").pack(side="left")
        gf, self.tree = make_tree(self, [("id", "Group", 170), ("desc", "Description", 250),
                                         ("stigs", "STIG checklists", 420), ("patterns", "Hostname patterns", 160),
                                         ("devices", "Devices", 65), ("auto", "Checks automated", 140)], height=3)
        gf.pack(fill="both", expand=True, padx=6, pady=6)
        self.tree.bind("<Double-1>", lambda e: self.edit_group())
        self.tree.bind("<Return>", lambda e: self.edit_group())
        color_tags(self.tree, {"warn": "warn"})
        right_click_menu(self.tree, [("Edit group...", self.edit_group), None] + group_more)

        ttk.Label(self, text="Devices (from SolarWinds imports, or added by hand)",
                  font=STRONG).pack(anchor="w", padx=6)
        db = FlowFrame(self)
        db.pack(fill="x", padx=6, pady=2)
        db.add(ttk.Button(db, text="Move to group...", command=self.set_override), padx=(0, 6))
        dev_more = [("Undo move (use the hostname pattern again)", self.clear_override),
                    ("Add devices the tool has not seen yet...", self.add_device), None,
                    ("Forget device", self.forget_device)]
        db.add(more_button(db, dev_more, "More..."), padx=(0, 16))
        self.dev_search = tk.StringVar()
        labeled(db, "Find:", lambda p: ttk.Entry(p, textvariable=self.dev_search, width=24))
        self.dev_search.trace_add("write", lambda *a: self.refresh_devices())
        db.add(ttk.Button(db, text="Select all shown",
                          command=lambda: self.dev_tree.selection_set(self.dev_tree.get_children())), padx=(0, 12))
        self.dev_count = db.add(ttk.Label(db, text="", foreground=MUTED))
        df, self.dev_tree = make_tree(self, [("host", "Hostname", 220), ("ip", "IP", 180), ("group", "Group", 200),
                                             ("how", "How it got there", 260)], height=3, selectmode="extended")
        df.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        color_tags(self.dev_tree, {"none": "warn"})
        right_click_menu(self.dev_tree, [("Move to group...", self.set_override), None] + dev_more)

    def groups(self):
        return self.app.groups_db["groups"]

    def refresh(self):
        keep = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        members = {}
        for host in self.app.groups_db["known_devices"]:
            gid, _ = assess.assign_group(host, self.app.groups_db)
            members[gid] = members.get(gid, 0) + 1
        for g in self.groups():
            cov = assess.coverage(g, self.app.rules_db, self.app.index)
            auto, total = sum(r["automated"] for r in cov), sum(r["total"] for r in cov)
            missing = [s for s in g.get("stigs", []) if s not in self.app.index]
            self.tree.insert("", "end", iid=g["id"], tags=("warn",) if missing or not g.get("stigs") else (),
                             values=(g["id"], g.get("description", ""),
                                     "; ".join(f"{name}: {', '.join(part for _, part in items)}" if grouped else name
                                               for name, grouped, items in stig_families(self.app, g.get("stigs", [])))
                                     or "(none chosen)",
                                     ", ".join(g.get("patterns", [])), members.get(g["id"], 0),
                                     f"{auto} of {total}"))
        empty_hint(self.tree, "No device groups yet. Click 'New group...': a group is devices that get the same STIG "
                              "checklists.")
        focus_first(self.tree)
        keep = [k for k in keep if self.tree.exists(k)]
        if keep:
            self.tree.selection_set(keep)
        self.refresh_devices()

    def refresh_devices(self):
        needle = self.dev_search.get().strip().upper()
        keep = set(self.dev_tree.selection())
        self.dev_tree.delete(*self.dev_tree.get_children())
        for host, ip in sorted(self.app.groups_db["known_devices"].items()):
            gid, how = assess.assign_group(host, self.app.groups_db)
            how = {"override": "moved by hand", "unassigned": "no pattern matches"}.get(how, how)
            group = gid or "(not in a group - will not be assessed)"
            if needle and needle not in f"{host} {ip} {group}".upper():
                continue
            self.dev_tree.insert("", "end", iid=host, tags=("none",) if not gid else (),
                                 values=(host, ip, group, how))
        self.dev_tree.selection_set([h for h in keep if self.dev_tree.exists(h)])
        shown, total = len(self.dev_tree.get_children()), len(self.app.groups_db["known_devices"])
        empty_hint(self.dev_tree, "No device matches the search." if total else "No devices yet. They appear here after the "
                                                                                "first import of SolarWinds output.")
        focus_first(self.dev_tree)
        self.dev_count.configure(text=f"{shown} of {total} devices shown" if needle else f"{total} devices")

    def selected(self):
        sel = self.tree.selection()
        return assess.find_group(self.app.groups_db, sel[0]) if sel else None

    def new_group(self):
        if not self.app.index:
            return messagebox.showinfo("Groups", "Import checklists on the Checklists page first.")
        dlg = GroupDialog(self.app, None)
        self.after_change()
        if dlg.saved_id and self.tree.exists(dlg.saved_id):
            self.tree.selection_set(dlg.saved_id)
            self.tree.see(dlg.saved_id)

    def edit_group(self):
        g = self.selected()
        if not g:
            return select_first(self, "a group")
        GroupDialog(self.app, g)
        self.after_change()

    def copy_group(self):
        g = self.selected()
        if not g:
            return select_first(self, "the group to copy")
        GroupDialog(self.app, g, copy_of=True)
        self.after_change()

    def delete_group(self):
        g = self.selected()
        if not g:
            return select_first(self, "the group to delete")
        n = sum(1 for h in self.app.groups_db["known_devices"] if assess.assign_group(h, self.app.groups_db)[0] == g["id"])
        if messagebox.askyesno("Delete group", f"Delete group {g['id']} for everyone? Its {n} device(s) will no longer be "
                                               "assessed, and its STIG list and hostname patterns are gone.\n\nReview "
                                               "comments come back only if a group with the same name is made again.",
                               icon="warning", default="no"):
            store.delete_group(g["id"])
            self.after_change()

    def choose_rules(self):
        g = self.selected()
        if not g:
            return messagebox.showinfo("Rule versions", "Select a group first.")
        RuleChoicesDialog(self.app, g)
        self.after_change()

    def set_override(self):
        hosts = self.dev_tree.selection()
        ids = [g["id"] for g in self.groups()]
        if not hosts:
            return select_first(self, "one or more devices in the device list")
        if not ids:
            return messagebox.showinfo("Move devices", "There are no groups yet. Click 'New group...' first.")
        gid = ask_choice(self, "Move devices", f"Put {len(hosts)} device(s) in which group?", ids)
        if gid:
            store.set_overrides(hosts, gid)
            self.after_change()

    def clear_override(self):
        if not self.dev_tree.selection():
            return select_first(self, "one or more devices in the device list")
        store.set_overrides(self.dev_tree.selection(), None)
        self.after_change()

    def add_device(self):
        hosts = AddDevicesDialog(self, [], title="Add devices the tool has not seen yet").result
        if not hosts:
            return
        store.add_known_devices({h: "" for h in hosts if h not in self.app.groups_db["known_devices"]})
        self.after_change()
        gid = ask_choice(self, "Group", f"Put the {len(hosts)} device(s) in a group now? (Cancel = leave them to "
                                        "the hostname patterns)", [g["id"] for g in self.groups()])
        if gid:
            store.set_overrides(hosts, gid)
            self.after_change()

    def forget_device(self):
        hosts = self.dev_tree.selection()
        if not hosts:
            return select_first(self, "one or more devices in the device list")
        if messagebox.askyesno("Forget devices", f"Remove {len(hosts)} device(s) from the list? They come "
                                                           "back automatically the next time they appear in an "
                                                           "import.", default="no"):
            for h in hosts:
                store.forget_device(h)
            self.after_change()

    def after_change(self):
        self.app.load_data()
        self.refresh()


class AddDevicesDialog(Window):
    """Add many devices at once: select them in the known-device list, or paste a list of hostnames.

    candidates: [(hostname, where it is now)]. result = [hostnames] (upper-case) or None.
    """

    def __init__(self, parent, candidates, title="Add devices", action="Add"):
        super().__init__(parent)
        self.title(title)
        self.transient(parent)
        self.candidates, self.action, self.result = candidates, action, None
        self.where = dict(candidates)
        f = ttk.Frame(self, padding=10)
        f.pack(fill="both", expand=True)
        f.columnconfigure(0, weight=3)
        f.columnconfigure(1, weight=2)
        f.rowconfigure(2, weight=1)
        ttk.Label(f, text="Pick from devices the tool already knows", font=SUBTITLE).grid(
            row=0, column=0, sticky="w")
        ttk.Label(f, text="...or paste hostnames", font=SUBTITLE).grid(row=0, column=1, sticky="w",
                                                                                        padx=(12, 0))
        bar = ttk.Frame(f)
        bar.grid(row=1, column=0, sticky="we", pady=4)
        ttk.Label(bar, text="Search:").pack(side="left")
        self.search = tk.StringVar()
        ttk.Entry(bar, textvariable=self.search, width=24).pack(side="left", padx=4)
        self.search.trace_add("write", lambda *a: self.refresh())
        ttk.Button(bar, text="Select all shown", command=self.select_shown).pack(side="left", padx=4)
        ttk.Label(f, foreground=MUTED, wraplength=int(400 * text_scale(self)), justify="left",
                  text="One per line, or separated by commas or spaces - e.g. a column copied from Excel or "
                       "SolarWinds. IP addresses are ignored. New hostnames are added to the device list.").grid(
            row=1, column=1, sticky="w", padx=(12, 0))
        tf, self.tree = make_tree(f, [("host", "Hostname", 240), ("now", "In group now", 220)], height=16,
                                  selectmode="extended")
        tf.grid(row=2, column=0, sticky="nsew")
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.update_count())
        ttk.Label(f, text="Ctrl-click or Shift-click to select several (keyboard: Shift + arrows).", foreground=MUTED).grid(
            row=3, column=0, sticky="w")
        self.paste = tk.Text(f, width=36, font=MONO)
        self.paste.grid(row=2, column=1, rowspan=2, sticky="nsew", padx=(12, 0))
        self.paste.bind("<KeyRelease>", lambda e: self.update_count())
        self.paste.bind("<<Paste>>", lambda e: self.after(10, self.update_count))
        b = ttk.Frame(self)
        pin_bottom(b, padx=10, pady=(0, 10))
        self.ok = ttk.Button(b, text=action, command=self.done, style="Accent.TButton")
        self.ok.pack(side="left")
        ttk.Button(b, text="Cancel", command=self.cancel).pack(side="left", padx=6)
        self.count = ttk.Label(b, text="", foreground=HEADING)
        self.count.pack(side="left", padx=10)
        self.refresh()
        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.paste.focus_set()
        show_modal(self, parent, 1100, 620)

    def cancel(self):
        if not text_get(self.paste).strip() or messagebox.askyesno(
                "Close", "Close without adding the hostnames you typed?", icon="warning", default="no", parent=self):
            self.destroy()

    def refresh(self):
        needle = self.search.get().strip().upper()
        keep = set(self.tree.selection())
        self.tree.delete(*self.tree.get_children())
        for host, where in self.candidates:
            if needle and needle not in host.upper() and needle not in where.upper():
                continue
            self.tree.insert("", "end", iid=host, values=(host, where))
        self.tree.selection_set([h for h in keep if self.tree.exists(h)])
        self.update_count()

    def select_shown(self):
        self.tree.selection_set(self.tree.get_children())

    def chosen(self):
        hosts = [h.upper() for h in self.tree.selection()]
        return hosts + [h for h in assess.parse_hostnames(text_get(self.paste)) if h not in hosts]

    def update_count(self):
        hosts = self.chosen()
        moving = sum(1 for h in hosts if self.where.get(h, "(no group)") not in ("(no group)", ""))
        new = sum(1 for h in hosts if h not in self.where)
        self.ok.configure(text=f"{self.action} {len(hosts)} device(s)")
        self.count.configure(text=(f"{moving} of them are in another group now and will move. " if moving else "")
                             + (f"{new} are new to the tool." if new else ""))

    def done(self):
        hosts = self.chosen()
        if not hosts:
            return messagebox.showinfo(self.title(), "Select devices on the left or paste hostnames on the right.",
                                       parent=self)
        self.result = hosts
        self.destroy()


class GroupDialog(Window):
    """Create or edit a group in three plain steps."""

    def __init__(self, app, group, copy_of=False):
        super().__init__(app)
        self.app = app
        self.is_new = group is None or copy_of
        self.group = copy.deepcopy(group) if group else {"id": "", "description": "", "patterns": [], "stigs": [],
                                                         "rule_choices": {}}
        if copy_of:
            self.group.update(id=group["id"] + "-COPY", _rev=0)
        self.title("New device group" if self.is_new else f"Edit group {group['id']}")
        self.transient(app)
        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.saved_id = ""
        self.added = set()      # hostnames to move into this group by hand on save
        self.removed = set()    # hostnames moved in by hand earlier, to release on save

        scroll = ScrollFrame(self)
        scroll.pack(fill="both", expand=True)
        f = ttk.Frame(scroll.inner, padding=10)
        f.pack(fill="both", expand=True)
        step = lambda n, text: ttk.Label(f, text=f"Step {n}.  {text}", font=SUBTITLE).pack(
            anchor="w", pady=(10, 2))

        step(1, "Name the group")
        row = ttk.Frame(f)
        row.pack(fill="x")
        row.columnconfigure(2, weight=1)
        ttk.Label(row, text="Group ID:").grid(row=0, column=0, sticky="w")
        self.id_var = tk.StringVar(value=self.group["id"])
        name = ttk.Entry(row, textvariable=self.id_var, width=24, state="normal" if self.is_new else "readonly")
        name.grid(row=0, column=1, sticky="w", padx=4)
        if self.is_new:
            name.focus_set()
        ttk.Label(row, text="e.g. CAMPUS-ACCESS (letters, numbers, - and _)", foreground=MUTED).grid(row=0, column=2, sticky="w")
        ttk.Label(row, text="Description:").grid(row=1, column=0, sticky="w")
        self.desc_var = tk.StringVar(value=self.group.get("description", ""))
        ttk.Entry(row, textvariable=self.desc_var, width=80).grid(row=1, column=1, columnspan=2, sticky="w", padx=4, pady=2)

        low = screen_area(self)[3] < 800 * text_scale(self)
        step(2, "Tick every STIG these devices must be assessed against (click a row to tick / untick)")
        team = app.output_format
        fit_text(ttk.Label(f, text=f"The team writes {checklist.FORMAT_LABELS[team]} files (Team settings menu). A STIG with no "
                                   "file in that format is marked ! - import that file on the Checklists page.",
                           foreground=MUTED)).pack(fill="x")
        sf, self.stig_tree = make_tree(f, [("stig", "STIG", 330), ("rel", "Release", 160),
                                           ("fmt", "Imported as", 230), ("auto", "Automated", 110)], height=3 if low else 6,
                                       tree_column=("Use", 62))
        self.stig_tree.configure(style="Marked.Treeview")
        sf.pack(fill="x")
        self.stig_tree.tag_configure("missing", foreground=WARN)
        self.stig_tree.bind("<ButtonRelease-1>", lambda e: self.toggle_stig(self.stig_tree.identify_row(e.y)))
        self.stig_tree.bind("<space>", lambda e: self.toggle_stig(self.stig_tree.focus()))
        self.chosen = set(self.group["stigs"])
        self.render_stigs()

        step(3, "Say which devices belong")
        dev = ttk.Frame(f)
        dev.pack(fill="both", expand=True)
        dev.columnconfigure(0, weight=1)
        dev.columnconfigure(1, weight=2)
        dev.rowconfigure(1, weight=1)
        ttk.Label(dev, text="Hostname patterns, one per line:").grid(row=0, column=0, sticky="w")
        fit_text(ttk.Label(dev, text="* = anything, ? = one character.\nExamples: *-ACCESS, SITE-1?-AS*", foreground=MUTED)).grid(
            row=2, column=0, rowspan=2, sticky="nwe", pady=(4, 0))
        self.patterns = tk.Text(dev, height=3 if low else 6, width=30, font=MONO)
        self.patterns.grid(row=1, column=0, sticky="nsew", padx=(0, 10))
        self.patterns.insert("1.0", "\n".join(self.group.get("patterns", [])))
        self.patterns.bind("<KeyRelease>", lambda e: self.update_preview())
        self.id_var.trace_add("write", lambda *a: self.update_preview())
        ttk.Label(dev, text="Devices that will be in this group (live preview):").grid(row=0, column=1, sticky="sw")
        pf, self.preview = make_tree(dev, [("host", "Hostname", 200), ("why", "Why", 300)], height=3 if low else 8,
                                     selectmode="extended")
        pf.grid(row=1, column=1, sticky="nsew")
        color_tags(self.preview, {"hand": "changed", "lost": "warn"})
        pb = ttk.Frame(dev)
        pb.grid(row=2, column=1, sticky="w", pady=4)
        ttk.Button(pb, text="Add devices...", command=self.add_by_hand).pack(side="left")
        ttk.Button(pb, text="Remove selected hand-added devices", command=self.remove_by_hand).pack(side="left",
                                                                                                   padx=6)
        fit_text(ttk.Label(dev, text="Patterns are best when hostnames follow a naming rule; add the rest here.",
                           foreground=MUTED)).grid(row=3, column=1, sticky="we")

        self.summary = fit_text(ttk.Label(self, text="", font=UI_FONT, foreground=HEADING))  # always in view
        pin_bottom(self.summary, padx=12, pady=(4, 6))
        b = ttk.Frame(self)
        ttk.Button(b, text="Save group", command=self.save, style="Accent.TButton").pack(side="left")
        ttk.Button(b, text="Cancel", command=self.cancel).pack(side="left", padx=6)
        pin_bottom(b, padx=10, pady=(0, 10))
        self.update_preview()
        self.opened_as = self.fingerprint()
        scroll.bind_wheel()
        show_modal(self, app, 1050, 760)

    def fingerprint(self):
        return json.dumps([self.current(), sorted(self.added), sorted(self.removed)], sort_keys=True)

    def cancel(self):
        if self.fingerprint() == self.opened_as or messagebox.askyesno(
                "Close", "Close without saving your changes to this group?", icon="warning", default="no", parent=self):
            self.destroy()

    def current(self):
        g = dict(self.group)
        g["id"] = self.id_var.get().strip().upper().replace(" ", "-")
        g["description"] = self.desc_var.get().strip()
        g["patterns"] = [p.strip() for p in text_get(self.patterns).splitlines() if p.strip()]
        g["stigs"] = [s for s in list(self.app.index) + sorted(self.chosen - set(self.app.index))
                      if s in self.chosen]
        return g

    def render_stigs(self):
        team = self.app.output_format
        self.stig_tree.delete(*self.stig_tree.get_children())
        for s in list(self.app.index) + sorted(self.chosen - set(self.app.index)):
            stig = self.app.index.get(s)
            on = s in self.chosen
            if stig:
                active = sum(1 for v in stig["order"] if assess.resolve_rule(self.group, self.app.rules_db, s, v))
                fmt = self.app.formats_text(s)
                if team not in stig["formats"]:
                    fmt += f"  - no {FORMAT_SHORT[team].split()[0]} file!"
                values = (stig["short"], stig["release"], fmt,
                          f"{active} of {len(stig['order'])}")
                tags = ("missing",) if team not in stig["formats"] else ("on",) if on else ()
            else:
                values, tags = (s, "-", "not imported any more", "-"), ("missing",)
            self.stig_tree.insert("", "end", iid=s, values=values, tags=tags,
                                  image=draw_tick(self, on, "missing" in tags))

    def toggle_stig(self, row):
        if not row:
            return
        self.chosen.symmetric_difference_update({row})
        self.render_stigs()
        self.stig_tree.focus(row)
        self.stig_tree.selection_set(row)
        self.update_preview()

    def simulated(self):
        """groups_db as it would be after saving, to preview membership."""
        g = self.current()
        db = copy.deepcopy(self.app.groups_db)
        db["groups"] = [x for x in db["groups"] if x["id"] != (self.group["id"] or g["id"])]
        db["groups"].append(g)
        db["groups"].sort(key=lambda x: x["id"])
        for h in self.removed:
            db["device_overrides"].pop(h, None)
        for h in self.added:
            db["device_overrides"][h] = g["id"]
        return g, db

    @staticmethod
    def pattern_hint(g, db):
        hosts = [h.upper() for h in db["known_devices"]]
        if not hosts:
            exact = [p for p in g["patterns"] if "*" not in p and "?" not in p]
            return f"\n'{exact[0]}' is only a device with exactly this name. For all names with it: *{exact[0]}*" if exact else ""
        for p in g["patterns"]:
            if "*" not in p and "?" not in p and not any(fnmatch.fnmatch(h, p.upper()) for h in hosts):
                near = f"{p}*" if any(h.startswith(p.upper()) for h in hosts) else \
                    f"*{p}*" if any(p.upper() in h for h in hosts) else ""
                if near:
                    return f"\n'{p}' matches no known device. Did you mean {near} ?"
        return ""

    def update_preview(self):
        g, db = self.simulated()
        self.preview.delete(*self.preview.get_children())
        n = 0
        for host in sorted(db["known_devices"]):
            gid, how = assess.assign_group(host, db)
            mine = any(fnmatch.fnmatch(host, p.upper()) for p in g["patterns"])
            if gid and gid == g["id"]:  # (a new group has no name yet; unassigned devices have none either)
                n += 1
                self.preview.insert("", "end", iid=host, tags=("hand",) if how == "override" else (),
                                    values=(host, "added by hand" if how == "override" else f"matches {how[8:]}"))
            elif mine:
                why = f"moved by hand to {gid}" if how == "override" else f"already taken by group {gid}"
                self.preview.insert("", "end", iid=host, tags=("lost",), values=(host, f"NOT included: {why}"))
        empty_hint(self.preview, "No known device fits these patterns." if g["patterns"] else "")
        cov = assess.coverage(g, self.app.rules_db, self.app.index)
        auto, total = sum(r["automated"] for r in cov), sum(r["total"] for r in cov)
        self.summary.configure(text=f"This group will have {len(g['stigs'])} STIG checklist(s), {n} known "
                                    f"device(s), and {auto} of {total} checks automated."
                                    + self.pattern_hint(g, db))

    def add_by_hand(self):
        g, db = self.simulated()
        others = [(h, assess.assign_group(h, db)[0] or "(no group)") for h in sorted(db["known_devices"])
                  if assess.assign_group(h, db)[0] != g["id"]]
        hosts = AddDevicesDialog(self, others, title=f"Add devices to {g['id'] or 'this group'}").result
        if not hosts:
            return
        new = {h: "" for h in hosts if h not in db["known_devices"]}
        if new:
            store.add_known_devices(new)
            self.app.groups_db["known_devices"].update(new)
        self.added |= set(hosts)
        self.removed -= set(hosts)
        self.update_preview()

    def remove_by_hand(self):
        sel = self.preview.selection()
        if not sel:
            return select_first(self, "the devices to remove (in the list above)")
        by_pattern = []
        for host in sel:
            if host in self.added:
                self.added.discard(host)
            elif self.app.groups_db["device_overrides"].get(host) == self.group["id"]:
                self.removed.add(host)
            else:
                by_pattern.append(host)
        self.update_preview()
        if by_pattern:
            messagebox.showinfo("Remove", f"{len(by_pattern)} selected device(s) are here because they match a "
                                          "pattern. Change the patterns, or move them to another group in the "
                                          "device list.", parent=self)

    def save(self):
        g = self.current()
        if not g["id"] or any(not (ch.isalnum() or ch in "-_") for ch in g["id"]):
            return messagebox.showerror("Group ID", "Use letters, numbers, - and _ only.", parent=self)
        if self.is_new and len(g["id"]) > 60:
            return messagebox.showerror("Group ID", "Use at most 60 characters: it becomes part of file names.", parent=self)
        if self.is_new and store.group_path(g["id"]).exists():
            return messagebox.showerror("Group ID", f"A group called {g['id']} already exists.", parent=self)
        if not g["stigs"] and not messagebox.askyesno("No STIGs", "No STIG checklists are ticked, so nothing will "
                                                                  "be assessed for this group. Save anyway?",
                                                      parent=self):
            return
        try:
            store.save_group(g, check=not self.is_new)
        except store.ConflictError as e:
            if not messagebox.askyesno("Changed by someone else",
                                       f"{e.current.get('saved_by')} saved this group at {e.current.get('saved_at')} "
                                       "while you were editing. Overwrite their changes with yours?", icon="warning",
                                       default="no", parent=self):
                return
            g["_rev"] = e.current.get("_rev", 0)
            store.save_group(g)
        if self.removed:
            def take_out(s):
                for host in self.removed:
                    if s["device_overrides"].get(host) == g["id"]:  # (not one a teammate moved elsewhere meanwhile)
                        s["device_overrides"].pop(host)
            store.update_settings(take_out)
        store.set_overrides(self.added, g["id"])
        self.saved_id = g["id"]
        self.destroy()


class SiteValuesDialog(Window):
    """Team setting: text written once and used by name in fix commands, e.g. <DOD_BANNER>, <NTP_SERVER_1>."""

    def __init__(self, app, pick=None):
        super().__init__(app)
        self.app, self.current, self.stored = app, None, ""
        self.title("Site values")
        self.transient(app)
        self.protocol("WM_DELETE_WINDOW", self.close)
        f = ttk.Frame(self, padding=10)
        f.pack(fill="both", expand=True)
        fit_text(ttk.Label(f, text="Write long or site-specific text ONCE here and use it by name in fix commands: "
                                   "<DOD_BANNER>, <NTP_SERVER_1>, <AAA_GROUP>... Hardening scripts fill these in. "
                                   "A fix that needs a value which is NOT SET is left out of the scripts until you set it. "
                                   "Leave values that differ per device, such as <INTERFACE>, unset.")).pack(fill="x")
        fit_text(ttk.Label(f, foreground=BAD,
                           text="Do NOT store passwords, keys or SNMP community strings here: everyone with access to "
                                "the shared data can read them, and they are copied into every script.")).pack(
            fill="x", pady=(4, 8))
        body = ttk.Frame(f)
        body.pack(fill="both", expand=True)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        tf, self.tree = make_tree(body, [("name", "Name", 240), ("state", "Value", 75), ("used", "Used by", 80)],
                                  height=16)
        tf.grid(row=0, column=0, sticky="ns")
        color_tags(self.tree, {"unset": "warn"})
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show())
        right = ttk.Frame(body)
        right.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        self.head = ttk.Label(right, text="", font=STRONG)
        self.head.pack(anchor="w")
        self.text = tk.Text(right, wrap="word", font=MONO, height=14)
        self.text.pack(fill="both", expand=True, pady=4)
        b = FlowFrame(right)
        b.pack(fill="x")
        b.add(ttk.Button(b, text="Save value", command=self.save, style="Accent.TButton"), padx=(0, 6))
        self.reset_btn = b.add(ttk.Button(b, text="Remove value", command=self.remove), padx=(0, 6))
        b.add(ttk.Button(b, text="New value...", command=self.new), padx=(0, 0))
        close = ttk.Frame(self)
        ttk.Button(close, text="Close", command=self.close).pack(side="left")
        pin_bottom(close, padx=10, pady=(0, 10))
        pin_bottom(b)
        self.refresh(pick=pick)
        show_modal(self, app, 1100, 640, wait=False)

    def keep_typed(self):
        """Offer to save text that was typed but not saved, before another name (or closing) replaces it. Returns False
        when it was to be saved and could not be."""
        typed = text_get(self.text).strip("\n")
        if not self.current or typed == self.stored or not messagebox.askyesno(
                "Site value", f"Save the text you typed for <{self.current}>? (No = it is thrown away.)", parent=self):
            return True
        if harden.looks_unset(typed):
            messagebox.showerror("Site value", f"'{typed.strip()}' looks like a placeholder, so it was not saved. Enter the real "
                                               f"value for <{self.current}>, or leave it unset.", parent=self)
            return False
        if self.replaces_a_teammates(typed):
            return True
        store.set_site_value(self.current, typed)
        self.app.load_data()
        return True

    def replaces_a_teammates(self, typed):
        """A teammate changed this value since it was shown here, and it is to stay."""
        now = harden.site_values(store.load_settings()).get(self.current, "").strip("\n")
        return now not in (self.stored, typed) and not messagebox.askyesno(
            "Changed by someone else", f"A teammate changed <{self.current}> while you had it open. It is now:\n\n"
            f"{now[:400] or '(not set)'}\n\nReplace it with yours?", icon="warning", default="no", parent=self)

    def close(self):
        if self.keep_typed():
            self.destroy()

    def usage(self):
        used = {}
        for r in self.app.rules_db["rules"]:
            names = {n for v in (r.get("fix") or {}).values() for n in harden.placeholders_in(v)}
            for n in names:
                used[n] = used.get(n, 0) + 1
        return used

    def refresh(self, pick=None):
        self.app.load_data()
        values, used = harden.site_values(self.app.settings), self.usage()
        names = sorted(set(values) | set(self.app.settings.get("site_values") or {}) | set(used),
                       key=lambda n: (n not in values, n))
        self.tree.delete(*self.tree.get_children())
        for n in names:
            self.tree.insert("", "end", iid=n, tags=() if n in values else ("unset",),
                             values=(f"<{n}>", "set" if n in values else "NOT SET", f"{used.get(n, 0)} fix(es)"))
        pick = pick or self.current or (names[0] if names else None)
        if pick and self.tree.exists(pick):
            self.tree.selection_set(pick)
            self.tree.see(pick)

    def show(self):
        sel = self.tree.selection()
        if not sel:
            return
        if sel[0] != self.current:
            before = self.current
            self.keep_typed()
            if before and self.tree.exists(before) and before in harden.site_values(self.app.settings):
                self.tree.item(before, tags=())
                self.tree.set(before, "state", "set")
        self.current = sel[0]
        values = harden.site_values(self.app.settings)
        self.head.configure(text=f"<{self.current}>")
        self.stored = values.get(self.current, "").strip("\n")
        text_set(self.text, values.get(self.current, ""))
        default = self.current in harden.DEFAULT_SITE_VALUES
        self.reset_btn.configure(text="Back to the built-in text" if default else "Remove value")

    def save(self):
        if self.current:
            typed = text_get(self.text).strip("\n")
            if harden.looks_unset(typed):
                return messagebox.showerror("Site value", f"'{typed.strip()}' looks like a placeholder. Enter the real value: "
                                            "until then the fixes that use it stay out of the scripts.", parent=self)
            fixes = sum(1 for r in self.app.rules_db["rules"] if harden.fix_status(r) == "reviewed" and any(
                self.current in harden.placeholders_in(v) for v in (r.get("fix") or {}).values()))
            if self.stored and typed != self.stored and fixes and not messagebox.askyesno(
                    "Site value", f"Change <{self.current}> for the whole team? {fixes} reviewed fix(es) use it and will put "
                    "the new text on devices.", default="no", parent=self):
                return
            if self.replaces_a_teammates(typed):
                return
            self.stored = typed
            store.set_site_value(self.current, self.stored)
            self.refresh()
            self.head.configure(text=f"<{self.current}>   Saved at {time.strftime('%H:%M:%S')}")

    def remove(self):
        if self.current and messagebox.askyesno("Site value", f"Remove the team's value for <{self.current}>?",
                                                icon="warning", default="no", parent=self):
            store.set_site_value(self.current, None)
            text_set(self.text, self.stored)  # nothing typed is pending any more
            gone, self.current = self.current, None
            self.refresh(pick=gone)
            if not self.tree.exists(gone) and self.tree.get_children():
                self.tree.selection_set(self.tree.get_children()[0])

    def new(self):
        name = ask_text(self, "New site value", "Name (capitals, numbers and _), e.g. SYSLOG_SERVER:")
        name = (name or "").strip().strip("<>").upper().replace(" ", "_")
        if not name:
            return
        if not re.fullmatch(r"[A-Z0-9_]+", name):
            return messagebox.showerror("New site value", "Use capitals, numbers and _ only.", parent=self)
        if not self.tree.exists(name) and name in store.load_settings()["site_values"]:  # a teammate made it meanwhile
            self.app.load_data()
            self.tree.insert("", "end", iid=name, values=(f"<{name}>", "set", ""))
        if self.tree.exists(name):  # it is there already: show it, never empty it
            self.tree.selection_set(name)
            self.tree.see(name)
            return self.text.focus_set()
        self.keep_typed()
        store.set_site_value(name, "")
        self.current, self.stored = name, ""
        text_set(self.text, "")
        self.refresh(pick=name)
        self.text.focus_set()


class PortRolesDialog(Window):
    """Team setting: the interface-description keywords that mark port roles. The built-in roles (used by the
    starter rules) can be re-worded but not removed; the team can add its own."""

    BUILT_IN = {"uplink": "Uplinks (toward distribution / core):",
                "downlink": "Downlinks (toward access switches):",
                "access": "Access / client ports (untrusted):",
                "trusted": "Trusted ports (e.g. analog gateways in a secure room - no 802.1x):"}

    def __init__(self, app):
        super().__init__(app)
        self.app = app
        self.title("Port roles")
        self.transient(app)
        self.scroll = ScrollFrame(self)
        self.scroll.pack(fill="both", expand=True)
        f = ttk.Frame(self.scroll.inner, padding=12)
        f.pack(fill="x")
        ttk.Label(f, justify="left", wraplength=int(640 * text_scale(self)), text=(
            "Rules find ports by the START of the interface description, so the port number does not matter. "
            "Label ports like 'description UPLINK - DIST-SW-01 Te2/0/14' or 'description TRUSTED - analog "
            "gateway rm 112'. Separate several keywords with commas. Upper / lower case does not matter. In a "
            "rule, use role:trusted, several roles at once (role:uplink, downlink, trusted) or role:any (any "
            "labelled port).")).pack(anchor="w", pady=(0, 10))
        self.rows_frame = ttk.Frame(f)
        self.rows_frame.pack(fill="x")
        self.vars = {}
        saved = app.settings["port_roles"]
        for role, label in self.BUILT_IN.items():
            self.add_row(role, saved.get(role, ""), label)
        for role, words in saved.items():
            if role not in self.BUILT_IN:
                self.add_row(role, words)
        add = ttk.Frame(f)
        add.pack(fill="x", pady=(10, 0))
        ttk.Label(add, text="New role name:").pack(side="left")
        self.new_name = tk.StringVar()
        entry = ttk.Entry(add, textvariable=self.new_name, width=16)
        entry.pack(side="left", padx=4)
        entry.bind("<Return>", lambda e: self.add_role())
        ttk.Button(add, text="Add role", command=self.add_role).pack(side="left")
        ttk.Label(add, text="  lower case, e.g. camera or voice", foreground=MUTED).pack(side="left")
        b = ttk.Frame(self)
        ttk.Button(b, text="Save", command=self.save, style="Accent.TButton").pack(side="left", padx=4)
        ttk.Button(b, text="Cancel", command=self.cancel).pack(side="left", padx=4)
        pin_bottom(b, padx=8, pady=(4, 12))
        self.scroll.natural_size()
        self.scroll.bind_wheel()
        self.opened_with = {k: v.get() for k, v in self.vars.items()}
        self.protocol("WM_DELETE_WINDOW", self.cancel)
        entry.focus_set()
        show_modal(self, app)

    def cancel(self):
        if {k: v.get() for k, v in self.vars.items()} == self.opened_with or messagebox.askyesno(
                "Close", "Close without saving your changes to the port roles?", icon="warning", default="no", parent=self):
            self.destroy()

    def add_row(self, role, words, label=None):
        row = ttk.Frame(self.rows_frame)
        row.pack(fill="x", pady=2)
        ttk.Label(row, text=label or f"role:{role}", width=58 if label else 20).pack(side="left")
        if not label:
            ttk.Label(row, text="(team role)", foreground=MUTED, width=36).pack(side="left")
        var = tk.StringVar(value=words)
        ttk.Entry(row, textvariable=var, width=30).pack(side="left", padx=6)
        if not label:
            ttk.Button(row, text="Remove", width=8,
                       command=lambda: (row.destroy(), self.vars.pop(role, None))).pack(side="left")
        self.vars[role] = var

    def add_role(self):
        name = self.new_name.get().strip().lower()
        if not engine.ROLE_NAME_RE.match(name) or name == "any":
            return messagebox.showerror("Port roles", "A role name is one lower-case word (letters, digits, - or _), "
                                                      "starting with a letter, and not 'any'.", parent=self)
        if name in self.vars:
            return messagebox.showerror("Port roles", f"There is already a role called {name}.", parent=self)
        self.add_row(name, name.upper())
        self.new_name.set("")

    def save(self):
        mine = {k: ", ".join(w.strip() for w in v.get().split(",") if w.strip()) for k, v in self.vars.items()
                if v.get() != self.opened_with.get(k)}

        def merged(stored):
            """Only what was changed here: a teammate may have added a role since this window opened."""
            return {**{k: v for k, v in stored.items() if k in self.vars or k not in self.opened_with}, **mine}
        roles = merged(store.load_settings()["port_roles"])
        if not all(roles.values()):
            return messagebox.showerror("Port roles", "Every role needs at least one keyword.", parent=self)
        owners = {}
        for role, words in roles.items():
            for w in words.split(", "):
                owners.setdefault(w.upper(), []).append(role)
        clash = {w: r for w, r in owners.items() if len(r) > 1}
        if clash:
            return messagebox.showerror("Port roles", "A keyword can only mark one role:\n" + "\n".join(
                f"{w}: {', '.join(r)}" for w, r in clash.items()), parent=self)
        used = self.used_roles()
        gone = sorted(r for r in used if r not in roles)
        if gone and not messagebox.askokcancel(
                "Port roles", f"Rules still use role(s) you removed: {', '.join(gone)}. Those conditions will show "
                              "a problem (and give Not Reviewed) until they are changed. Save anyway?", parent=self):
            return
        store.update_settings(lambda s: s.__setitem__("port_roles", merged(s["port_roles"])))
        self.app.reload()
        self.destroy()

    def used_roles(self):
        """Role names that saved rules refer to."""
        found = set()
        for rule in self.app.rules_db["rules"]:
            for key in ("pass_logic", "na_logic"):
                for cond in (rule.get(key) or {}).get("conditions", []):
                    for text in engine.filter_lines(cond.get("only")) + engine.filter_lines(cond.get("exclude")) \
                            + [cond.get("text", "")]:
                        if engine.is_role(text):
                            found |= {n.strip().lower() for n in text.strip()[5:].split(",") if n.strip()}
        return found - {"any"}


class RuleChoicesDialog(Window):
    def __init__(self, app, group):
        super().__init__(app)
        self.app, self.group_id = app, group["id"]
        self.title(f"Rule versions for {group['id']}")
        self.transient(app)
        help_label(self, "Usually not needed. For exceptions only: double-click a check to pick the rule version "
                         "this group uses.",
                   more="A version made for some device groups (Rules page, More... > Different version for some groups) is "
                        "used by them automatically; that is what 'Automatic' means. 'Manual' means no automated "
                        "check.")
        self.only_multi = tk.BooleanVar(value=True)
        ttk.Checkbutton(self, text="Only show checks with more than one active version", variable=self.only_multi,
                        command=self.refresh).pack(anchor="w", padx=6)
        frame, self.tree = make_tree(self, [("stig", "STIG", 200), ("vuln", "Vuln ID", 80), ("title", "Title", 420),
                                            ("choice", "Group uses", 260)], height=20)
        frame.pack(fill="both", expand=True, padx=6, pady=6)
        self.tree.bind("<Double-1>", lambda e: self.choose())
        self.empty = ttk.Label(self, text="", foreground=MUTED)
        self.empty.pack()
        pin_bottom(self.empty, fill="none")
        close = ttk.Button(self, text="Close", command=self.destroy)
        close.pack()
        pin_bottom(close, fill="none", pady=6)
        self.refresh()
        show_modal(self, app, 1100, 650)

    def group(self):
        return store.load_json(store.group_path(self.group_id), None) or {"stigs": [], "rule_choices": {}}

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        group = self.group()
        choices = group.get("rule_choices") or {}
        shown = 0
        for stig_id, control, rule in assess.group_plan(group, self.app.rules_db, self.app.index):
            active = [r for r in assess.rules_for_control(self.app.rules_db, stig_id, control["vuln_id"])
                      if r.get("state") == "active"]
            if self.only_multi.get() and len(active) < 2:
                continue
            key = assess.key_of(stig_id, control["vuln_id"])
            raw = choices.get(key)
            if raw == "manual":
                label_ = "Manual (no automated check)"
            elif rule:
                label_ = f"{rule['id']} {rule.get('name', '')}" + ("  (this group's choice)" if raw else
                                                                   "  (automatic)")
            else:
                label_ = "- no active rule -"
            self.tree.insert("", "end", iid=key, values=(self.app.short(stig_id), control["vuln_id"],
                                                         control["title"], label_))
            shown += 1
        self.empty.configure(text="" if shown else "Nothing to choose: no check in this group has more than one "
                                                   "active rule version.")

    def choose(self):
        sel = self.tree.selection()
        if not sel:
            return select_first(self, "a check in the list")
        stig_id, vuln_id = sel[0].split("|", 1)
        active = [r for r in assess.rules_for_control(self.app.rules_db, stig_id, vuln_id)
                  if r.get("state") == "active"]
        options = ["Automatic (follows each version's 'Used by')"] +             [f"{r['id']} {r.get('name', '')}  - {assess.used_by_text(r)}" for r in active] +             ["Manual (no automated check)"]
        pick = ask_choice(self, "Rule version", f"Which version should {self.group_id} use for {vuln_id}?", options)
        if not pick:
            return

        def change(g):
            choices = g.setdefault("rule_choices", {})
            if pick.startswith("Automatic"):
                choices.pop(sel[0], None)
            elif pick.startswith("Manual"):
                choices[sel[0]] = "manual"
            else:
                choices[sel[0]] = pick.split()[0]
        store.modify_group(self.group_id, change)
        self.refresh()


# ---------------------------------------------------------------- fix commands (reviewed apart from the rule check)

FIX_ROW = {"unreviewed": "empty", "stale": "warn", "reviewed": "good", "none": "none"}


def rule_logic_text(rule):
    """The rule's commands and numbered conditions, as the fix reviewer needs to see them."""
    lines = ["Show commands: " + (", ".join(rule.get("commands") or []) or "(none)"), ""]
    logic = rule.get("pass_logic") or {}
    lines.append(f"NOT A FINDING when {logic.get('mode', 'ALL')} of these are true:")
    lines += [f"  condition {i}: {engine.describe(c)}" for i, c in enumerate(logic.get("conditions", []), 1)]
    na = rule.get("na_logic") or {}
    if rule.get("na_enabled") and na.get("conditions"):
        lines += ["", f"NOT APPLICABLE when {na.get('mode', 'ALL')} of these are true (checked first):"]
        lines += [f"  - {engine.describe(c)}" for c in na["conditions"]]
    return "\n".join(lines)


class FixTab(ttk.Frame):
    SHOW = ["Needs review", "Reviewed", "All with fix commands", "No fix commands yet"]

    def __init__(self, nb, app):
        super().__init__(nb)
        self.app, self.loaded = app, None
        help_label(self, "Review the commands that hardening scripts put on devices. Only fixes marked reviewed "
                         "are used.",
                   more="A rule's tests prove that its check works, not that its fix is right, so fixes are "
                        "reviewed here, separately. If someone later changes a rule's commands or conditions, its"
                        " fix comes back here as 'Rule changed - re-check'.")
        filt = FlowFrame(self)
        filt.pack(fill="x", padx=6)
        self.stig_var = tk.StringVar(value="All")
        self.stig_box = labeled(filt, "STIG:", lambda p: ttk.Combobox(p, textvariable=self.stig_var,
                                                                      state="readonly", width=32))
        self.show_var = tk.StringVar(value=self.SHOW[0])
        labeled(filt, "Show:", lambda p: ttk.Combobox(p, textvariable=self.show_var, values=self.SHOW,
                                                      state="readonly", width=22))
        self.search_var = tk.StringVar()
        labeled(filt, "Search:", lambda p: ttk.Entry(p, textvariable=self.search_var, width=24))
        for var in (self.stig_var, self.show_var):
            var.trace_add("write", lambda *a: self.refresh())
        search_later(self, self.search_var, self.refresh)
        self.used_only = tk.BooleanVar(value=store.load_my_view().get("fixes_used_only", True))
        filt.add(ttk.Checkbutton(filt, text="Hide STIGs that no device group uses", variable=self.used_only,
                                 command=lambda: (store.save_my_view({"fixes_used_only": self.used_only.get()}),
                                                  self.refresh())))
        self.progress = fit_text(ttk.Label(self, text="", foreground=INK))
        self.progress.pack(fill="x", padx=8, pady=(4, 0))

        paned = ttk.PanedWindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=6, pady=6)
        left, self.tree = make_tree(paned, [("status", "Fix", 170), ("state", "Rule state", 70),
                                            ("rule", "Rule", 75), ("title", "Title", 200)], height=24,
                                    tree_column=("STIG / Vuln ID", 220))
        color_tags(self.tree, FIX_ROW)
        self.tree.tag_configure("family", background=GROUP_BG, font=STRONG)
        self.tree.tag_configure("stig", background=SUBGROUP_BG, font=STRONG)
        paned.add(left, weight=3)
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_rule())

        right = ttk.Frame(paned)
        paned.add(right, weight=4)
        PaneKeeper(paned, [0.43])
        self.head = fit_text(ttk.Label(right, text="", font=STRONG))
        self.head.pack(fill="x")
        # On a small screen the text boxes give way, the read-only ones first; the buttons always stay in view.
        scroll = ScrollFrame(right)
        scroll.pack(fill="both", expand=True, pady=(6, 0))
        boxes = ttk.Frame(scroll.inner)
        boxes.pack(fill="both", expand=True)
        boxes.columnconfigure((0, 1), weight=1, uniform="fix")
        for row, weight in ((1, 3), (3, 4), (5, 4)):  # the commands first: what is approved must be in view
            boxes.rowconfigure(row, weight=weight)
        fit_text(ttk.Label(boxes, text="What the rule checks ('{each failing section of condition N}' refers to these "
                                       "numbers):")).grid(row=2, pady=(6, 0), column=0, columnspan=2, sticky="we")
        self.logic = ScrolledText(boxes, height=3, wrap="word", font=UI_FONT)
        self.logic.grid(row=3, column=0, columnspan=2, sticky="nsew")
        ttk.Label(boxes, text="STIG fix text (for reference):").grid(row=4, column=0, columnspan=2, sticky="w",
                                                                     pady=(6, 0))
        self.stig_fix = ScrolledText(boxes, height=2, wrap="word", font=UI_FONT)
        self.stig_fix.grid(row=5, column=0, columnspan=2, sticky="nsew")
        fit_text(ttk.Label(boxes, text="LOW-IMPACT fix (banners, logging, archive...):")).grid(
            row=0, column=0, sticky="we")
        fit_text(ttk.Label(boxes, text="IMPACTFUL fix (AAA, SSH, vty, ports, STP, SNMP...):")).grid(
            row=0, column=1, sticky="we")
        self.fix_low = config_wrap(tk.Text(boxes, height=4, width=30, font=MONO))
        self.fix_low.grid(row=1, column=0, sticky="nsew", padx=(0, 4))
        self.fix_high = config_wrap(tk.Text(boxes, height=4, width=30, font=MONO))
        self.fix_high.grid(row=1, column=1, sticky="nsew")
        for box in (self.fix_low, self.fix_high):
            box.tag_configure("value_set", background=GOOD_BG, foreground=GOOD)
            box.tag_configure("value_unset", background=WARN_BG, foreground=WARN, underline=True)
            box.tag_raise("sel")
            box.bind("<KeyRelease>", lambda e, w=box: self.mark_values(w), add="+")
        hint = ttk.Frame(right)
        hint.pack(side="bottom", fill="x", pady=(2, 0), before=scroll)
        self.after_idle(scroll.bind_wheel)
        help_label(hint, "<NAME> = a site value. Underlined: not set yet.",
                   "Site values are kept in Team settings > Site values (e.g. <DOD_BANNER>). A fix with one that is not set "
                   "is left out of the scripts. A line '{each failing section}' followed by indented commands "
                   "repeats them under every interface / section that failed on the device; '{each failing "
                   "section of condition 2}' only under the ones that failed condition 2. Lines starting with ! "
                   "are comments.", padx=0)
        b = FlowFrame(right)
        b.pack(side="bottom", fill="x", pady=6, before=hint)
        self.review_btn = ttk.Button(b, text="Save and mark reviewed", command=lambda: self.save(reviewed=True), style="Accent.TButton")
        b.add(self.review_btn, padx=(0, 6))
        plain = ttk.Button(b, text="Save without review", command=lambda: self.save(reviewed=False))
        b.add(plain, padx=(0, 0))
        self.save_btns = (self.review_btn, plain)
        self.review_label = fit_text(ttk.Label(right, text="", foreground=MUTED))
        self.review_label.pack(side="bottom", fill="x", before=hint)
        self.stig_map = {}
        for box in (self.fix_low, self.fix_high):
            for key in ("<Control-s>", "<Control-S>"):
                box.bind(key, lambda e: (self.save(reviewed=False), "break")[-1])

    def rows(self):
        """[(rule, stig_id, control or None, status)] for every rule that is not retired."""
        out = []
        for r in self.app.rules_db["rules"]:
            if r.get("state") == "retired":
                continue
            control = self.app.index.get(r["stig_id"], {}).get("controls", {}).get(r["vuln_id"])
            out.append((r, r["stig_id"], control, harden.fix_status(r)))
        order = {sid: i for i, sid in enumerate(self.app.index)}
        out.sort(key=lambda x: (order.get(x[1], 99), x[0]["vuln_id"], x[0]["id"]))
        return out

    def refresh(self):
        self.stig_map = {self.app.stig_label(sid): sid for sid in self.app.index}
        self.stig_box["values"] = ["All"] + list(self.stig_map)
        if self.stig_var.get() not in self.stig_box["values"]:
            self.stig_var.set("All")
        want_stig = self.stig_map.get(self.stig_var.get())
        show, needle = self.show_var.get(), self.search_var.get().lower().strip()
        used = {sid for g in self.app.groups_db.get("groups", []) for sid in g.get("stigs", [])}
        limit = self.used_only.get() and bool(used)
        keep = self.tree.selection()
        opened = {i for top in self.tree.get_children() for i in [top, *self.tree.get_children(top)]
                  if self.tree.item(i, "open")}
        first_fill = not self.tree.get_children()
        self.tree.delete(*self.tree.get_children())
        counts, hidden, by_stig = {}, 0, {}
        for r, sid, c, status in self.rows():
            if want_stig and sid != want_stig:
                continue
            if limit and not any(t["stig_id"] in used for t in store.rule_targets(r)):
                hidden += status != "none"
                continue
            counts[status] = counts.get(status, 0) + 1
            if show == "Needs review" and status not in ("unreviewed", "stale"):
                continue
            if show == "Reviewed" and status != "reviewed":
                continue
            if show == "All with fix commands" and status == "none":
                continue
            if show.startswith("No fix") and status != "none":
                continue
            title = c["title"] if c else "(STIG not imported)"
            if needle and needle not in f"{r['vuln_id']} {r['id']} {c['rule_ver'] if c else ''} {title}".lower():
                continue
            by_stig.setdefault(sid, []).append((r, c, status, title))
        for family, grouped, items in stig_families(self.app, by_stig):
            fam_iid = f"F::{family}"
            if grouped:
                self.tree.insert("", "end", iid=fam_iid, text=family, tags=("family",),
                                 open=first_fill or bool(needle) or fam_iid in opened)
            for sid, part in items:
                stig_iid = f"S::{sid}"
                rows = by_stig[sid]
                done = sum(1 for _, _, st, _ in rows if st == "reviewed")
                release = self.app.index.get(sid, {}).get("release", "")
                self.tree.insert(fam_iid if grouped else "", "end", iid=stig_iid, tags=("stig",),
                                 text=part or self.app.short(sid),
                                 open=bool(needle) or stig_iid in opened,
                                 values=(f"{len(rows)} shown, {done} done", "", "", release.split(" ")[0]))
                for r, c, status, title in rows:
                    self.tree.insert(stig_iid, "end", iid=r["id"], text=r["vuln_id"], tags=(status,),
                                     values=(harden.FIX_STATUS[status], r.get("state", "draft"), r["id"], title))
        empty_hint(self.tree, "No fix commands match this filter." if self.app.rules_db["rules"] else
                   "Nothing here yet. Fix commands belong to rules: make rules on the Rules page first.")
        focus_first(self.tree)
        with_fix = sum(n for k, n in counts.items() if k != "none")
        self.progress.configure(
            text=f"{counts.get('reviewed', 0)} of {with_fix} fixes reviewed"
                 + (f", {counts['stale']} need a re-check" if counts.get("stale") else "")
                 + (f"  ({hidden} more for STIGs no device group uses - untick to see them)" if hidden else ""))
        keep = [k for k in keep if self.tree.exists(k)]
        if keep:
            self.tree.selection_set(keep)
            self.tree.see(keep[0])
        else:
            self.show_rule()

    def current(self):
        sel = self.tree.selection()
        return self.app.rule_by_id(sel[0]) if sel and not sel[0].startswith(("F::", "S::")) else None

    def mark_values(self, box):
        """Colour each <NAME>: green when the team has set that site value, yellow when not."""
        known = harden.site_values(self.app.settings)
        for tag in ("value_set", "value_unset"):
            box.tag_remove(tag, "1.0", "end")
        for m in harden.PLACEHOLDER_RE.finditer(text_get(box)):
            start, end = f"1.0+{m.start()}c", f"1.0+{m.end()}c"
            box.tag_add("value_set" if m.group(0)[1:-1] in known else "value_unset", start, end)

    def boxes(self):
        return {"low": text_get(self.fix_low).rstrip(), "high": text_get(self.fix_high).rstrip()}

    def dirty(self):
        return self.loaded is not None and self.boxes() != self.loaded[1]

    def rules_under(self, row):
        kids = self.tree.get_children(row)
        return [i for k in kids for i in self.rules_under(k)] if kids else [row]

    def show_rule(self):
        r = self.current()
        if r and self.loaded and r["id"] == self.loaded[0] and self.dirty():
            return  # same rule re-selected after a refresh: keep the unsaved edits on screen
        if self.loaded and (not r or r["id"] != self.loaded[0]) and self.dirty():
            if messagebox.askyesno("Unsaved fix commands", f"Save your changes to the fix commands of "
                                                           f"{self.loaded[0]} first (not marked reviewed)?\n\nNo = your "
                                                           "typing is thrown away."):
                self.store_fix(self.loaded[0], False)
                self.app.load_data()
                r = self.current() and self.app.rule_by_id(self.current()["id"])
        if not r:
            self.loaded = None
            self.head.configure(text="Select a rule on the left.")
            for w in (self.logic, self.stig_fix):
                text_set(w, "", readonly=True)
            for w in (self.fix_low, self.fix_high):
                text_set(w, "", readonly=True)
            self.review_label.configure(text="")
            for b in self.save_btns:
                b.state(["disabled"])
            return
        for b in self.save_btns:
            b.state(["!disabled"])
        c = self.app.index.get(r["stig_id"], {}).get("controls", {}).get(r["vuln_id"])
        shared = [f"{self.app.short(t['stig_id'])} {t['vuln_id']}" for t in store.rule_targets(r)[1:]]
        self.head.configure(text=f"{self.app.short(r['stig_id'])} {r['vuln_id']}  {r['id']} '{r.get('name', '')}' "
                                 f"({r.get('state', 'draft')})\n{c['title'] if c else ''}"
                                 + (f"\nShared rule - this fix is also used for {', '.join(shared)}" if shared else ""))
        text_set(self.logic, rule_logic_text(r), readonly=True)
        text_set(self.stig_fix, c["fix"] if c else "", readonly=True)
        fix = r.get("fix") or {}
        text_set(self.fix_low, fix.get("low", ""))
        text_set(self.fix_high, fix.get("high", ""))
        for box in (self.fix_low, self.fix_high):
            self.mark_values(box)
        self.loaded = (r["id"], self.boxes())
        self.seen = harden.fix_hash(r)
        status, review = harden.fix_status(r), r.get("fix_review") or {}
        who = f"{review.get('by', 'someone')} on {(review.get('at') or '')[:10]}"
        self.review_label.configure(text={
            "none": "No fix commands. Type them above, then save.",
            "unreviewed": "Not reviewed yet - these fix commands are left out of hardening scripts.",
            "stale": f"Reviewed by {who}, but the rule's commands, conditions or this fix changed since. Check the "
                     "condition numbers still match, then mark reviewed again.",
            "reviewed": f"Reviewed by {who}."}[status])

    def store_fix(self, rule_id, reviewed):
        fix = self.boxes()

        def to_clipboard():
            self.clipboard_clear()
            self.clipboard_append(f"! LOW-IMPACT\n{fix['low']}\n! IMPACTFUL\n{fix['high']}")
        try:
            if harden.save_fix(rule_id, fix, reviewed, seen=self.seen) is None:
                to_clipboard()
                messagebox.showwarning("Rule deleted", f"{rule_id} was deleted by a teammate, so nothing was saved. The "
                                       "commands you typed are on the clipboard.")
                return False
        except harden.FixChanged:
            to_clipboard()
            messagebox.showwarning("Changed by someone else", f"A teammate changed {rule_id} (its conditions or its fix "
                                   "commands) while you had it open. Nothing was saved. Their version is shown now; the "
                                   "commands you typed are on the clipboard.")
            return False
        return True

    def save(self, reviewed):
        r = self.current()
        if not r:
            return select_first(self, "a rule in the list on the left")
        fix = self.boxes()
        if reviewed and not (fix["low"].strip() or fix["high"].strip()):
            return messagebox.showinfo("Fix commands", "There are no fix commands to review.")
        if reviewed and not messagebox.askyesno(
                "Mark reviewed", "Allow these commands to be put on switches?\n\nOnce reviewed, the "
                f"{sum(1 for v in fix.values() for l in v.splitlines() if l.strip() and l.strip()[0] not in '!{')} command "
                f"line(s) of {r['id']} go into the hardening scripts of every group that uses this rule. Only say Yes if you "
                "read each line, it is right for this platform, IMPACTFUL commands are in the impactful box, and every "
                "'{each failing section of condition N}' points at the right condition.\n\nTo undo: 'Save without review'.",
                icon="warning", default="no"):
            return
        had = r.get("fix") or {}
        if any((v or "").strip() for v in had.values()) and not any(v.strip() for v in fix.values()) and \
                not messagebox.askyesno("Fix commands", f"Delete the fix commands of {r['id']}? It will no longer be in any "
                                        "hardening script.", icon="warning", default="no"):
            return
        problems = harden.fix_problems(r, fix)
        if reviewed and problems:
            return messagebox.showerror("Fix commands", "These cannot be marked reviewed yet:\n\n- "
                                        + "\n- ".join(problems))
        done = self.store_fix(r["id"], reviewed)
        self.loaded = None
        order = [i for top in self.tree.get_children() for i in self.rules_under(top)]
        at = order.index(r["id"]) if r["id"] in order else 0
        self.app.load_data()
        self.refresh()
        # it left the list (it is reviewed now): on to the next one
        go = next((i for i in [r["id"], *order[at + 1:], *order[:at][::-1]] if self.tree.exists(i)), None)
        if go:
            self.tree.selection_set(go)
            self.tree.focus(go)
            self.tree.see(go)
        self.show_rule()
        saved = f"Saved {r['id']} at {time.strftime('%H:%M')}."
        if done:  # after the selection above has been shown, which writes this line too
            self.after_idle(lambda: self.review_label.configure(
                text=f"{saved} {self.review_label.cget('text') if go else ''}".strip()))


# ---------------------------------------------------------------- run an assessment

# 'The Cisco switch must be configured to ' starts nearly every title: the list shows what comes after it
SAME_START = re.compile(r"^The Cisco .{0,40}?must (?:be configured to )?(\w)")


def saved_wrote():
    """What this PC remembers of the packages it wrote: [[run, group, state of the results, finished?]]."""
    wrote = store.load_my_view().get("wrote")
    return [w for w in wrote if isinstance(w, list) and len(w) == 4] if isinstance(wrote, list) else []


class AssessTab(ttk.Frame):
    DEVICE_SHOW = ["All devices", "Not in a group yet", "Collection failed or invalid"]
    FILTERS = ["Everything", "Needs your decision", "Typed but not applied", "Open", "Open (expected)",
               "Not Reviewed",
               "Not Applicable", "Not a Finding", "Not automated (no rule)", "Changed by reviewer"]
    CHIPS = {"Needs your decision": "now", "Open": "bad", "Open (expected)": "expected", "Not Reviewed": "warn",
             "Not a Finding": "good", "Not Applicable": "none", "Not automated (no rule)": "empty"}
    CHIP_NAMES = {"Needs your decision": "To decide", "Not automated (no rule)": "No rule"}  # short: more of them fit

    def __init__(self, nb, app):
        super().__init__(nb)
        self.app = app
        self.vars, self.last_script = {}, ""
        self.pending, self.shown = {}, None  # (group, check) -> (final, comment) changed but not applied yet
        self.tokens = {}  # (group, check) -> which saved decision the reviewer is looking at
        self.loaded = None  # (final, comment, recommended) of the result on screen, as it was put there
        self.several, self.many = {}, None  # {selection: (final, comment)} typed for several results, not applied
        # On a short screen steps 1-2 and the device list make way for the review once a run is loaded.
        self.slim = ttk.Frame(self)
        self.slim_label = ttk.Label(self.slim, text="", foreground=INK)
        self.open_setup, self.open_devices, self.compact = tk.BooleanVar(), tk.BooleanVar(), None
        self.devices_btn = ttk.Checkbutton(self.slim, variable=self.open_devices, style="TButton",
                                           command=lambda: self.open_one(self.open_setup))
        self.devices_btn.pack(side="right", padx=(4, 0))
        self.setup_btn = ttk.Checkbutton(self.slim, variable=self.open_setup, style="TButton",
                                         command=lambda: self.open_one(self.open_devices))
        self.setup_btn.pack(side="right")
        fit_text(self.slim_label, least=120 * text_scale(self)).pack(side="left", fill="x", expand=True)
        self.step1 = step1 = ttk.LabelFrame(self, text=" 1. Collect ")
        step1.pack(fill="x", padx=6, pady=(6, 0))
        fit_text(ttk.Label(step1, foreground=MUTED, text="Choose the groups, copy the script, paste it into "
                                                          "SolarWinds 'Execute Command Script' and save the output as "
                                                          "a text file.")).pack(fill="x", padx=6)
        row = FlowFrame(step1)
        row.pack(fill="x", padx=6, pady=4)
        self.group_frame = row.add(ttk.Frame(row), padx=(0, 12))
        self.collect_btn = ttk.Button(row, text="Copy collection script", command=self.collect, style="Accent.TButton")
        row.add(self.collect_btn, padx=(0, 0))
        self.collect_label = fit_text(ttk.Label(step1, text="", foreground=HEADING))  # shown under the row, once copied

        self.step2 = step2 = ttk.LabelFrame(self, text=" 2. Import the SolarWinds output ")
        step2.pack(fill="x", padx=6, pady=(6, 0))
        top = ttk.Frame(step2)
        top.pack(fill="x", padx=6, pady=4)
        self.import_btn = ttk.Button(top, text="Import SolarWinds output...", command=self.do_import,
                                     style="Accent.TButton")
        self.import_btn.pack(side="left")
        self.run_label = ttk.Label(top, text="", foreground=INK)
        fit_text(self.run_label).pack(side="left", fill="x", expand=True, padx=10)
        self.stale_bar = notice_bar(self, "warn")
        self.stale_label = fit_text(tk.Label(self.stale_bar, text="", bg=WARN_BG, fg=INK, anchor="w"))
        ttk.Button(self.stale_bar, text="Re-run now", style="Accent.TButton",
                   command=self.reevaluate).pack(side="right", padx=6, pady=4)
        self.stale_label.pack(side="left", fill="x", expand=True, padx=8, pady=4)

        paned = ttk.PanedWindow(self, orient="vertical")
        paned.pack(fill="both", expand=True, padx=6, pady=6)
        self.run_paned, self._roomy = paned, None
        self.dev_pane = dev = ttk.LabelFrame(paned, text=" Devices in this run - check each one is in the right group ")
        # Never smaller than the filter bar, the buttons and 5 device rows, whatever the screen's scaling
        self.run_keeper = PaneKeeper(paned, [0.3], first_min=dev.winfo_reqheight, cap=0.4)
        paned.add(dev, weight=0)  # a few rows (drag the divider for more); the review list gets the room
        fb = FlowFrame(dev)
        fb.pack(fill="x", pady=(2, 2))
        self.dev_search = tk.StringVar()
        labeled(fb, "Find:", lambda p: ttk.Entry(p, textvariable=self.dev_search, width=20))
        self.dev_show = tk.StringVar(value=self.DEVICE_SHOW[0])
        self.dev_show_box = labeled(fb, "Show:", lambda p: ttk.Combobox(p, textvariable=self.dev_show, state="readonly", width=26,
                                                                        values=self.DEVICE_SHOW))
        for var in (self.dev_search, self.dev_show):
            var.trace_add("write", lambda *a: self.refresh_devices())
        fb.add(ttk.Button(fb, text="Select all shown",
                          command=lambda: self.dev_tree.selection_set(self.dev_tree.get_children())))
        self.dev_summary = fb.add(ttk.Label(fb, text="", foreground=INK), padx=(10, 0))
        db = ttk.Frame(dev)
        db.pack(side="bottom", fill="x", pady=2)
        self.change_btn = ttk.Button(db, text="Change group of selected devices...", command=self.change_group)
        self.change_btn.pack(side="left")
        self.warn_label = ttk.Button(db, text="", command=self.show_warnings)
        df, self.dev_tree = make_tree(dev, [("host", "Device", 220), ("ip", "IP", 110), ("group", "Group", 210),
                                            ("how", "Assigned by", 200), ("state", "Collection", 260),
                                            ("cmds", "Commands", 100)], height=5, selectmode="extended")
        df.pack(fill="both", expand=True)
        color_tags(self.dev_tree, {"bad": "bad", "nogroup": "warn", "ok": "good"})
        self.dev_tree.bind("<<TreeviewSelect>>", lambda e: self.show_dev_selection())
        self.dev_tree.bind("<Double-1>", lambda e: self.results_of(self.dev_tree.identify_row(e.y)))
        self.dev_tree.bind("<Return>", lambda e: self.results_of(self.dev_tree.focus()))
        right_click_menu(self.dev_tree, [("Show what is Open or Not Reviewed on this device", lambda: self.results_of(
                                             next(iter(self.dev_tree.selection()), ""))), ("Change group of selected devices...", self.change_group),
                                         ("Copy the names of the selected devices", self.copy_devices)])
        self.dev_tree.bind("<Control-c>", lambda e: self.copy_devices())

        self.rev_pane = rev = ttk.LabelFrame(paned, text="3. Review - the tool suggests a result, you decide")
        paned.add(rev, weight=3)
        bar = ttk.Frame(rev)
        bar.pack(fill="x")
        self.group_label = ttk.Label(bar, text="Group:")
        self.group_label.grid(row=0, column=0)
        self.group_var = tk.StringVar()
        self.group_box = ttk.Combobox(bar, textvariable=self.group_var, state="readonly", width=18)
        self.group_box.grid(row=0, column=1, sticky="we", padx=4)
        self.group_box.bind("<<ComboboxSelected>>", lambda e: self.show_results())
        ttk.Label(bar, text="Show:").grid(row=0, column=2, padx=(10, 0))
        self.filter_var = tk.StringVar(value=self.FILTERS[1])  # what needs a decision first
        fb = ttk.Combobox(bar, textvariable=self.filter_var, values=self.FILTERS, state="readonly", width=20)
        fb.grid(row=0, column=3, sticky="we", padx=4)
        fb.bind("<<ComboboxSelected>>", lambda e: self.show_results())
        ttk.Label(bar, text="Find:").grid(row=0, column=4, padx=(10, 0))
        self.res_search = tk.StringVar()
        self.res_find = ttk.Entry(bar, textvariable=self.res_search, width=14)
        self.res_find.tip = ("A Vuln ID, a word of the title or of a comment - or a device name: lists what is Open or Not Reviewed on that "
                             "device. Ctrl+F goes here, Escape clears it.")
        self.res_find.grid(row=0, column=5, sticky="we", padx=4)
        search_later(self.res_find, self.res_search, lambda: self.show_results())
        self.res_find.bind("<Escape>", lambda e: self.res_search.set(""))
        self.res_find.bind("<Return>", lambda e: (self.show_results(), self.res_tree.focus_set()))
        self.chips = FlowFrame(bar)  # how many there are of each result; a click lists them
        self.chips.one_row = True  # (the Show box has all of them)
        self.chips.grid(row=0, column=6, sticky="we", padx=(10, 0))
        bar.columnconfigure(6, weight=1000)  # in a narrow window the chips go first, then the boxes get narrower
        for column in (1, 3, 5):
            bar.columnconfigure(column, weight=1, minsize=int(60 * text_scale(self)))
        self.chip = {}
        for text, kind in self.CHIPS.items():
            b = ttk.Radiobutton(self.chips, value=text, variable=self.filter_var, style="Chip.Toolbutton", compound="left",
                                image=draw_marker(self, kind), command=self.show_results)
            b.tip = f"List only: {text}. The Show box has more choices."
            self.chip[text] = self.chips.add(b)
        self.chips.show([])
        self.manual_note = fit_text(tk.Label(rev, text="", bg=INFO_BG, fg=INK, anchor="w", padx=8, pady=3, highlightthickness=1,
                                             highlightbackground=BORDER),
                                    pad=28)
        self.failed_bar = tk.Frame(rev, bg=BAD_BG, highlightthickness=1, highlightbackground=BORDER)
        ttk.Button(self.failed_bar, text="Import again...", command=self.do_import).pack(side="right", padx=6, pady=3)
        self.failed_note = fit_text(tk.Label(self.failed_bar, text="", bg=BAD_BG, fg=INK, anchor="w", padx=8, pady=3))
        self.failed_note.pack(side="left", fill="x", expand=True)

        self.review_split = inner = ttk.PanedWindow(rev, orient="horizontal")
        inner.pack(fill="both", expand=True, pady=4)
        rf, self.res_tree = make_tree(inner, [("fam", "STIG", 60), ("vuln", "Vuln ID", 85), ("sev", "Severity", 70),
                                              ("final", "Result", 112), ("dec", "Your decision", 112),
                                              ("devs", "Devices", 190), ("title", "Title", 330)],
                                      height=14, selectmode="extended")
        self.res_tree.spare = "devs"
        color_tags(self.res_tree, STATUS_ROW)
        inner.add(rf, weight=3)
        self.res_tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
        self.res_tree.bind("<Double-1>", lambda e: self.open_rule(self.res_tree.identify_row(e.y)))
        self.res_tree.bind("<Return>", lambda e: self.comment.focus_set())
        self.next_btn = ttk.Button(self.res_tree, style="Accent.TButton")
        side = ttk.Frame(inner)
        inner.add(side, weight=2)
        PaneKeeper(inner, [0.6])
        act = ttk.Frame(side)  # packed first at the bottom: a short window shrinks the details, never these
        act.pack(side="bottom", fill="x", pady=4)
        self.detail = ScrolledText(side, height=14, wrap="word", font=UI_FONT, padx=6, pady=3)
        self.detail.pack(fill="both", expand=True)
        detail_styles(self.detail)
        ttk.Label(act, text="Final result:").grid(row=0, column=0, sticky="w")
        self.final_var = tk.StringVar()
        self.final_box = ttk.Combobox(act, textvariable=self.final_var, state="readonly", width=30)
        self.final_box.grid(row=0, column=1, sticky="w")
        ttk.Label(act, text="Reviewer comment:").grid(row=1, column=0, sticky="nw", padx=(0, 6), pady=(6, 0))
        self.comment = tk.Text(act, height=3, width=30, wrap="word", font=UI_FONT)
        self.comment.grid(row=1, column=1, sticky="we", pady=(4, 0))
        self.unapplied = fit_text(ttk.Label(act, text="", foreground=BAD))  # what to do, or that it is not applied
        self.unapplied.grid(row=3, column=0, columnspan=2, sticky="we")
        self.unapplied.grid_remove()
        ab = FlowFrame(act)
        ab.grid(row=2, column=0, columnspan=2, sticky="we", pady=4)
        act.columnconfigure(1, weight=1)
        ab.add(ttk.Button(ab, text="Apply (Ctrl+Enter)", style="Accent.TButton", command=lambda: self.too_soon() or self.apply()), padx=(0, 4))
        for w in (self.comment, self.res_tree):
            w.bind("<Control-Return>", lambda e: (self.too_soon() or self.apply(), "break")[-1])
            w.bind("<Alt-Down>", lambda e: self.step(1))
            w.bind("<Alt-Up>", lambda e: self.step(-1))
            w.bind("<Alt-l>", lambda e: (self.repeat_comment(), "break")[-1])
            w.bind("<Control-f>", lambda e: (self.res_find.focus_set(), self.res_find.selection_range(0, "end"), "break")[-1])
        self.final_box.bind("<<ComboboxSelected>>", lambda e: self.comment.focus_set())  # typed there it would go nowhere
        self.final_box.bind("<Control-Return>", lambda e: (self.too_soon() or self.apply(), "break")[-1])
        self.res_tree.bind("<Control-z>", lambda e: self.undo())
        self.comment.bind("<Control-z>", lambda e: self.undo() if self.last_apply and not text_get(self.comment).strip() else None)
        self.res_tree.bind("<Control-a>", lambda e: (self.res_tree.selection_set(self.res_tree.get_children()), "break")[-1])
        ab.add(ttk.Button(ab, text="Use my last comment", command=self.repeat_comment), padx=(0, 4))
        ab.add(ttk.Button(ab, text="Open rule", command=self.open_rule), padx=(0, 4))
        self.last_comment, self.last_apply = "", None
        ab.add(more_button(ab, [("Next result (Alt+Down)", lambda: self.step(1)), ("Previous result (Alt+Up)", lambda: self.step(-1)),
                                None, ("Undo the last Apply", self.undo),
                                ("Remove my decision", lambda: self.too_soon() or self.reset())],
                           text="More..."), padx=(0, 0))

        self.step4 = step4 = ttk.LabelFrame(self, text="4. Write the checklist")
        self.later = fit_text(ttk.Label(paned, foreground=MUTED, text="After the import this page shows the devices, the results "
                                        "to review (step 3) and the button that writes the checklist (step 4)."))
        step4.pack(side="bottom", fill="x", padx=6, pady=(0, 6), before=paned)  # never squeezed out
        bottom = ttk.Frame(step4)
        bottom.pack(fill="x", pady=4)
        ttk.Label(bottom, text="Reviewer (full name):").grid(row=0, column=0)
        self.reviewer = tk.StringVar(value=store.load_my_view().get("reviewer", ""))
        self.reviewer_box = ttk.Entry(bottom, textvariable=self.reviewer, width=24)
        self.reviewer_box.grid(row=0, column=1, sticky="we", padx=4)
        self.write_btn = ttk.Button(bottom, text="Write checklist package", style="Accent.TButton",
                                    command=lambda: self.write(all_groups=False))
        self.write_btn.tip = ("Writes this group's checklist files and a summary to a new folder. Asks first if something "
                              "is not finished.")
        self.write_btn.grid(row=0, column=2, padx=8)
        self.fmt_label = ttk.Label(bottom, text="", foreground=HEADING)
        self.fmt_label.grid(row=0, column=3, sticky="w", padx=10)
        bottom.columnconfigure(1, weight=1, minsize=int(60 * text_scale(self)))
        bottom.columnconfigure(3, weight=1000)  # goes first in a narrow window, before the box gets narrower
        self.waiting = False  # a script was copied and its output not imported yet
        # (run, group) -> (what was written, all of it finished?), on this PC
        self.wrote = {(r, g): (then, whole) for r, g, then, whole in saved_wrote()}
        self.where = {tuple(w[:2]): w[2:] for w in store.load_my_view().get("wrote_where") or []
                      if isinstance(w, list) and len(w) == 5}  # (run, group) -> [folder, text, "good" or "warn"]
        self.written = tk.Frame(step4)  # 'Last written: <folder> - Open folder', shown after writing
        self.written_mark = tk.Label(self.written)
        self.written_mark.pack(side="left", padx=(8, 0))
        self.written_label = fit_text(tk.Label(self.written, text="", fg=INK, anchor="w", font=UI_FONT))
        self.written_btn = ttk.Button(self.written, text="Open folder")
        self.written_btn.pack(side="right", padx=6, pady=4)
        self.written_label.pack(side="left", fill="x", expand=True, padx=6)
        self.bind("<Configure>", lambda e: self.arrange() if e.widget is self else None)

    def open_one(self, other):
        """A short screen has room for the review and one of the two other parts."""
        if self.short:
            other.set(False)
        self.arrange()

    def arrange(self):
        """One thing at a time: without a run only steps 1-2; once there are results only the review and step 4, with
        buttons that bring steps 1-2 and the device list back (a tall screen has room for both)."""
        scale = text_scale(self)  # (a narrow window wraps every line, so it needs more height)
        narrow = self.winfo_width() < 1000 * scale
        short = 50 < self.winfo_height() < (950 if narrow else 720) * scale
        self.tiny = 50 < self.winfo_height() < (720 if narrow else 560) * scale
        self.short = bool(short)
        run = bool(self.app.run)
        compact = run and (self.short or bool(self.results()))
        rows = self.device_rows() if self.app.run else []
        nogroup, failed = sum(1 for r in rows if not r[1]), sum(1 for r in rows if r[4] == "bad")
        what = ", ".join(([f"{failed} failed"] if failed else []) + ([f"{nogroup} not in a group"] if nogroup else []))
        self.devices_btn.configure(text="Hide devices" if self.open_devices.get() else
                                   "Show devices" + (f" ({what})" if what else ""))
        self.setup_btn.configure(text=f"{'Hide' if self.open_setup.get() else 'Show'} steps 1-2 (collect, import)")
        state = (compact, self.open_setup.get(), self.open_devices.get(), self.stale_bar.winfo_manager() != "", self.tiny, run,
                 self.short, bool(self.results()))
        if state == self.compact:
            return
        self.compact = state
        for w in (self.slim, self.step1, self.step2):
            w.pack_forget()
        top = self.stale_bar if self.stale_bar.winfo_manager() else self.run_paned
        if compact:
            self.slim.pack(fill="x", padx=6, pady=(4, 0), before=top)
        if not compact or self.open_setup.get():
            for w in (self.step1, self.step2):
                w.pack(fill="x", padx=6, pady=(6, 0), before=top)
        # (no results: no device has a group yet, so the devices are what matters)
        show, shown = run and (not compact or self.open_devices.get() or not self.results()), str(self.dev_pane) in self.run_paned.panes()
        if show and not shown:
            self.run_paned.insert(0 if self.run_paned.panes() else "end", self.dev_pane, weight=0)
            self.after_idle(self.run_keeper.apply)
        elif shown and not show:
            self.run_paned.forget(self.dev_pane)
        # hardly any height: what was asked for gets all of it, 'Hide ...' brings the review back
        review = run and not (compact and self.tiny and (self.open_devices.get() or self.open_setup.get()))
        if review != (str(self.rev_pane) in self.run_paned.panes()):
            self.run_paned.add(self.rev_pane, weight=3) if review else self.run_paned.forget(self.rev_pane)
        if run:
            self.later.place_forget()
            self.step4.pack(side="bottom", fill="x", padx=6, pady=(0, 6), before=self.run_paned)
        else:
            self.step4.pack_forget()
            self.later.place(x=0, y=int(14 * text_scale(self)), relwidth=1)
        self.place_notes()
        self.after(50, self.app.leave_hidden)  # (once all has its new place)

    def place_notes(self):
        """The lines above the list - not when a short screen also shows the devices (which name the failed ones): the
        reason of a result must stay readable."""
        room = not (self.short and self.compact and self.compact[0] and (self.open_devices.get() or self.open_setup.get()))
        if self.crowded() and self.unapplied.cget("text").startswith("Agree?"):
            self.hint(text="")
        self.comment.configure(height=3 if room and not self.tiny else 2)
        text = self.failed_text(*self.failed) if self.failed else ""
        if self.failed_note.cget("text") != text:
            self.failed_note.configure(text=text)
        for note, label in ((self.manual_note, self.manual_note), (self.failed_bar, self.failed_note)):
            if label.cget("text") and room and not (self.tiny and note is self.manual_note):  # (the chip has its number)
                if not note.winfo_manager():
                    note.pack(fill="x", before=self.review_split, pady=(6, 2))
            else:
                note.pack_forget()

    failed = None  # (group, its devices that could not be checked)
    all_decided = False  # nothing in this group needs a decision
    KEEP = "Keep each one's result"
    short = False  # not enough height for the review and another part
    tiny = False  # hardly any height: the reason of a result and Apply come before the notes

    # -- step 1: collection script
    def refresh_groups(self):
        old = {k: v.get() for k, v in self.vars.items()}
        for w in self.group_frame.winfo_children():
            w.destroy()
        self.vars = {}
        groups = self.app.groups_db.get("groups", [])
        if not groups:
            ttk.Label(self.group_frame, text="The tool is not set up yet. Click the blue 'Next: ...' line above."
                      ).pack(side="left")
            return
        # One dropdown of ticked groups: stays one line however many groups there are.
        self.group_btn = ttk.Menubutton(self.group_frame, width=60)
        menu = tk.Menu(self.group_btn, tearoff=0)
        menu.add_command(label="All groups", command=lambda: self.tick_groups(True))
        menu.add_command(label="None", command=lambda: self.tick_groups(False))
        menu.add_separator()
        for g in groups:
            var = tk.BooleanVar(value=old.get(g["id"], len(groups) == 1))
            names = ", ".join(self.app.short(s) for s in g.get("stigs", []))
            menu.add_checkbutton(label=f"{g['id']}   ({names})", variable=var, command=self.show_ticked)
            self.vars[g["id"]] = var
        self.group_btn["menu"] = menu
        self.group_btn.pack(side="left")
        self.show_ticked()

    def tick_groups(self, on):
        for var in self.vars.values():
            var.set(on)
        self.show_ticked()

    def place(self):
        """Where the user is on this page, for go_back() after a change of colours."""
        return {"waiting": self.waiting, "script": self.last_script, "group": self.group_var.get(),
                "filter": self.filter_var.get(), "reviewer": self.reviewer.get(), "rows": self.res_tree.selection(),
                "last": (self.last_comment, self.last_apply),
                "ticked": [gid for gid, var in self.vars.items() if var.get()]}

    def go_back(self, place):
        self.waiting, self.last_script = place["waiting"], place.get("script", "")
        self.last_comment, self.last_apply = place.get("last", ("", None))
        if "reviewer" in place:
            self.reviewer.set(place["reviewer"])
        for gid, var in self.vars.items():
            var.set(gid in place["ticked"])
        if self.vars:  # (no groups yet: no box to tick them in)
            self.show_ticked()
        if place["group"] in self.group_box["values"]:
            self.group_var.set(place["group"])
        # (text that was not applied was given up when the window was closed)
        self.filter_var.set(self.FILTERS[0] if place["filter"].startswith("Typed") else place["filter"])
        self.show_results()
        rows = [r for r in place["rows"] if self.res_tree.exists(r)]
        if rows:
            self.res_tree.selection_set(rows)
            self.res_tree.see(rows[0])

    def show_ticked(self):
        ticked = [gid for gid, var in self.vars.items() if var.get()]
        names = ", ".join(ticked[:3]) + (f", +{len(ticked) - 3}" if len(ticked) > 3 else "")
        self.group_btn.configure(text=f"{len(ticked)} of {len(self.vars)} groups: {names}" if ticked
                                 else "Choose groups...")

    def collect(self):
        groups = [g for g in self.app.groups_db.get("groups", []) if self.vars.get(g["id"], tk.BooleanVar()).get()]
        if not groups:
            return messagebox.showinfo("Collection script", "Choose at least one group in the groups dropdown." if
                                       self.vars else "There are no device groups yet. Create them first (2 "
                                                      "Device groups, on the left).")
        sources = assess.commands_for_groups(groups, self.app.rules_db, self.app.index)
        if not sources:
            return messagebox.showinfo("Collection script", "These groups have no active rules yet, so there is "
                                                            "nothing to collect. Turn on rules first (3 Rules, on the left).")
        script, sid = collect.build_script(sources, [g["id"] for g in groups])
        store.save_script_record({"script_id": sid, "created": store.now(), "created_by": store.current_user(),
                                  "groups": [g["id"] for g in groups], "commands": sorted(sources)})
        path = store.paths.output / "scripts" / f"collect_{'_'.join(g['id'] for g in groups)[:80]}_{sid}.txt"
        path.write_text(script, encoding="utf-8")
        self.clipboard_clear()
        self.clipboard_append(script)
        lines = [f"Collection script for {', '.join(g['id'] for g in groups)}: {len(sources)} unique command(s).",
                 f"Saved to {path}", "Do not remove the '! CMD:' lines - they tie each output block to its command.",
                 ""]
        warn = 0
        for g in groups:
            for r in assess.coverage(g, self.app.rules_db, self.app.index):
                lines.append(f"{g['id']} - {r['short']}: {r['automated']} of {r['total']} automated, "
                             f"{r['manual']} manual, {r['no_rule'] + r['draft']} not built yet"
                             + (f" - {r['changed']} rule(s) need review after a STIG update" if r["changed"] else ""))
                warn += r["changed"]
        self.waiting = True
        self.app.steps.refresh()
        self.last_script = "\n".join(lines) + "\n\n" + "=" * 70 + "\n\n" + script
        rows = [r for g in groups for r in assess.coverage(g, self.app.rules_db, self.app.index)]
        on, every = sum(r["automated"] for r in rows), sum(r["total"] for r in rows)
        self.collect_label.configure(text=f"Copied to the clipboard ({len(sources)} commands). Paste it into "
                                          "SolarWinds." + (f"  Only {on} of {every} checks have a rule turned on (3 Rules)."
                                                           if on * 2 < every else "") + (f"  {warn} rule(s) need review after a STIG update."
                                                           if warn else ""))
        self.collect_label.pack(fill="x", padx=6, pady=(0, 4))

    def show_script(self):
        if not self.last_script:
            files = sorted((store.paths.output / "scripts").glob("collect_*.txt"), key=lambda f: f.stat().st_mtime)
            if not files:
                return messagebox.showinfo("Collection script", "No collection script made yet.")
            self.last_script = f"{files[-1]}\n\n" + files[-1].read_text(encoding="utf-8")
        ImportReport(self, self.last_script, title="Collection script", mono=True)

    # -- data
    def refresh(self):
        self.refresh_groups()
        self.app.sync_run()
        run = self.app.run
        self.fmt_label.configure(text=f"Writes {checklist.FORMAT_LABELS[self.app.output_format]} files "
                                      "(Team settings)")
        self.dev_tree.delete(*self.dev_tree.get_children())
        self.stale_bar.pack_forget()
        if not run:
            self.run_label.configure(text="No run loaded. Import a SolarWinds output file to start.")
            self.group_box["values"] = []
            self.show_results()
            self.arrange()
            return
        self.run_label.configure(text=f"Run {run['id']} - {run['source_name']} - {len(run['devices'])} devices"
                                      + (f" - assessed {run['evaluated']}" if run.get("evaluated") else ""))
        self.refresh_devices()
        if run.get("warnings"):
            self.warn_label.configure(text=f"{len(run['warnings'])} warning(s) about this import...")
            self.warn_label.pack(side="left", padx=10)
        else:
            self.warn_label.pack_forget()
        stale = assess.out_of_date(run, self.app.groups_db, self.app.rules_db, self.app.index)
        if stale["checks"] or stale["devices"]:
            parts = ([f"the rules behind {stale['checks']} result(s) were changed"] if stale["checks"] else []) + \
                    ([f"{stale['devices']} device(s) were moved to another group"] if stale["devices"] else [])
            gone = [g for g in run.get("results", {}) if not assess.find_group(self.app.groups_db, g)]
            self.stale_label.configure(
                text=(f"Group {', '.join(gone)} was deleted. 'Re-run now' removes its results from this screen. " if gone
                      else "") + "These results may be out of date: " + " and ".join(parts) + ". 'Re-run now' checks the "
                     "same SolarWinds output again. Your decisions and comments are kept.")
            if not self.stale_bar.winfo_manager():
                self.stale_bar.pack(fill="x", padx=6, pady=(4, 0), before=self.run_paned)
        else:
            self.stale_bar.pack_forget()
        groups = sorted(run.get("results", {}))
        self.group_box["values"] = groups
        if self.group_var.get() not in groups:
            self.group_var.set(groups[0] if groups else "")
        self.group_label.configure(text="Group:")
        self.show_results()
        rows = self.device_rows()
        nogroup, failed = sum(1 for r in rows if not r[1]), sum(1 for r in rows if r[4] == "bad")
        self.slim_label.configure(
            text=f"Run {run['id']} - {run['source_name']} - {len(rows)} devices"
                 + (f", {nogroup} NOT in a group" if nogroup else "") + (f", {failed} failed or invalid" if failed else "")
                 + (f" - {len(run['warnings'])} warning(s)" if run.get("warnings") else ""))
        self.arrange()

    def show_warnings(self):
        run = self.app.run or {}
        ImportReport(self, "\n\n".join(run.get("warnings", [])) or "No warnings.", title="Warnings of this run")

    def device_rows(self):
        """[(device, group, how, collection text, tag)] for every device in the run."""
        rows = []
        for d in (self.app.run or {}).get("devices", []):
            m = self.app.run["membership"].get(d["host"], {"group": "", "how": "unassigned"})
            if d["status"] != "ok":
                state, tag = f"FAILED: {d['error']}", "bad"
            else:
                bad = [c for c, o in d["outputs"].items() if o["status"] != "ok"]
                cut = any(d["outputs"][c]["status"] == "incomplete" for c in bad)
                state = ("OK" if not bad else f"INCOMPLETE - output was cut off ({bad[0]}). Collect again." if cut else
                         f"{len(bad)} command(s) did not work: {bad[0]}")
                tag = "bad" if bad else ("nogroup" if not m["group"] else "")
            rows.append((d, m["group"], m["how"], state, tag))
        return rows

    def refresh_devices(self):
        rows = self.device_rows()
        groups = sorted({g for _, g, _, _, _ in rows if g})
        self.dev_show_box["values"] = self.DEVICE_SHOW + [f"Group {g}" for g in groups]
        show, needle = self.dev_show.get(), self.dev_search.get().strip().upper()
        if show not in self.dev_show_box["values"]:
            self.dev_show.set(self.DEVICE_SHOW[0])
            return  # the trace calls back in
        keep = set(self.dev_tree.selection())
        self.dev_tree.delete(*self.dev_tree.get_children())
        for d, group, how, state, tag in rows:
            if show == "Not in a group yet" and group:
                continue
            if show.startswith("Collection") and tag != "bad":
                continue
            if show.startswith("Group ") and group != show[6:]:
                continue
            if needle and needle not in f"{d['host']} {d['ip']} {group}".upper():
                continue
            self.dev_tree.insert("", "end", iid=d["host"], tags=(tag or "ok",),
                                 values=(d["host"], d["ip"], group or "(not in a group)", how, state,
                                         f"{len(d['outputs'])} collected"))
        self.dev_tree.selection_set([h for h in keep if self.dev_tree.exists(h)])
        total = len(rows)
        nogroup = sum(1 for _, g, _, _, t in rows if not g)
        failed = sum(1 for *_, t in rows if t == "bad")
        shown = len(self.dev_tree.get_children())
        # While devices still need a group, give the device list half the height; once sorted, keep it compact.
        roomy = ((self.app.run or {}).get("id"), nogroup > 0)
        if roomy != self._roomy:
            self._roomy = roomy
            self.after(100, lambda: self.size_device_list(0.42 if nogroup else 0.3))
        self.dev_summary.configure(
            text=(f"{shown} of {total} shown.  " if shown != total else f"{total} devices:  ")
            + f"{total - nogroup} in groups" + (f", {nogroup} NOT in a group" if nogroup else "")
            + (f", {failed} failed or invalid" if failed else ""))
        self.show_dev_selection()

    def size_device_list(self, share):
        self.run_keeper.set([share])

    def show_dev_selection(self):
        n = len(self.dev_tree.selection())
        self.change_btn.configure(text=f"Change group of the {n} selected devices..." if n > 1 else
                                  "Change group of selected devices...")

    def results(self):
        if not self.app.run:
            return None
        return self.app.run.get("results", {}).get(self.group_var.get())

    def show_results(self):
        keep = self.res_tree.selection()
        self.res_tree.delete(*self.res_tree.get_children())
        res = self.results()
        gid = self.group_var.get()
        groups = list(self.group_box["values"])
        if len(groups) > 1 and gid in groups:
            self.group_label.configure(text=f"Group ({groups.index(gid) + 1} of {len(groups)}):")
        if not res:
            self.manual_note.configure(text="")
            self.failed = None
            self.place_notes()
        self.show_written()
        self.write_btn.configure(text=f"Write checklist package for {gid}" if res else "Write checklist package")
        if not res:
            self.next_btn.place_forget()
            self.show_counts({})
            empty_hint(self.res_tree, "No results yet: none of the devices is in a group.\nIn the list above click 'Select all shown', "
                       "then 'Change group of selected devices...'." if self.app.run else "No results yet. Do steps 1 and 2 above.")
            self.show_detail()
            self.app.steps.refresh()
            return
        f, needle = self.filter_var.get(), self.res_search.get().strip().upper()
        # A whole device name means that device only: LAB-1 is not LAB-10
        device = needle in {d["host"].upper() for d in self.app.run["devices"]}
        counts, need, listed = {}, 0, 0
        not_auto = sum(1 for c in res["controls"].values() if not c["rule_id"] and c["final"] is None)
        self.manual_note.configure(text="" if not not_auto else
                                   f"{not_auto} check(s) have no rule, so the tool did not check them. They stay as they are "
                                   "in the blank checklist (usually Not Reviewed): finish them in STIG Viewer, or here.")
        failed = [(d, state) for d, group, _, state, tag in self.device_rows() if group == gid and tag == "bad"]
        self.failed = (gid, failed) if failed else None
        self.place_notes()
        self.remember_unapplied()
        self.remember_several()
        waiting = self.not_applied()
        one_family = len({assess.stig_family(c["family"])[0] for c in res["controls"].values()}) == 1
        for key, c in res["controls"].items():
            if assess.needs_decision(c):
                need += 1
            listed += bool(assess.needs_decision(c) or (gid, key) in waiting)
            final = c["final"]
            shown_as = assess.result_label(c)
            counts[shown_as] = counts.get(shown_as, 0) + 1
            if f.startswith("Needs") and not assess.needs_decision(c) and (gid, key) not in waiting:
                continue  # (one with typed text stays in view, also when a teammate decided it meanwhile)
            if (f in STATUS_LABELS.values() or f == "Open (expected)") and shown_as != f:
                continue
            if f.startswith("Not automated") and (c["rule_id"] or final is not None):
                continue
            if f.startswith("Changed") and not c["reviewer_changed"]:
                continue
            if f.startswith("Typed") and (gid, key) not in waiting:
                continue
            if device:
                if not any(needle == h.upper() and r["status"] in ("open", "not_reviewed") for h, r in c["per_device"].items()):
                    continue
            elif needle and needle not in f"{c['vuln_id']} {c['rule_ver']} {c['title']} {c.get('reviewer_comment') or ''}".upper() \
                    and not any(needle in h.upper() and r["status"] in ("open", "not_reviewed") for h, r in c["per_device"].items()):
                continue
            per = {}
            for r in c["per_device"].values():
                per[r["status"]] = per.get(r["status"], 0) + 1
            devs = ", ".join(f"{n} {STATUS_LABELS[s]}" for s, n in sorted(
                per.items(), key=lambda x: ("open", "not_reviewed", "not_a_finding", "not_applicable").index(x[0]))) or "-"
            decision = ("Typed, not applied" if (gid, key) in waiting else
                        f"Was {assess.label(assess.comment_misfit(c))}" if assess.comment_misfit(c) else "Confirm again" if assess.review_reasons(c)
                        else "NEEDED" if assess.needs_decision(c) else "Changed" if c["reviewer_changed"]
                        else "Done" if assess.has_decision(c) else "-")
            part = assess.stig_family(c["family"])[1]
            tag = "again" if assess.review_reasons(c) else "changed" if c["reviewer_changed"] else (
                "expected" if assess.is_expected_open(c) else (final or "manual"))
            self.res_tree.insert("", "end", iid=key, tags=(tag,),
                                 values=((part or c["family"]) if one_family else c["family"],
                                         c["vuln_id"], c["severity"], "No rule" if shown_as.startswith("Not automated") else shown_as, decision, devs,
                                         SAME_START.sub(lambda m: m.group(1).upper(), c["title"])))
        self.all_decided = not need
        self.show_counts({"Needs your decision": listed, **{("Not automated (no rule)" if n.startswith("Not automated") else n): v
                                                          for n, v in counts.items()}})
        more = [g for g in groups if g != gid and any(
            assess.needs_decision(c) for c in self.app.run["results"][g]["controls"].values())]
        empty_hint(self.res_tree, f"Nothing with '{self.res_search.get().strip()}' under Show: {f}. Clear the Find box (Escape) to see the others."
                   if needle else "No results match this filter." if not f.startswith("Needs") else
                   f"{gid} is done. Next: choose {more[0]} in the Group box above; it still needs decisions." if more else
                   (f"The tool checked {len(res['controls']) - not_auto} of {len(res['controls'])}. " if not_auto else "") +
                   ("Nothing needs your decision. " + ("Next: click 'Re-run now' above, these results may be out of date."
                                                       if self.stale_bar.winfo_manager() else
                                                       "Next: step 4, write the checklist." if not self.is_written() else
                                                       "NOT everything was written: see the line below." if "(NOT written" in
                                                       self.where.get((self.app.run["id"], gid), ["", ""])[1] else
                                                       "The checklist is written: click 'Open folder' below."
                                                       + (" Finish the rest in STIG Viewer." if not_auto else ""))) + "\n" +
                   ("The rest has no rule: turn on more rules (3 Rules), or choose Show: Not automated (no rule) and set them by hand.\n"
                    if not_auto else "") + "(Choose Show: Everything to see all "
                   "results.)")
        if more and not needle and f.startswith("Needs") and not self.res_tree.get_children():
            self.next_btn.configure(text=f"Next group: {more[0]}", command=lambda: (self.group_var.set(more[0]), self.show_results(),
                                                                                    self.res_tree.focus_set()))
            self.next_btn.place(relx=.5, rely=.5, y=int(36 * text_scale(self)), anchor="n")
        else:
            self.next_btn.place_forget()
        keep = [k for k in keep if self.res_tree.exists(k)] or list(self.res_tree.get_children()[:1])
        if keep:
            self.res_tree.selection_set(keep)
            self.res_tree.focus(keep[0])
        self.show_detail()
        self.app.steps.refresh()

    @staticmethod
    def short_reason(r):
        """Only what failed: the whole reason stands further down."""
        reasons = [str(x).strip() for x in r.get("reasons") or []]
        failed = [re.sub(r"^(FAIL|ERROR)\s+", "", x) for x in reasons if x.startswith(("FAIL", "ERROR"))]
        return " ".join("; ".join(failed or reasons)[:300].split())

    def failed_text(self, gid, failed):
        names = ", ".join(d["host"] for d, _ in failed[:4]) + (f" and {len(failed) - 4} more" if len(failed) > 4 else "")
        if self.tiny:  # one line: the reason of a result needs the room
            return f"Do this first: run the script again on just {names}, then import that file."
        return (f"Do this first: {names} could not be checked ({textwrap.shorten(failed[0][1], 70, placeholder='...')}). Run the "
                f"script again in SolarWinds on just {'that device' if len(failed) == 1 else 'those devices'}, then import that file. "
                f"Until then checks of {gid} stay Not Reviewed, and what you decide has to be confirmed again.")

    def selected(self):
        res = self.results()
        return [res["controls"][k] for k in self.res_tree.selection() if k in res["controls"]] if res else []

    def selected_keys(self):
        res = self.results()
        return [k for k in self.res_tree.selection() if k in res["controls"]] if res else []

    def remember_unapplied(self):
        """Keep a final result / comment the reviewer changed but did not Apply, for the result on screen."""
        if not self.shown:
            return
        gid, key = self.shown
        c = (self.app.run or {}).get("results", {}).get(gid, {}).get("controls", {}).get(key)
        if not c:
            return
        final, comment = self.final_var.get(), text_get(self.comment).strip()
        was_final, was_comment, recommended = self.loaded
        if (final, comment) != (was_final, was_comment):
            self.pending[self.shown] = (final if final != was_final else None, comment, recommended)
        else:
            self.pending.pop(self.shown, None)

    def remember_several(self):
        """The same for what was typed while several results are selected."""
        if self.many:
            typed = (self.final_var.get(), text_get(self.comment).strip())
            if typed != (self.KEEP, ""):
                self.several[self.many] = (*typed, self.recommendations(self.many))
            else:
                self.several.pop(self.many, None)

    def recommendations(self, many):
        controls = (self.app.run or {}).get("results", {}).get(many[0], {}).get("controls", {})
        return {k: controls.get(k, {}).get("recommended") for k in many[1]}

    def not_applied(self):
        """{(group, check)} with text that was typed but not applied."""
        return set(self.pending) | {(gid, k) for gid, keys in self.several for k in keys}

    def unapplied_count(self):
        self.remember_several()
        results = (self.app.run or {}).get("results", {})
        there = lambda gid, k: k in results.get(gid, {}).get("controls", {})
        self.pending = {x: v for x, v in self.pending.items() if there(*x)}  # not of a group or check that is gone
        self.several = {x: v for x, v in self.several.items() if any(there(x[0], k) for k in x[1])}
        return len(self.not_applied())

    def typed_elsewhere(self, key):
        """[(final or None, comment)] typed for this check - alone or together with others - and not applied, other than
        what stands in the boxes for the selection on screen."""
        gid = self.group_var.get()
        return ([self.pending[gid, key][:2]] if (gid, key) in self.pending and self.shown != (gid, key) else []) + [
            (None if v[0] == self.KEEP else v[0], v[1]) for x, v in self.several.items()
            if x[0] == gid and key in x[1] and x != self.many]

    def unapplied_names(self):
        ids = sorted({k.split("|")[-1] for _, k in self.not_applied()})
        return ", ".join(ids[:8]) + (f" and {len(ids) - 8} more" if len(ids) > 8 else "")

    def forget(self):
        """Drop what was typed but not applied."""
        self.pending, self.several, self.shown, self.many = {}, {}, None, None

    def show_detail(self):
        self.remember_unapplied()
        self.remember_several()
        sel = self.selected()
        labels = [STATUS_LABELS[s] for s in STATUSES] + [assess.NOT_AUTOMATED]
        self.final_box["values"] = [self.KEEP] + labels if len(sel) > 1 else labels
        before, self.many = self.many, (self.group_var.get(), frozenset(self.selected_keys())) if len(sel) > 1 else None
        if before and self.many and before[0] == self.many[0] and before in self.several and self.many not in self.several and (
                before[1] < self.many[1] or before[1] > self.many[1]):
            self.several[self.many] = self.several.pop(before)  # rows were added to the selection, or taken out
        self.shown = (self.group_var.get(), self.selected_keys()[0]) if len(sel) == 1 else None
        self.hint(text="")
        if not sel:
            text_set(self.detail, "Click a result in the list on the left. The reason for it is shown here."
                     if self.results() else "", readonly=True)
            self.final_var.set("")
            text_set(self.comment, "", readonly=True)  # (what is typed here now would belong to nothing)
            return
        self.comment.configure(state="normal")
        held = self.not_applied()
        for k, c in zip(self.selected_keys(), sel):
            if (self.group_var.get(), k) not in held:
                self.tokens[self.group_var.get(), k] = c.get("token")
        if len(sel) > 1:  # never one result's answer in the box: Apply would write it to all of them
            now = self.recommendations(self.many)
            final, comment, then = self.several.get(self.many, (self.KEEP, "", now))
            # a result picked for other recommendations than the ones shown now is not kept, the comment is
            self.final_var.set(final if all(then.get(k, v) == v for k, v in now.items()) else self.KEEP)
            text_set(self.comment, comment)
            text_set(self.detail, "\n".join(
                [f"{len(sel)} results selected. Apply writes the Reviewer comment to all of them.",
                 f"'{self.KEEP}' leaves every final result as it is; pick a result only when it is right for all of "
                 "them.", ""] + [f"{c['vuln_id']}  {assess.result_label(c)}  {c['title']}" for c in sel]), readonly=True)
            return
        c = sel[0]
        lines, lead = [], ""  # see text_parts
        why = assess.review_reasons(c)
        if why:
            lead = "CONFIRM THIS RESULT AGAIN"
            lines.append((f"{lead}: {' '.join(why)} Check it, then click Apply.", "again"))
        elif assess.needs_decision(c):
            if not self.tiny:  # (the list says it too)
                lead = "NEEDS YOUR DECISION"  # (what to do stands under Apply)
                lines.append((lead, "ask"))
        lines += [(c["title"], "title"), (f"{c['vuln_id']}  \u00b7  {c['rule_ver']}  \u00b7  {c['severity']}  \u00b7  "
                                          f"{c['family']}", "meta")]
        if (c.get("decided") or {}).get("before") and c.get("recheck"):
            lines += [(f"Comment from last time: {c.get('reviewer_comment', '')}", "note")]
        elif c["reviewer_changed"] or c.get("reviewer_comment"):
            by = f" ({c['decided_by']}, {c.get('decided_at', '')[:16].replace('T', ' ')})" if c.get("decided_by") else ""
            lines += [(f"Reviewer{by}: final {assess.label(assess.comment_misfit(c) or c['final'])} - {c.get('reviewer_comment', '')}", "note")]
        if assess.is_expected_open(c):
            lines += [("EXPECTED FINDING: the rule marks Open as intentional for this check.", "note")]
        empty = [h for h, r in c["per_device"].items() if r.get("no_sections") and r["status"] == "not_a_finding"]
        if empty:
            lines += [(f"NOTHING WAS CHECKED ON: {', '.join(empty[:8])}{'...' if len(empty) > 8 else ''}. The rule found no "
                       "section or port to look at, and it says that this counts as a pass.", "note", "warn")]
        if c["rule_id"]:
            failing = [(h, r) for h, r in c["per_device"].items() if r["status"] in ("open", "not_reviewed")]
            looked_for = self.res_search.get().strip().upper()
            if looked_for:  # the device in the Find box first
                failing.sort(key=lambda x: (looked_for != x[0].upper(), looked_for not in x[0].upper()))
            for h, r in failing[:5]:
                lines += [(f"{h}: {assess.label(r['status'])}", "device", STATUS_ROW[r["status"]]),
                          (self.short_reason(r), "why")]
            if len(failing) > 5:
                lines.append((f"... and {len(failing) - 5} more device(s), below", "why"))
            field = assess.FIELD_LABELS[self.app.settings["text_placement"].get(c["final"] or "", "comments")]
            prefix = assess.outcome_prefix(c)
            lines += [(f"Written to the checklist ({field})", "head"),
                      (((prefix + "\n\n") if prefix else "") + c["details"].rstrip("\n"), "written")]
        else:
            lines.append(("There is no rule for this check in this group, so the tool did not check it. The checklist keeps "
                          f"its current value ({STATUS_LABELS.get(c.get('template_status'), '?')}) unless you set a final "
                          "result here.", "note"))
        lines.append(("Open = failed the check. Not a Finding = passed. Not Applicable = does not apply to these "
                      "devices. Not Reviewed = could not be checked.", "small"))
        if self.tiny:  # hardly any height: why it failed comes before the title, which is in the list too
            lines.sort(key=lambda x: x[1] not in ("again", "device", "why"))
        text_parts(self.detail, lines)
        if lead:
            self.detail.tag_add("strong", "1.0", f"1.{len(lead)}")
        self.loaded = (assess.label(c["final"]), (c.get("reviewer_comment") or "").strip(), c["recommended"])
        final, comment, recommended = self.pending.get(self.shown, (None, self.loaded[1], c["recommended"]))
        # A result picked for another recommendation than the one shown now is not kept, the comment is
        self.final_var.set(final if final and recommended == c["recommended"] else self.loaded[0])
        text_set(self.comment, comment)
        if self.shown in self.pending:
            self.hint(text="Changed but not applied yet - click Apply to keep it.", foreground=BAD)
        elif self.typed_elsewhere(self.shown[1]):
            self.hint(text="You typed something for this and other results together and did not apply it. Select the same "
                           "results again to see it (Show: Typed but not applied).", foreground=BAD)
        elif assess.needs_decision(c) and not self.crowded():
            self.hint(text="Agree? Say why, then Apply. If not, pick another result first.", foreground=MUTED)

    def hint(self, text, foreground=BAD):
        """The line under Apply; without a text it takes no room (the reason of the result gets it)."""
        self.unapplied.configure(text=text, foreground=foreground)
        self.unapplied.grid() if text else self.unapplied.grid_remove()

    def crowded(self):
        """No height to spare: the reason of a result comes before the hints."""
        return self.tiny or self.short and (self.open_devices.get() or self.open_setup.get())

    # -- actions
    def do_import(self):
        path = filedialog.askopenfilename(title="Choose SolarWinds output file", initialdir=str(store.paths.input),
                                          filetypes=[("Text files", "*.txt *.log"), ("All files", "*.*")])
        if not path:
            return
        wrong = collect.wrong_file(path)
        if wrong:
            return messagebox.showerror("Not a SolarWinds output file", f"{os.path.basename(path)}: {wrong}\n\nThe current "
                                                                        "results were left as they were.")
        self.app.load_data()  # a teammate may have moved devices to another group
        with busy(self):
            run = assess.import_solarwinds(path, self.app.groups_db, self.app.rules_db)
        if not run["devices"]:
            return messagebox.showerror(
                "Not a SolarWinds output file",
                f"No devices were found in {os.path.basename(path)}."
                + "\n\nChoose the text file saved from SolarWinds 'Execute Command Script'. The current results "
                  "were left as they were.")
        if all(d.get("error") == collect.UNKNOWN for d in run["devices"]):
            return messagebox.showerror(
                "Not the output of this tool's script",
                f"None of the {len(run['devices'])} device(s) in {os.path.basename(path)} has output this tool knows. It was "
                "probably another SolarWinds job.\n\nClick 'Copy collection script', run that script in SolarWinds, and import "
                "its output. The current results were left as they were.")
        self.refresh()  # what teammates decided meanwhile can be brought over too (and is shown, also after a Cancel)
        old, how = self.app.run, "new"
        if old and old.get("results"):
            hosts = {d["host"].upper() for d in old["devices"]}
            both = sum(1 for d in run["devices"] if d["host"].upper() in hosts)
            commented = sum(assess.has_decision(c) for r in old["results"].values() for c in r["controls"].values())
            options = {(f"Start a new run WITHOUT your {commented} review comment(s) (they stay in the old run: File > Open "
                        "previous assessment run)") if commented else "Start a new run (a new assessment; the old one stays under File > Open previous "
                       "assessment run)": "new"}
            if commented:
                options = {"Start a new run and bring over the review comments - a new check of the devices (confirm each comment)": "carry",
                           **options}
            options[f"Add to the current run - devices that failed or were missing ({both} replaced, "
                    f"{len(run['devices']) - both} added; your comments stay)"] = "add"
            retry = both == len(run["devices"]) < len(old["devices"])  # part of the run again: most likely a retry
            pick = ask_choice(self, "Import", f"{len(run['devices'])} device(s) found in {run['source_name']}. What is this "
                                              "file?", list(options), initial=list(options)[-1] if retry or not both else None)
            if not pick:
                return
            how = options[pick]
        if not (how == "add" or self.leave_run_ok()):
            return
        self.remember_unapplied()
        store.add_known_devices({d["host"]: d["ip"] for d in run["devices"]})
        self.app.load_data()
        added = None
        if how == "add":
            self.app.sync_run()
            new, run = run, copy.deepcopy(self.app.run)
            added = assess.add_to_run(run, new, self.app.groups_db)
        with progress(self, "Checking device") as step:
            assess.evaluate_run(run, self.app.groups_db, self.app.rules_db, self.app.index, step)
        if how == "carry" and self.app.run is not None and self.app.run["id"] == old["id"]:
            self.app.sync_run()
            old = self.app.run
        carried = assess.carry_decisions(old, run) if how == "carry" else 0
        self.waiting = False
        if not self.swap_run(run, fresh=how != "add"):
            return
        self.open_setup.set(False)  # done with those steps: the results get the room
        self.arrange()
        rows = self.device_rows()
        bad = [(d["host"], state) for d, _, _, state, tag in rows if tag == "bad"]
        nogroup = [h for h, m in run["membership"].items() if not m["group"]]
        self.open_devices.set(bool(bad or nogroup) and not self.short)  # something to do in that list first
        self.arrange()
        msg = ([f"Added to the run: {len(added['added'])} new, {len(added['replaced'])} replaced."
                + (f" {', '.join(added['kept'])} failed again; the earlier output was kept." if added["kept"] else "")]
               if added else [f"{len(run['devices'])} device(s) imported"
                              + (f", but {len(bad) + len([h for h in nogroup if h not in dict(bad)])} need something from you first:"
                                 if bad or nogroup else ". Next: decide on the results in the list (step 3).")])
        fixed = [h for h in (added or {}).get("replaced", []) if h not in dict(bad)]
        if fixed:
            msg.append(f"Now OK: {', '.join(fixed)}")
        if bad:
            msg.append("NOT USABLE: " + "; ".join(f"{h} ({state})" for h, state in bad[:5])
                       + (f" and {len(bad) - 5} more" if len(bad) > 5 else "")
                       + ".\nRun the script again in SolarWinds on just those devices, import that file and choose 'Add to the "
                         "current run'.")
        if nogroup:
            msg.append(f"NOT CHECKED, because in no group: {', '.join(nogroup[:10])}"
                       + (f" and {len(nogroup) - 10} more" if len(nogroup) > 10 else "")
                       + ".\nClick 'Show devices' (top right), select them, then 'Change group of selected devices...'.")
        if len(run.get("results", {})) > 1:
            msg.append(f"{len(run['results'])} groups to review: {', '.join(sorted(run['results']))}. Pick each one in the "
                       "Group box of step 3.")
        warnings = run.get("warnings", [])
        if carried:
            msg.append(f"{carried} review comment(s) were brought over. Each has to be confirmed.")
        warnings = [w for w in warnings if not any(w.startswith(f"{h}: not usable") for h, _ in bad)]  # said above
        msg += [w if len(w) < 400 else w[:400] + "..." for w in warnings[:6]]
        if len(warnings) > 6:
            msg.append(f"... and {len(warnings) - 6} more warning(s): see the button under the device list.")
        messagebox.showinfo("Import", "\n\n".join(msg))
        (self.dev_tree if self.open_devices.get() else self.res_tree).focus_set()

    def swap_run(self, run, fresh=False):
        """Put an evaluated run in place and save it (fresh: a new run, not the one on screen). False when it was not
        saved: then the run on screen stays."""
        before = self.app.run, self.app.run_mtime
        self.app.run = run
        if fresh:
            self.app.run_mtime = None
        try:
            with busy(self):
                saved = self.app.save_run()
            why = "The run is shown as your teammate left it."
        except OSError as e:
            saved, why = False, f"The shared folder could not be written: {e}\n\nThe results on screen are the ones from before."
        if not saved and self.app.run is run:
            self.app.run, self.app.run_mtime = before
        if saved and fresh:
            self.forget()
            self.res_search.set("")
        self.refresh()
        if not saved:
            messagebox.showwarning("Not saved", "Nothing of yours was saved. " + why)
        return saved

    def show_counts(self, counts):
        """One chip for each result there is, and for what still needs a decision."""
        shown = [n for n in self.CHIPS if counts.get(n) or (counts and n == "Needs your decision")]
        for text in shown:
            self.chip[text].configure(text=f" {self.CHIP_NAMES.get(text, text)}  {counts[text]}")
        self.chips.show([self.chip[text] for text in shown])

    def is_written(self):
        """The group on screen was written, and nothing changed since."""
        key = (self.app.run or {}).get("id"), self.group_var.get()
        return key in self.wrote and self.wrote[key][0] == self.fingerprint(key[1])

    def show_written(self):
        """The 'Last written' line of the run and group on screen; it goes with them, also after a restart."""
        key = (self.app.run or {}).get("id"), self.group_var.get()
        if key not in self.where or key not in self.wrote or not self.results():
            return self.written.pack_forget()
        folder, text, kind = self.where[key]
        if self.wrote[key][0] != self.fingerprint(key[1]):
            kind, text = "warn", "Changed since, write it again.  " + text
        left = [g for g in sorted(self.app.run["results"]) if (key[0], g) not in self.wrote]
        for part in (self.written, self.written_mark, self.written_label):
            part.configure(background=WARN_BG if kind == "warn" else GOOD_BG)
        self.written_mark.configure(image=draw_marker(self, kind))
        self.written_label.configure(text=text + (f"  Still to write: {', '.join(left[:5])}" if left else ""))
        self.written_btn.configure(command=lambda: open_folder(folder))
        if not self.written.winfo_manager():
            self.written.pack(fill="x", pady=(0, 4))

    def fingerprint(self, gid):
        """Changes when anything that goes into this group's checklists changes."""
        return zlib.crc32(repr(sorted((k, c["final"], c.get("reviewer_comment") or "", c.get("details") or "") for k, c in
                                      self.app.run["results"][gid]["controls"].items())
                               + sorted(k for k, c in self.app.run["results"][gid]["controls"].items()  # (marks the folder)
                                        if assess.review_reasons(c))).encode())

    def leave_run_ok(self):
        """Before another run replaces this one: warn about review changes that were never applied. (They are dropped
        when the other run is there, see forget: until then this one stays.)"""
        self.remember_unapplied()
        if self.unapplied_count() and not messagebox.askyesno(
                "Changes not applied", f"{self.unapplied_count()} result(s) in the current run have a final result or "
                                       "comment you changed but did not Apply: " + self.unapplied_names()
                                       + ". They will be lost.\n\nContinue?", icon="warning", default="no"):
            return False
        return True

    def open_run(self):
        runs = store.list_runs()
        if not runs:
            return messagebox.showinfo("Runs", "No previous runs.")
        with busy(self):
            found = store.list_run_summaries()
        good = [(p, r) for p, r in found if "error" not in r]
        labels = [f"{r['id'][:4]}-{r['id'][4:6]}-{r['id'][6:8]} {r['id'][9:11]}:{r['id'][11:13]}   {r['source_name']}   "
                  f"{r['devices']} devices: {', '.join(r['groups'])[:60]}   by {r.get('created_by', '?')}   ({r['id']})"
                  for _, r in good]
        bad = [r["id"] for _, r in found if "error" in r]
        pick = ask_choice(self, "Open run", "Open which assessment run?"
                          + (f"\n\nDamaged and not listed: {', '.join(bad[:5])}" if bad else ""), labels)
        if pick and self.leave_run_ok():
            path = good[labels.index(pick)][0]
            try:
                with busy(self):
                    mtime = path.stat().st_mtime
                    run = store.load_run(path)
            except OSError as e:
                return messagebox.showerror("Open run", str(e))
            self.forget()
            self.app.set_run(run, mtime)
            self.refresh()

    def reevaluate(self):
        run = self.app.run
        if not run:
            return messagebox.showinfo("Re-run", "There are no results yet. Import a SolarWinds output file first.")
        self.remember_unapplied()
        self.app.load_data()  # with the latest rules and groups - or not at all
        self.app.sync_run()
        run = copy.deepcopy(self.app.run)  # swapped in when it is finished, so nobody sees half of it
        with progress(self, "Checking device") as step:
            for host, m in run["membership"].items():
                gid, how = assess.assign_group(host, self.app.groups_db)
                m.update(group=gid, how=how)
            assess.evaluate_run(run, self.app.groups_db, self.app.rules_db, self.app.index, step)
        self.swap_run(run)

    def results_of(self, host):
        """What is Open or Not Reviewed on one device, in the review list."""
        gid = ((self.app.run or {}).get("membership", {}).get(host) or {}).get("group")
        if not host or gid not in self.group_box["values"]:
            return
        self.group_var.set(gid)
        self.filter_var.set(self.FILTERS[0])
        self.res_search.set(host)
        self.open_devices.set(False)
        self.show_results()
        self.arrange()
        self.res_tree.focus_set()

    def copy_devices(self):
        hosts = self.dev_tree.selection()
        if hosts:
            self.clipboard_clear()
            self.clipboard_append("\n".join(hosts))

    def change_group(self):
        run = self.app.run
        hosts = self.dev_tree.selection()
        ids = [g["id"] for g in self.app.groups_db.get("groups", [])]
        if not run:
            return messagebox.showinfo("Change group", "Import a SolarWinds output file first.")
        if not hosts:
            return select_first(self, "one or more devices in the device list")
        if not ids:
            return messagebox.showinfo("Change group", "There are no device groups yet. Create them first (2 "
                                                       "Device groups, on the left).")
        back = "(no group of its own - go back to the hostname patterns)"
        gid = ask_choice(self, "Change group", f"Put {len(hosts)} device(s) in which group? This is remembered "
                                               "for future runs too.", ids + [back], must_pick=True)
        if not gid:
            return
        store.set_overrides(hosts, None if gid == back else gid)
        self.app.load_data()
        self.reevaluate()

    def apply(self):
        sel = self.selected()
        if not sel:
            return select_first(self, "one or more results in the list")
        keys, label = self.selected_keys(), self.final_var.get()
        comment = text_get(self.comment).strip()
        if len(sel) > 1 and label == self.KEEP and not comment:
            return self.confirm_own(keys, sel)
        if label != self.KEEP and label != assess.NOT_AUTOMATED and label not in LABEL_TO_STATUS:
            return select_first(self, "a final result")
        picks = {}
        for key, c in zip(keys, sel):
            final = c["final"] if label == self.KEEP else None if label == assess.NOT_AUTOMATED else LABEL_TO_STATUS[label]
            if final is None and c["rule_id"]:
                return messagebox.showerror("Not allowed", f"{c['vuln_id']} has a rule; choose a result.")
            picks[key] = (final, comment)
        if any(final != c["recommended"] for (final, _), c in zip(picks.values(), sel)) and not comment:
            self.after_idle(self.comment.focus_set)
            return messagebox.showerror("Reason needed", "You are changing the suggested result. "
                                                         "Type a reviewer comment explaining why.")
        if comment and len(re.sub(r"\W", "", comment)) < 3:
            return messagebox.showerror("Reason needed", "Say why in a few words. An auditor will read this.")
        if not comment and any(final in ("open", "not_reviewed") for final, _ in picks.values()):
            self.after_idle(self.comment.focus_set)
            return messagebox.showerror("Reason needed", "Type a few words in 'Reviewer comment', then click Apply.\n\nFor example: "
                                                         "\"Banner is missing. Will be fixed, ticket 1234.\"")
        if len(sel) == 1 and assess.comment_misfit(sel[0]) not in (None, picks[keys[0]][0]) and comment == (sel[0].get("reviewer_comment") or "").strip() \
                and not self.misfit_ok(sel):
            return
        typed = {k: self.pending.get((self.group_var.get(), k), (None, ""))[1] for k in keys}
        other = [c for k, c in zip(keys, sel) if len(sel) > 1 and (
            (c.get("reviewer_comment") or "").strip() not in ("", comment) or typed[k] not in ("", comment))]
        lost = [c for k, c in zip(keys, sel) if len(sel) > 1 and c not in other and any(
            f not in (None, label) or text not in ("", comment, (c.get("reviewer_comment") or "").strip())
            for f, text in self.typed_elsewhere(k))]
        changed = [c for (final, _), c in zip(picks.values(), sel) if final != c["final"]]
        if len(sel) > 1 and (changed or other or lost):
            was_open = sum(1 for c in changed if c["final"] == "open")
            never = sum(1 for c in changed if not c["rule_id"])
            hidden = sum(1 for c in changed if c["final"] != "open" and label != STATUS_LABELS["open"]
                         and any(r["status"] == "open" for r in c["per_device"].values()))
            told = ([f"Set {len(changed)} check(s) to {label}?"
                     + (f" {was_open} of them are Open now." if was_open else "")
                     + (f" {hidden} have at least one device that is Open." if hidden else "")
                     + (f" {never} were never checked by the tool." if never else "")] if changed else []) + \
                   ([f"{len(other)} already have a different reviewer comment "
                     f"({', '.join(c['vuln_id'] for c in other[:6])}). It will be replaced."] if other else []) + \
                   ([f"For {len(lost)} you typed or picked something else and did not Apply it "
                     f"({', '.join(c['vuln_id'] for c in lost[:6])}). That is thrown away."] if lost else []) + \
                   [f"All {len(sel)} get the same comment: \"{comment[:200]}\"" if comment else ""]
            if not messagebox.askyesno("Several results at once", "\n\n".join(x for x in told if x) + "\n\nGo on?",
                                       icon="warning", default="no", parent=self):
                return
        self.save_picks(picks)

    def misfit_ok(self, sel):
        """Comments of last time that were written for another result than the one they would now stand under."""
        odd = [c for c in sel if assess.comment_misfit(c)]
        return not odd or messagebox.askyesno("Does the comment still fit?", f"{len(odd)} comment(s) were written for another result:\n\n"
            + "\n".join(f"{c['vuln_id']}: was {assess.label(assess.comment_misfit(c))}, now {assess.label(c['final'])}: "
                        f"\"{(c.get('reviewer_comment') or '')[:90]}\"" for c in odd[:6]) + ("\n..." if len(odd) > 6 else "")
            + "\n\nWrite the old comment under the new result?", icon="warning", default="no", parent=self)

    def confirm_own(self, keys, sel):
        """Several results, nothing typed and nothing picked: confirm each one with the comment it has already."""
        typed = [c["vuln_id"] for k, c in zip(keys, sel) if self.typed_elsewhere(k)]
        if typed:
            return messagebox.showerror("Not applied yet", f"You typed something for {', '.join(typed[:6])}{'...' if len(typed) > 6 else ''} "
                                        "and did not Apply it. Apply or clear that first (Show: Typed but not applied).")
        own = {k: (c.get("reviewer_comment") or "").strip() for k, c in zip(keys, sel)}
        none = [c["vuln_id"] for k, c in zip(keys, sel) if not own[k]]
        if none:
            return messagebox.showerror("Reason needed", f"{len(none)} of these {len(sel)} results have no comment yet "
                                        f"({', '.join(none[:6])}{'...' if len(none) > 6 else ''}).\n\nType one comment for all of "
                                        "them, or select only results that have a comment.")
        if self.misfit_ok(sel) and messagebox.askyesno("Several results at once", f"Confirm {len(sel)} results as they are, each with the comment it "
                               "has already?", icon="warning", default="no", parent=self):
            self.save_picks({k: (c["final"], own[k]) for k, c in zip(keys, sel)})

    def step(self, by):
        """To the next or previous result without deciding this one; what was typed is kept."""
        rows, sel = self.res_tree.get_children(), self.res_tree.selection()
        if rows:
            at = rows.index(sel[-1 if by > 0 else 0]) + by if sel else 0
            row = rows[max(0, min(at, len(rows) - 1))]
            self.res_tree.selection_set(row)
            self.res_tree.focus(row)
            self.res_tree.see(row)
            self.comment.focus_set()
        return "break"

    def repeat_comment(self):
        if not self.last_comment:
            return messagebox.showinfo("Use my last comment", "There is none yet. It is the comment of your last Apply.")
        if not self.selected():
            return select_first(self, "a result in the list")
        typed = text_get(self.comment).strip()
        if typed and typed != self.last_comment and not messagebox.askyesno(
                "Use my last comment", "Replace what stands in the comment box now?", default="no", parent=self):
            return
        text_set(self.comment, self.last_comment)
        self.comment.focus_set()

    def undo(self):
        """Put back what the last Apply (or Remove my decision) replaced."""
        run, gid, old = self.last_apply or (None, None, {})
        results = (self.app.run or {}).get("results", {}).get(gid, {}).get("controls", {}) if run == (self.app.run or {}).get("id") else {}
        old = {k: v for k, v in old.items() if k in results and results[k]["recommended"] == v[1]}
        if not old:
            return messagebox.showinfo("Undo the last Apply", "There is nothing to undo.")
        if not messagebox.askyesno("Undo the last Apply", f"Put back the earlier result and comment of {len(old)} check(s) in {gid} "
                                   f"({', '.join(results[k]['vuln_id'] for k in list(old)[:6])}{'...' if len(old) > 6 else ''})?",
                                   parent=self):
            return
        self.remember_unapplied()
        self.remember_several()
        self.shown = self.many = None
        if self.group_var.get() != gid:
            self.group_var.set(gid)
            self.show_results()
        for k, (_, _, token) in old.items():
            self.tokens[gid, k] = token
        try:
            if self.save_picks({k: v[0] for k, v in old.items()}, stay=True, undo=True):
                self.last_apply = None
        finally:
            if not (self.shown or self.many):  # not saved: the boxes belong to the selected result again
                self.show_detail()

    def reset(self):
        if not self.selected():
            return select_first(self, "one or more results in the list")
        self.remember_unapplied()
        self.remember_several()
        gone = sum(1 for c in self.selected() if assess.has_decision(c))
        typed = any((self.group_var.get(), k) in self.not_applied() for k in self.selected_keys())
        if (gone or typed) and not messagebox.askyesno("Remove my decision", (
                f"Remove the comment and decision from {gone} result(s)?" if gone else "Throw away what you typed?")
                + ("\n\nWhat you typed and did not Apply is thrown away too." if gone and typed else ""), icon="warning", default="no", parent=self):
            return
        self.save_picks({key: None for key in self.selected_keys()}, stay=True)

    def open_rule(self, row=None):
        """row: the one that was double-clicked ('' for the heading), which is not always the first one selected."""
        if row == "":
            return
        c = self.results()["controls"].get(row) if row else next(iter(self.selected()), None)
        if not c:
            return select_first(self, "a result in the list")
        rule = self.app.rule_by_id(c["rule_id"]) if c["rule_id"] else None
        control = self.app.index.get(c["stig_id"], {}).get("controls", {}).get(c["vuln_id"])
        if not rule or not control:
            return messagebox.showinfo("Open rule", "No rule checks this one." if not c["rule_id"] else
                                       "The rule or its STIG is no longer in the tool.")
        RuleEditor.open(self.app, c["stig_id"], control, rule, self.app.reload)

    def too_soon(self):
        """The second click of a double click would act on the next result, which nobody has looked at."""
        now, before = time.monotonic(), getattr(self, "last_saved", -9)
        if now - before >= 0.5:
            return False
        self.last_saved = now  # (a key held down never gets through)
        self.hint("NOT applied: that was right after the last one. Look at this result, then Apply again.")
        return True

    def save_picks(self, picks, stay=False, undo=False):
        """Returns True when they were saved."""
        gid = self.group_var.get()
        order = [k for k in self.res_tree.get_children()]
        if not self.app.decide(gid, picks, {k: self.tokens.get((gid, k)) for k in picks}):
            return
        controls = self.results()["controls"]
        self.last_apply = self.app.run["id"], gid, {
            k: (v, controls[k]["recommended"], controls[k].get("token")) for k, v in self.app.replaced.items()}
        texts = {p[1] for p in picks.values() if isinstance(p, tuple) and p[1]}
        if len(texts) == 1:
            self.last_comment = texts.pop()
        for key in picks:
            if not undo:  # (what was typed since is not what is taken back)
                self.pending.pop((gid, key), None)
            self.tokens.pop((gid, key), None)
        if not undo:
            self.several.pop(self.many, None)
        for gid2, keys in list(self.several):  # each of them was applied by itself since
            if gid2 == gid and keys & set(picks) and not undo:
                left = frozenset(keys - set(picks))
                value = self.several.pop((gid2, keys))
                if len(left) > 1:
                    self.several.setdefault((gid2, left), value)
                elif left:  # one result: its text is shown when it is selected by itself
                    one, = left
                    final, text, then = self.pending.get((gid2, one), (None, "", value[2].get(one)))
                    if text == (controls.get(one, {}).get("reviewer_comment") or "").strip():
                        text = ""  # (only a result was picked for it alone)
                    self.pending[gid2, one] = (final or (None if value[0] == self.KEEP else value[0]),
                                               "\n".join(dict.fromkeys(x for x in (text, value[1]) if x)), then)
        self.shown, self.many = None, None
        # On to the next result: the first one after the last that was applied
        after = order[max((order.index(k) for k in picks if k in order), default=-1) + 1:]
        self.res_tree.selection_set([])
        self.show_results()
        nxt = next((k for k in after if self.res_tree.exists(k)), None) or \
            next((k for k in reversed(order) if self.res_tree.exists(k)), None)
        if nxt:
            here = [k for k in picks if self.res_tree.exists(k)] if stay else []
            nxt = here[0] if here else nxt
            self.last_saved = time.monotonic()
            self.res_tree.selection_set(nxt)
            self.res_tree.focus(nxt)
            # after any sorting; and only now is the next result to be seen, however slow the screen is
            self.after_idle(lambda: (self.res_tree.exists(nxt) and self.res_tree.see(nxt), self.update_idletasks(),
                                     setattr(self, "last_saved", time.monotonic())))
            self.comment.focus_set()
        else:
            (self.res_find if self.res_search.get().strip() else self.next_btn if self.next_btn.winfo_manager() else
             self.write_btn).focus_set()
        return True

    def write(self, all_groups):
        run = self.app.run
        if not run or not run.get("results"):
            return messagebox.showinfo("Write", "Nothing to write - import and assess a SolarWinds output first.")
        reviewer = self.reviewer.get().strip()
        if not reviewer:
            self.after_idle(self.reviewer_box.focus_set)
            return messagebox.showerror("Reviewer", "Type your full name in 'Reviewer (full name)'. It is written into "
                                                    "the checklist as the person who reviewed these results.")
        store.save_my_view({"reviewer": reviewer})
        self.remember_unapplied()
        self.refresh()  # with what teammates decided meanwhile
        run = self.app.run
        if self.unapplied_count() and not messagebox.askyesno(
                "Changes not applied", f"{self.unapplied_count()} result(s) have a final result or comment you changed "
                                       "but did not Apply: " + self.unapplied_names() + ". Those changes will NOT be "
                                       "in the checklist. (Show: Typed but not applied lists them.)\n\n"
                                       "Write anyway?", icon="warning", default="no"):
            return
        groups = sorted(run["results"]) if all_groups else [self.group_var.get()]
        gone = [g for g in groups if not assess.find_group(self.app.groups_db, g)]
        if gone:
            return messagebox.showerror("Write", f"The device group {', '.join(gone)} was deleted, so its STIGs are not "
                                                 "known. Click 'Re-run now' first.")
        fmt = self.app.output_format
        summary = [f"Format: {checklist.FORMAT_LABELS[fmt]}", ""]
        for gid in groups:
            summary.append(f"{gid}:")
            again = sum(1 for c in run["results"][gid]["controls"].values() if assess.review_reasons(c))
            if again:
                summary.append(f"   {again} result(s) still have to be CONFIRMED AGAIN (the STIG text or the result "
                               "changed since they were reviewed).")
            not_auto = sum(1 for c in run["results"][gid]["controls"].values()
                           if not c["rule_id"] and c["final"] is None)
            if not_auto:
                summary.append(f"   {not_auto} check(s) not automated - left as they are in the blank checklist "
                               "(usually Not Reviewed). Assess them in STIG Viewer afterwards.")
            per = {}
            for c in run["results"][gid]["controls"].values():
                per.setdefault(c["family"], {}).setdefault(assess.label(c["final"]), 0)
                per[c["family"]][assess.label(c["final"])] += 1
            cov = {r["short"]: r for r in run.get("coverage", {}).get(gid, [])}
            group = assess.find_group(self.app.groups_db, gid) or {"stigs": []}
            for stig_id in group["stigs"]:
                name = self.app.short(stig_id)
                r = cov.get(name)
                head = f"   {name}: {r['automated']}/{r['total']} automated" if r else f"   {name}:"
                if fmt not in store.templates_for(stig_id):
                    head += f"  - NO {checklist.FORMAT_LABELS[fmt]} FILE, will be skipped"
                summary.append(head)
                summary.append("      " + ", ".join(f"{v} {k}" for k, v in sorted(per.get(name, {}).items())))
        if len(groups) > 2:  # a message box taller than the screen has no buttons to click
            every = [c for g in groups for c in run["results"][g]["controls"].values()]
            totals = [f"Format: {checklist.FORMAT_LABELS[fmt]}", f"{len(groups)} device groups",
                      f"{sum(1 for c in every if assess.needs_decision(c))} result(s) still need a decision",
                      f"{sum(1 for c in every if c['final'] is None)} check(s) not automated"]
            no_file = sorted({self.app.short(s) for g in groups for s in assess.find_group(
                self.app.groups_db, g)["stigs"] if fmt not in store.templates_for(s)})
            if no_file:
                totals.append("No file in this format, will be skipped: " + ", ".join(no_file[:8]))
            summary = totals
        undecided = {g: sum(1 for c in run["results"][g]["controls"].values() if assess.needs_decision(c)) for g in groups}
        n = sum(undecided.values())
        missing = sorted({self.app.short(s) for g in groups for s in assess.find_group(self.app.groups_db, g)["stigs"]
                          if fmt not in store.templates_for(s)})
        stop = []
        stale = assess.out_of_date({**run, "results": {g: run["results"][g] for g in groups}}, self.app.groups_db,
                                   self.app.rules_db, self.app.index)
        stale = stale["checks"] or stale["devices"]
        if stale:
            stop.append("STOP: rules or groups were changed after these results were made, so they may be wrong. Choose No and "
                        "click 'Re-run now' first (nothing is collected again).")
        if n:
            stop.append(f"STOP: {n} result(s) still need a decision" + (" (" + ", ".join(
                f"{g}: {x}" for g, x in list(undecided.items())[:6] if x) + ")" if len(groups) > 1 else "")
                + ". Choose No to go back and finish them (Show: Needs your decision).")
        if missing:
            stop.append(f"NOT written: {', '.join(missing[:6])}. The blank {checklist.FORMAT_LABELS[fmt]} file was never "
                        "imported (1 Checklists, on the left).")
        if missing and not any(fmt in store.templates_for(s) for g in groups for s in assess.find_group(self.app.groups_db, g)["stigs"]):
            return messagebox.showerror("Nothing to write", f"The tool is set to write {checklist.FORMAT_LABELS[fmt]} files, and no "
                                        f"blank file of that kind was imported for {', '.join(missing[:6])}.\n\nImport one (1 "
                                        "Checklists, on the left), or change Team settings > Checklist output format.")
        lost = [d["host"] for d, group, *_ in self.device_rows() if not group]
        if lost:
            summary = [f"NOT in any checklist, because in no group: {', '.join(lost[:6])}"
                       + (f" and {len(lost) - 6} more" if len(lost) > 6 else "")
                       + ". If one belongs here: No, then 'Show devices' > 'Change group of selected devices...'.", ""] + summary
        question = "Write an unfinished copy anyway?" if n or stale else "Write the other checklists anyway?" if missing else \
            "Write the checklists?"
        if not messagebox.askyesno("Not finished" if stop else "Write the checklists", "\n\n".join(stop + [question])
                                   + "\n\n" + "\n".join(summary)
                                   + ("" if n else f"\n\nBy continuing, {reviewer} confirms these results were reviewed."),
                                   **({"icon": "warning", "default": "no"} if stop else {})):
            return
        report, folders, failed, unfinished = [], [], [], []
        with busy(self):
            for gid in groups:
                try:
                    folder, ok, msgs = assess.write_package(run, gid, reviewer, self.app.groups_db,
                                                            self.app.rules_db, fmt, self.app.settings["text_placement"])
                except (ValueError, OSError) as e:
                    failed.append(f"{gid}: NOT WRITTEN - {e}")
                    continue
                report += msgs + [""]
                folders.append(folder)
                unfinished += [gid] if folder.name.endswith("_REVIEW_REQUIRED") else []
                self.wrote.pop((run["id"], gid), None)
                self.wrote[run["id"], gid] = (self.fingerprint(gid), ok and not folder.name.endswith("_REVIEW_REQUIRED"))
        store.save_my_view({"wrote": [[*key, *value] for key, value in list(self.wrote.items())[-100:]]})
        if failed:
            messagebox.showerror("Write", "\n\n".join(x[:600] for x in failed[:5])
                                 + (f"\n\n{len(folders)} other package(s) were written." if folders else ""))
            report = failed + [""] + report
        if not folders:
            return
        ext = ".cklb" if fmt == "cklb" else ".ckl"
        files = [f for folder in folders for f in sorted(folder.glob(f"*{ext}"))]
        where = folders[0] if len(folders) == 1 else store.paths.output
        review = [f.name for f in folders if f.name.endswith("_REVIEW_REQUIRED")]
        text = (f"Last written {store.now()[:16].replace('T', ' ')}: {len(files)} checklist(s)"
                + (f" (NOT written: {', '.join([x.split(':')[0] for x in failed][:3] + missing[:3])})" if missing or failed else "") + " in "
                + (folders[0].name if len(folders) == 1 else f"{len(folders)} folders under {where}")
                + (("  - not finished" + (f": {', '.join(unfinished[:5])}" if len(folders) > 1 else "")) if review else ""))
        lacks = {g for g in groups if any(fmt not in store.templates_for(s) for s in assess.find_group(self.app.groups_db, g)["stigs"])}
        for gid in groups:
            if (run["id"], gid) in self.wrote and not any(x.startswith(f"{gid}: ") for x in failed):
                self.where[run["id"], gid] = [str(where), text, "warn" if gid in unfinished or gid in lacks or failed else "good"]
        store.save_my_view({"wrote_where": [[*key, *value] for key, value in list(self.where.items())[-100:]]})
        self.show_results()  # with the 'Last written' line
        if not (missing or review or failed):
            return  # all is well: the green line says it, with its 'Open folder'
        head = ([f"NOT written: {', '.join(missing)} - the blank {checklist.FORMAT_LABELS[fmt]} file was never imported.", ""]
                if missing else []) + [f"Written to:\n{where}", "",
                f"{len(files)} checklist file(s):"] + [f"   {f.parent.name if len(folders) > 1 else ''}"
                                                       f"{'/' if len(folders) > 1 else ''}{f.name}" for f in files]
        if review:
            every = [c for g in groups for c in run["results"][g]["controls"].values()]
            blank = sum(1 for c in every if not c["rule_id"] and c["final"] is None)
            other = sum(1 for c in every if c["rule_id"] and c["final"] == "not_reviewed" and not assess.needs_decision(c))
            head += ["", "Still to do (that is why the folder name ends in _REVIEW_REQUIRED):"]
            head += [f"   {n} result(s) need your decision: here, step 3"] if n else []
            head += [f"   {other} check(s) are Not Reviewed: collect that device again, or check it by hand"] if other else []
            head += [f"   {blank} check(s) have no rule: open the files in STIG Viewer and answer them there"] if blank else []
        report = [x for x in report if not x.startswith(("Package written to", "Package marked", "NOT WRITTEN:"))
                  and not x.endswith("still Not Reviewed.")]
        report = ["Details:", *report] if any(report) else []
        if len(head) + len(report) > 30:
            ImportReport(self, "\n".join(head) + "\n\n" + "\n".join(report), title="Written, but not complete")
        elif messagebox.askyesno("Written, but not complete", "\n".join(head) + "\n\n" + "\n".join(report)
                                 + "\nOpen the folder now?", parent=self):
            open_folder(where)


# ---------------------------------------------------------------- 6. hardening script

class HardenTab(ttk.Frame):
    def __init__(self, nb, app):
        super().__init__(nb)
        self.app = app
        help_label(self, "Optional. These scripts CHANGE the configuration of your switches. Try them on one device "
                         "first. Only fix commands marked reviewed are used (4 Fix commands, on the left).",
                   more="LOW IMPACT (banners, logging, archive, timestamps, legacy services) and IMPACTFUL (AAA, SSH, "
                        "vty access, ports, STP, SNMP, routing) are always two separate scripts. A fix that cannot be "
                        "complete, because a site value is not set or a port is not labelled, is left out and listed.")
        top = ttk.Frame(self)
        top.pack(fill="x", padx=6)
        which = ttk.Frame(top)
        which.grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(which, text="Group:").pack(side="left")
        self.group_var = tk.StringVar()
        self.group_box = ttk.Combobox(which, textvariable=self.group_var, state="readonly", width=28)
        self.group_box.pack(side="left", padx=4)
        self.mode = tk.StringVar(value="run")
        ttk.Radiobutton(top, text="From the current run: per device, only the checks that are Open on it",
                        variable=self.mode, value="run").grid(row=1, column=0, columnspan=3, sticky="w", pady=(6, 0))
        ttk.Radiobutton(top, text="Baseline: the SAME script for every device in the group, finding or not",
                        variable=self.mode, value="baseline").grid(row=2, column=0, columnspan=3, sticky="w")
        b = ttk.Frame(top)
        b.grid(row=4, column=0, columnspan=3, sticky="w", pady=6)
        ttk.Button(b, text="Generate scripts", command=self.generate, style="Accent.TButton").pack(side="left")
        ttk.Button(b, text="Open hardening folder",
                   command=lambda: open_folder(store.paths.output / "hardening")).pack(side="left", padx=6)
        self.values_btn = ttk.Button(b, text="Set the missing site values...", command=self.set_values)
        self.info = fit_text(ttk.Label(self, text="", foreground=HEADING))
        self.info.pack(fill="x", padx=8)
        pane = ttk.PanedWindow(self, orient="horizontal")
        pane.pack(fill="both", expand=True, padx=6, pady=6)
        lf, self.files = make_tree(pane, [("file", "Script", 200), ("kind", "Kind", 110), ("n", "Checks", 65)], height=12)
        pane.add(lf, weight=1)
        color_tags(self.files, {"out": "warn"})
        self.files.bind("<<TreeviewSelect>>", lambda e: self.preview_selected())
        self.preview = config_wrap(ScrolledText(pane, font=MONO))
        text_set(self.preview, "", readonly=True)
        pane.add(self.preview, weight=3)
        PaneKeeper(pane, [0.25])
        self.paths = {}
        empty_hint(self.files, "No scripts yet. Choose a group, then click 'Generate scripts'.")

    def refresh(self):
        ids = [g["id"] for g in self.app.groups_db.get("groups", [])]
        self.group_box["values"] = ids
        if self.group_var.get() not in ids:
            self.group_var.set(ids[0] if ids else "")

    def generate(self):
        gid = self.group_var.get()
        group = assess.find_group(self.app.groups_db, gid)
        if not group:
            return messagebox.showinfo("Hardening", "Create a device group first (2 Device groups, on the left).")
        if self.mode.get() == "run" and gid in (self.app.run or {}).get("results", {}):
            date, days = harden.evidence_age(self.app.run)
            if days >= 7 and not messagebox.askyesno(
                    "Old device output", f"The device output in this run is {days} days old ({date}). Ports may have "
                    "been moved or relabelled since, and the scripts would change the ports as they were then.\n\n"
                    "Collecting again first is safer. Generate anyway?", icon="warning", default="no"):
                return
        self.files.delete(*self.files.get_children())  # never another group's scripts under a message about this one
        self.paths = {}
        with busy(self):
            self.app.load_data()  # with the fixes teammates reviewed or withdrew meanwhile
            self._generate(gid, group)

    missing = ()  # site values the scripts made last still need

    def set_values(self):
        SiteValuesDialog(self.app, pick=self.missing[0] if self.missing else None)

    def _generate(self, gid, group):
        if self.mode.get() == "run":
            run = self.app.run
            if not run or gid not in run.get("results", {}):
                return messagebox.showinfo("Hardening", f"The current assessment run has no results for {gid}. "
                                                        "Import and review it on the Assessment page, or "
                                                        "choose Baseline.")
            folder, written, skipped = harden.generate_from_run(run, gid, self.app.rules_db,
                                                                harden.site_values(self.app.settings))
        else:
            folder, written, skipped = harden.generate_baseline(group, self.app.rules_db, self.app.index,
                                                                values=harden.site_values(self.app.settings))
        self.missing = sorted({v for x in skipped for v in x["values"]})
        settable = [v for v in self.missing if not v.endswith("INTERFACE")]
        self.missing = settable or self.missing
        if self.missing:
            self.values_btn.pack(side="left")
        else:
            self.values_btn.pack_forget()
        out = ""
        if skipped:
            out = f"   {len(skipped)} check(s) with fix commands were LEFT OUT - see the NOT_INCLUDED file(s)."
            if self.missing:
                out += (" Site values not set: " + ", ".join(f"<{v}>" for v in self.missing[:8])
                        + (f" and {len(self.missing) - 8} more" if len(self.missing) > 8 else "") + ".")
        self.files.delete(*self.files.get_children())
        self.paths = {}

        def parts(path):  # (the kind is the end of a long name, which is what a narrow list cuts off)
            kind = next((k for k in ("LOW_IMPACT", "IMPACTFUL", "NOT_INCLUDED") if path.stem.endswith("_" + k)), "")
            return (path.stem[:-len(kind) - 1], kind.replace("_", " ").capitalize()) if kind else (path.name, "")
        for path, n in written:
            self.paths[str(path)] = path
            self.files.insert("", "end", iid=str(path), values=(*parts(path), n))
        for path in sorted(folder.glob("*_NOT_INCLUDED.txt")):
            self.paths[str(path)] = path
            self.files.insert("", "end", iid=str(path), tags=("out",), values=(*parts(path), "-"))
        if written:
            n = sum(1 for c in self.app.run["results"][gid]["controls"].values() if c["final"] == "open"
                    and assess.needs_decision(c)) if self.mode.get() == "run" else 0
            self.info.configure(foreground=BAD, text=f"{len(written)} script(s) written to {folder}. They CHANGE "
                                "switches: read them, then try ONE device first."
                                + (f" {n} Open result(s) have not been reviewed by anyone yet." if n else "") + out)
        else:
            what = "checks" if self.mode.get() == "baseline" else "Open checks"
            self.info.configure(foreground=HEADING, text=f"No scripts written: no {what} with fix commands that are ready to use." + out)
            text_set(self.preview, "", readonly=True)
        empty_hint(self.files, "No scripts written.")
        if self.files.get_children():
            self.files.selection_set(self.files.get_children()[0])

    def preview_selected(self):
        sel = self.files.selection()
        if sel:
            text_set(self.preview, self.paths[sel[0]].read_text(encoding="utf-8"), readonly=True)
