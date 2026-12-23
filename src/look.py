"""How the tool looks: every colour, font, picture and widget style, drawn with the Python standard library only.

Tk's 'clam' theme is the base. The rounded parts (buttons, boxes, ticks, scrollbars) and the icons are small pictures
painted here when the tool starts, so there are no picture files and nothing to install.
"""
import base64
import functools
import struct
import tkinter as tk
import zlib
from tkinter import font as tkfont
from tkinter import ttk

# ---------------------------------------------------------------- design: every colour and font of the tool

UI_FONT, STRONG = ("Segoe UI", 10), ("Segoe UI Semibold", 10)
SUBTITLE, TITLE = ("Segoe UI Semibold", 11), ("Segoe UI Semibold", 13)
MONO = ("Consolas", 10)
PAGE = ("Segoe UI Semibold", 15)

# name: (light, dark). use_look() makes each one a name of this module, e.g. look.INK
COLOURS = {
    "BG": ("#eceef1", "#1f2227"),              # the page
    "FIELD": ("#f9fafb", "#272b31"),           # lists, text boxes, buttons
    "SIDE_BG": ("#dfe3e8", "#191c20"),         # sidebar
    "HERE_BG": ("#cdd6e1", "#2c343e"),         # the page you are on, in the sidebar
    "HOVER": ("#e8f0f9", "#323840"),           # control under the mouse
    "PRESSED": ("#d2d9e2", "#3a4149"),
    "BORDER": ("#c6ccd5", "#3d444d"),
    "EDGE": ("#7f8995", "#6f7885"),            # the outline of a control: strong enough to see where to click
    "RING": ("#6f7883", "#8b94a0"),            # the outline of a tick box
    "ACCENT": ("#0060b5", "#62b0f5"), "ACCENT_HOVER": ("#1670c0", "#7cbef8"), "ACCENT_PRESSED": ("#004a87", "#4d9fe6"),
    "ON_ACCENT": ("#ffffff", "#10202f"),       # text and marks on a strong colour
    "INK": ("#22252a", "#e4e7eb"), "MUTED": ("#50565e", "#a8b0ba"), "HEADING": ("#1b4a80", "#8fc1f5"),
    "FAINT": ("#767c85", "#79818c"),           # text of a control that cannot be used now
    "OFF": ("#d3d8df", "#363c44"), "OFF_INK": ("#6b727c", "#8d95a0"),  # a main button that cannot be used now
    "GOOD": ("#17691a", "#74d07a"), "BAD": ("#ab001f", "#ff9499"), "WARN": ("#7a4800", "#f0bb60"),
    "OTHER": ("#633a96", "#caa5f3"),
    "GOOD_BG": ("#d8eed7", "#1f3a25"), "BAD_BG": ("#f8dadd", "#4b272b"), "WARN_BG": ("#faebbd", "#43371c"),
    "NOTE_BG": ("#cbdff5", "#28435f"), "INFO_BG": ("#dce8f5", "#233345"), "QUIET_BG": ("#e2e5ea", "#2b2f36"),
    "HEAD_BG": ("#d9dee5", "#383f48"),         # the headings of a list
    "GROUP_BG": ("#e2e8f0", "#333a43"), "SUBGROUP_BG": ("#eef1f5", "#2d3239"), "STRIPE": ("#f1f3f6", "#2b2f36"),
    "CHOSEN": ("#c6dcf4", "#2a4562"), "PICKED": ("#b3d2f0", "#335d8a"),  # the selected row, selected text
    "THUMB": ("#aab2bd", "#4e5661"), "THUMB_HOVER": ("#828a95", "#6b7480"), "THUMB_PRESSED": ("#656d78", "#8b94a0"),
    "WARN_DOT": ("#ad6700", "#f0b24a"), "QUIET_DOT": ("#727983", "#8b94a0"),  # markers
    "DEL_BG": ("#f7c3c3", "#6b3036"), "INS_BG": ("#b4e6b0", "#25532d"),       # comparing two texts
    "FINDING_BG": ("#fbddb0", "#5a4522"), "FOUND_BG": ("#f7e962", "#6d6214"),  # words in the STIG text
}
# The lines of a sample that a rule looked at
SAMPLE = {"match": ("#b4e6b0", "#25532d"), "problem": ("#f9b1b1", "#74333a"), "section": ("#c6dafa", "#2b4970"),
          "skipped": ("#dcdee1", "#3a4048")}
HIGHLIGHT, RESULT_COLOR = {}, {}
LOOKS = {"light": "Light", "dark": "Dark"}


def use_look(name):
    """Choose the colours. They are read when a window is built, so this comes before the first one."""
    n = 1 if name == "dark" else 0
    globals().update({key: pair[n] for key, pair in COLOURS.items()}, LOOK="dark" if n else "light")
    HIGHLIGHT.update({key: pair[n] for key, pair in SAMPLE.items()})
    RESULT_COLOR.update(not_a_finding=GOOD, open=BAD, not_applicable=MUTED, not_reviewed=WARN)


use_look("light")

# The marker in front of a row (see draw_marker): a different shape for each meaning, not only a different colour
STATUS_ROW = {"open": "bad", "not_a_finding": "good", "not_applicable": "none", "not_reviewed": "warn", "manual": "empty",
              "changed": "changed", "expected": "expected", "again": "warn"}
STATE_ROW = {"Needs rule": "empty", "Draft": "draft", "Active": "good", "STIG changed - review": "warn",
             "Manual only": "none"}

# ---------------------------------------------------------------- pictures

def text_scale(widget):
    """How much larger than on a normal (96 dpi) screen text is drawn."""
    return max(1.0, float(widget.tk.call("tk", "scaling")) / (96 / 72))


def png_image(width, height, rows):
    """A PNG picture from raw rows: each one a zero byte, then red, green, blue, opacity for every pixel."""
    def chunk(name, content):
        return struct.pack(">I", len(content)) + name + content + struct.pack(">I", zlib.crc32(name + content))
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
    return base64.b64encode(png)


def box(x0, y0, x1, y1, radius, colour):
    """A layer of a picture: a filled box with round corners."""
    return "box", (x0, y0, x1, y1, radius), colour


def line(points, width, colour):
    """A layer of a picture: a line through these points, with round ends."""
    return "line", (tuple(points), width), colour


def edge_of(kind, spec):
    """The function (x, y) -> how far outside the shape that point is (inside: less than 0)."""
    if kind == "box":
        x0, y0, x1, y1, radius = spec
        cx, cy, hx, hy = (x0 + x1) / 2, (y0 + y1) / 2, (x1 - x0) / 2 - radius, (y1 - y0) / 2 - radius

        def outside(x, y):
            dx, dy = abs(x - cx) - hx, abs(y - cy) - hy
            return (max(dx, 0) ** 2 + max(dy, 0) ** 2) ** .5 + min(max(dx, dy), 0) - radius
        return outside
    points, width = spec
    parts = [(a, b, c - a, d - b) for (a, b), (c, d) in zip(points, points[1:])]

    def outside(x, y):
        best = 1e9
        for a, b, dx, dy in parts:
            s = max(0, min(1, ((x - a) * dx + (y - b) * dy) / ((dx * dx + dy * dy) or 1)))
            best = min(best, (x - a - s * dx) ** 2 + (y - b - s * dy) ** 2)
        return best ** .5 - width / 2
    return outside


@functools.lru_cache(maxsize=None)
def drawn(width, height, layers, under):
    layers = [(edge_of(kind, spec), [int(c[k:k + 2], 16) for k in (1, 3, 5)]) for kind, spec, c in layers]
    start = (*(int(under[k:k + 2], 16) for k in (1, 3, 5)), 1) if under else (0, 0, 0, 0)
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            r, g, b, a = start
            for outside, colour in layers:
                part = min(1, max(0, .5 - outside(x + .5, y + .5)))
                if part:
                    rest = a * (1 - part)
                    whole = part + rest
                    r, g, b = ((n * part + o * rest) / whole for n, o in zip(colour, (r, g, b)))
                    a = whole
            rows += bytes((round(r), round(g), round(b), round(a * 255)))
    return png_image(width, height, bytes(rows))


def paint(root, width, height, layers, under=None):
    """Draw the layers over each other, with smooth edges. under: the colour behind it. Tk draws a picture without
    see-through parts much faster, which counts over a remote desktop."""
    return tk.PhotoImage(master=root, format="png", data=drawn(width, height, tuple(layers), under))


ICONS = {  # lines through points, on a field of 20 x 20
    "assess": [[(5, 4), (4, 4), (4, 17), (16, 17), (16, 4), (15, 4)], [(8, 2.5), (12, 2.5), (12, 5.5), (8, 5.5), (8, 2.5)],
               [(7, 11), (9, 13), (13, 8.5)]],
    "harden": [[(10, 2.5), (16, 5), (16, 10), (14, 14), (10, 17.5), (6, 14), (4, 10), (4, 5), (10, 2.5)],
               [(7.5, 10), (9.5, 12), (12.8, 7.8)]],
    "checklists": [[(12, 2.5), (5, 2.5), (5, 17.5), (15.5, 17.5), (15.5, 6), (12, 2.5), (12, 6), (15.5, 6)],
                   [(8, 10), (12.5, 10)], [(8, 13.5), (12.5, 13.5)]],
    "groups": [[(3, 3), (17, 3), (17, 8), (3, 8), (3, 3)], [(3, 12), (17, 12), (17, 17), (3, 17), (3, 12)],
               [(6, 5.5), (6.1, 5.5)], [(6, 14.5), (6.1, 14.5)], [(10, 5.5), (14, 5.5)], [(10, 14.5), (14, 14.5)]],
    "queue": [[(3, 5), (4.5, 6.5), (7, 3.5)], [(10, 5), (17, 5)], [(3, 14), (4.5, 15.5), (7, 12.5)], [(10, 14), (17, 14)]],
    "fixes": [[(2.5, 4), (17.5, 4), (17.5, 16), (2.5, 16), (2.5, 4)], [(5.5, 8), (8, 10), (5.5, 12)], [(10, 12.5), (14, 12.5)]],
}


def icon(widget, name, colour):
    root = widget._root()
    if not hasattr(root, "icons"):
        root.icons = {}
    if (name, colour) not in root.icons:
        k = text_scale(widget)
        size = round(20 * k)
        root.icons[name, colour] = paint(root, size, size, [
            line([(x * k, y * k) for x, y in points], 1.5 * k, colour) for points in ICONS[name]])
    return root.icons[name, colour]


def app_icon(root):
    """The picture of the tool in the title bar and the taskbar: the shield of the Harden page, white on blue."""
    sizes = []
    for n in (16, 20, 24, 32, 48):
        k = n / 20
        shield = [(x * k, y * k) for x, y in ((10, 3), (15.5, 5.2), (15.5, 10), (13.8, 13.8), (10, 17), (6.2, 13.8),
                                              (4.5, 10), (4.5, 5.2), (10, 3))]
        tick = [(x * k, y * k) for x, y in ((7.3, 9.9), (9.3, 11.9), (12.9, 7.6))]
        sizes.append(paint(root, n, n, [box(0, 0, n, n, n * .2, "#0060b5"), line(shield, 1.5 * k, "#ffffff"),
                                        line(tick, 1.9 * k, "#ffffff")]))
    root.app_icon = sizes  # Tk forgets a picture nobody holds on to
    try:
        root.iconphoto(True, *reversed(sizes))
    except tk.TclError:
        pass  # the feather of Tk stays


def draw_marker(widget, kind, gap=0):
    """A small round marker as an image (gap: empty space after it). Drawn here, with smooth edges, so no picture
    files are needed."""
    root = widget._root()
    if not hasattr(root, "markers"):
        root.markers = {}
    if (kind, gap) in root.markers:
        return root.markers[kind, gap]
    colour, filled, strokes = {
        "good": (GOOD, True, [(.29, .52, .44, .67), (.44, .67, .72, .35)]),       # tick
        "bad": (BAD, True, [(.33, .33, .67, .67), (.67, .33, .33, .67)]),         # cross
        "warn": (WARN_DOT, True, [(.5, .25, .5, .55), (.5, .74, .5, .75)]),      # exclamation mark
        "none": (QUIET_DOT, True, [(.3, .5, .7, .5)]),                            # dash
        "changed": (OTHER, True, [(.5, .3, .5, .7), (.3, .5, .7, .5)]),           # plus
        "expected": (BAD, False, [(.36, .36, .64, .64), (.64, .36, .36, .64)]),   # cross in a ring
        "draft": (ACCENT, False, [(.4, .5, .6, .5), (.5, .4, .5, .6)]),        # dot in a ring
        "empty": (RING, False, []),                                          # ring
        "blank": ("#ffffff", None, []),                                           # keeps names lined up
        "info": (ACCENT, True, [(.5, .27, .5, .28), (.5, .46, .5, .74)]),         # the letter i
        "now": (ACCENT, True, [(.42, .3, .62, .5), (.62, .5, .42, .7)]),          # arrow
    }[kind]
    size, fine = int(round(15 * text_scale(widget))), 4
    pairs = [(int(colour[k:k + 2], 16), int((ON_ACCENT if filled else FIELD)[k:k + 2], 16)) for k in (1, 3, 5)]

    def near(x, y, line):
        x1, y1, x2, y2 = line
        dx, dy = x2 - x1, y2 - y1
        s = max(0, min(1, ((x - x1) * dx + (y - y1) * dy) / (dx * dx + dy * dy)))
        return (x - x1 - s * dx) ** 2 + (y - y1 - s * dy) ** 2 < .066 ** 2
    data = b""
    for row in range(size):
        data += b"\0"
        for col in range(size):
            shape = mark = 0
            for a in range(fine):
                for b in range(fine):
                    x, y = (col + (b + .5) / fine) / size, (row + (a + .5) / fine) / size
                    away = ((x - .5) ** 2 + (y - .5) ** 2) ** .5
                    if away < .48 and filled is not None:
                        on = any(near(x, y, line) for line in strokes)
                        shape += 1
                        mark += on if filled else not on and away <= .38
            part = mark / shape if shape else 0
            data += bytes(int(c + (m - c) * part) for c, m in pairs) + bytes([shape * 255 // fine ** 2])
        data += bytes(4 * gap)

    root.markers[kind, gap] = tk.PhotoImage(master=root, format="png", data=png_image(size + gap, size, data))
    return root.markers[kind, gap]


def draw_tick(widget, on, warn=False):
    """The tick box of a row as an image, the same as every other tick box (warn: an exclamation mark after it)."""
    root = widget._root()
    if not hasattr(root, "ticks"):
        root.ticks = {}
    if (on, warn) not in root.ticks:
        k = text_scale(widget)
        n, x, one = round(16 * k), round(24 * k), max(1, round(k))
        layers = [box(0, 0, n, n, 3 * k, ACCENT if on else RING), box(one, one, n - one, n - one, 2 * k, ACCENT if on else FIELD)]
        if on:
            layers.append(line([(n * .24, n * .52), (n * .43, n * .7), (n * .77, n * .32)], 1.7 * k, ON_ACCENT))
        if warn:
            layers += [box(x, 0, x + n, n, n / 2, WARN_DOT), line([(x + n / 2, n * .26), (x + n / 2, n * .55)], 2 * k, ON_ACCENT),
                       line([(x + n / 2, n * .74), (x + n / 2, n * .75)], 2 * k, ON_ACCENT)]
        root.ticks[on, warn] = paint(root, x + n, n, layers)
    return root.ticks[on, warn]


# ---------------------------------------------------------------- widget styles

def apply_theme(root):
    """The look of every widget. Needs only what comes with Tk."""
    style = ttk.Style(root)
    style.theme_use("clam")
    k = text_scale(root)
    px = lambda n: int(round(n * k))
    root.configure(background=BG)
    for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkCaptionFont", "TkIconFont", "TkTooltipFont"):
        try:
            tkfont.nametofont(name).configure(family=UI_FONT[0], size=UI_FONT[1])
        except tk.TclError:
            pass
    tkfont.nametofont("TkHeadingFont").configure(family=STRONG[0], size=STRONG[1])
    style.configure(".", background=BG, foreground=INK, font=UI_FONT, bordercolor=BORDER, lightcolor=BG, darkcolor=BG,
                    troughcolor=BG, focuscolor=ACCENT, selectbackground=PICKED, selectforeground=INK,
                    insertcolor=INK, fieldbackground=FIELD)
    style.map(".", background=[], foreground=[("disabled", FAINT)])
    pictures = root.pictures = []  # Tk forgets a picture nobody holds on to

    def shape(fill, edge=None, radius=4, thick=1, inner=None, size=(32, 20), under=BG):
        """A box with round corners that Tk stretches: the corners stay as they are."""
        w, h = px(size[0]), px(size[1])
        radius, thick, layers = min(px(radius), h / 2), max(1, px(thick)), []
        if edge:
            layers.append(box(0, 0, w, h, radius, edge))
        inset = thick if edge else 0
        layers.append(box(inset, inset, w - inset, h - inset, max(radius - inset, 0), inner or fill))
        if inner:  # a second line between the edge and the inside
            layers.append(box(inset + px(1), inset + px(1), w - inset - px(1), h - inset - px(1), max(radius - inset - 1, 0), fill))
        pictures.append(paint(root, w, h, layers, under))
        return pictures[-1]

    def corners(picture, size):
        """How much of a picture is not stretched. At least one pixel in the middle is left: with less than none, Tk never
        ends filling the middle, and the whole tool freezes (at 125 % and 150 % on Windows)."""
        return max(min(size, (min(picture.width(), picture.height()) - 1) // 2), 0)

    def stretch(name, plain, *states, radius=4, padding=0, sticky="nswe"):
        style.element_create(name, "image", plain, *states, border=corners(plain, px(radius) + 1), padding=padding,
                             sticky=sticky)

    # buttons
    stretch("Flat.button", shape(FIELD, EDGE), ("disabled", shape(QUIET_BG, BORDER)), ("pressed", shape(PRESSED, EDGE)),
            ("selected", shape(NOTE_BG, ACCENT)), ("focus", shape(FIELD, ACCENT, thick=2)), ("active", shape(HOVER, EDGE)))
    stretch("Accent.button", shape(ACCENT), ("disabled", shape(OFF)), ("pressed", shape(ACCENT_PRESSED)),
            ("focus", shape(ACCENT, INK, thick=1, inner=BG)), ("active", shape(ACCENT_HOVER)))
    for name, part, pad in (("TButton", "Flat.button", (10, 4)), ("Accent.TButton", "Accent.button", (12, 4))):
        style.layout(name, [(part, {"sticky": "nswe", "children": [("Button.padding", {"sticky": "nswe", "children": [
            ("Button.label", {"sticky": "nswe"})]})]})])
        style.configure(name, padding=[px(n) for n in pad], anchor="center", width=-7)
    style.configure("Accent.TButton", foreground=ON_ACCENT, font=STRONG)
    style.map("Accent.TButton", foreground=[("disabled", OFF_INK)])

    # dropdowns and text boxes
    def arrow(points, colour, under=FIELD, size=12, before=0):
        n, gap = px(size), px(before)
        pictures.append(paint(root, n + gap, n, [line([(gap + x * n, y * n) for x, y in points], 1.4 * k, colour)],
                              under))
        return pictures[-1]
    down, right = [(.2, .37), (.5, .67), (.8, .37)], [(.37, .2), (.67, .5), (.37, .8)]
    style.element_create("Flat.downarrow", "image", arrow(down, MUTED), ("disabled", arrow(down, FAINT, QUIET_BG)), sticky="")
    style.element_create("Flat.menuarrow", "image", arrow(down, MUTED, None, before=5), sticky="")
    stretch("Flat.field", shape(FIELD, EDGE), ("disabled", shape(QUIET_BG, BORDER)), ("focus", shape(FIELD, ACCENT, thick=1.5)))
    style.layout("TMenubutton", [("Flat.button", {"sticky": "nswe", "children": [
        ("Menubutton.padding", {"sticky": "nswe", "children": [
            ("Flat.menuarrow", {"side": "right", "sticky": ""}),
            ("Menubutton.label", {"side": "left", "expand": True, "sticky": "we"})]})]})])
    style.configure("TMenubutton", padding=(px(10), px(4)), width=-4)
    style.layout("TEntry", [("Flat.field", {"sticky": "nswe", "children": [("Entry.padding", {"sticky": "nswe", "children": [
        ("Entry.textarea", {"sticky": "nswe"})]})]})])
    style.layout("TCombobox", [("Flat.field", {"sticky": "nswe", "children": [
        ("Combobox.padding", {"sticky": "nswe", "children": [
            ("Flat.downarrow", {"side": "right", "sticky": ""}), ("Combobox.textarea", {"expand": True, "sticky": "nswe"})]})]})])
    style.configure("TEntry", padding=(px(6), px(3)))
    style.configure("TCombobox", padding=(px(6), px(3)))
    style.map("TCombobox", selectbackground=[("readonly", FIELD)], selectforeground=[("disabled", FAINT), ("readonly", INK)],
              fieldbackground=[("disabled", QUIET_BG), ("readonly", FIELD)], foreground=[("disabled", FAINT)])
    # (foreground: 'clam' itself writes white in a dropdown that has the keyboard)
    style.map("TEntry", fieldbackground=[("disabled", QUIET_BG), ("readonly", QUIET_BG)])

    # ticks and round choices
    def tick(on, colour, edge=None):
        n, inset = px(16), max(1, px(1))
        layers = [box(0, 0, n, n, px(3), edge or colour), box(inset, inset, n - inset, n - inset, px(2), colour)]
        if on:
            layers.append(line([(n * .24, n * .52), (n * .43, n * .7), (n * .77, n * .32)], 1.7 * k, ON_ACCENT))
        pictures.append(paint(root, n + px(6), n, layers, BG))
        return pictures[-1]

    def dot(on, colour, edge=None):
        n, inset = px(16), max(1, px(1))
        layers = [box(0, 0, n, n, n / 2, edge or colour), box(inset, inset, n - inset, n - inset, n / 2 - inset, colour)]
        if on:
            layers.append(box(n * .3, n * .3, n * .7, n * .7, n * .2, ON_ACCENT))
        pictures.append(paint(root, n + px(6), n, layers, BG))
        return pictures[-1]
    for kind, draw in (("Checkbutton", tick), ("Radiobutton", dot)):
        style.element_create(f"Flat.{kind}.indicator", "image", draw(False, FIELD, RING),
                             ("disabled", "selected", draw(True, FAINT)), ("disabled", draw(False, QUIET_BG, BORDER)),
                             ("selected", draw(True, ACCENT)), ("active", draw(False, HOVER, ACCENT)), sticky="")
        style.layout(f"T{kind}", [(f"{kind}.padding", {"sticky": "nswe", "children": [
            (f"Flat.{kind}.indicator", {"side": "left", "sticky": ""}),
            (f"{kind}.focus", {"side": "left", "sticky": "w", "children": [(f"{kind}.label", {"sticky": "nswe"})]})]})])
        style.configure(f"T{kind}", padding=px(2))
        style.map(f"T{kind}", background=[])

    # lists
    height = tkfont.nametofont("TkDefaultFont").metrics("linespace")
    style.configure("Treeview", rowheight=height + px(10), background=FIELD, fieldbackground=FIELD, foreground=INK)
    # (set anew: Tk 8.6.9 of Python 3.8 ignores the colours of rows when an entry of the theme is left in)
    style.map("Treeview", background=[("selected", CHOSEN)], foreground=[("selected", INK)])
    style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])  # its border: see framed()
    style.configure("Treeview.Heading", font=STRONG, foreground=MUTED, background=HEAD_BG, relief="flat",
                    bordercolor=HEAD_BG, lightcolor=HEAD_BG, darkcolor=HEAD_BG, padding=(px(2), px(5)))
    style.map("Treeview.Heading", background=[("active", HERE_BG)], foreground=[("active", INK)])
    # user1: the row is open, user2: nothing under it. Asked as "!user1": Tk 8.6.15 and later on Windows never finds a
    # plain "user1" (the highest bit of a 32-bit number), and an open row would keep the arrow of a closed one.
    nothing = tk.PhotoImage(master=root, width=px(12), height=px(12))
    pictures.append(nothing)
    style.element_create("Flat.Treeitem.indicator", "image", arrow(down, MUTED, None), ("user2", nothing),
                         ("!user1", arrow(right, MUTED, None)), sticky="w", padding=(px(3), 0, px(4), 0))
    style.layout("Treeview.Item", [("Treeitem.padding", {"sticky": "nswe", "children": [
        ("Flat.Treeitem.indicator", {"side": "left", "sticky": ""}), ("Treeitem.image", {"side": "left", "sticky": ""}),
        ("Treeitem.text", {"sticky": "nswe"})]})])
    # a flat list with markers: no room kept for the arrows that open and close rows
    style.layout("Marked.Treeview.Item", [("Treeitem.padding", {"sticky": "nswe", "children": [
        ("Treeitem.image", {"side": "left", "sticky": ""}), ("Treeitem.text", {"sticky": "nswe"})]})])
    style.configure("Marked.Treeview.Item", padding=(px(6), 0, 0, 0))

    # slim scrollbars, gone while everything fits
    for way, size in (("Vertical", (12, 40)), ("Horizontal", (40, 12))):
        def thumb(colour, under):
            w, h = px(size[0]), px(size[1])
            pictures.append(paint(root, w, h, [box(px(3), px(3), w - px(3), h - px(3), px(3), colour)], under))
            return pictures[-1]
        blank = tk.PhotoImage(master=root, width=px(size[0]), height=px(size[1]))
        pictures.append(blank)
        for name, under in ((way, FIELD), (f"Page.{way}", BG)):  # inside a list or text box, beside a page
            style.element_create(f"Flat.{name}.Scrollbar.thumb", "image", thumb(THUMB, under), ("disabled", blank),
                                 ("pressed", thumb(THUMB_PRESSED, under)), ("active", thumb(THUMB_HOVER, under)),
                                 border=corners(blank, px(6)), sticky="nswe")
            style.layout(f"{name}.TScrollbar", [(f"{way}.Scrollbar.trough", {"sticky": "nswe", "children": [
                (f"Flat.{name}.Scrollbar.thumb", {"expand": True, "sticky": "nswe"})]})])
            style.configure(f"{name}.TScrollbar", troughcolor=under, bordercolor=under, lightcolor=under, darkcolor=under,
                            background=under, borderwidth=0)
            style.map(f"{name}.TScrollbar", background=[])

    # groups of controls, dividers, tabs, progress
    style.configure("TLabelframe", bordercolor=BG, relief="flat", borderwidth=0)
    style.configure("TLabelframe.Label", font=SUBTITLE, foreground=INK, background=BG)
    style.configure("Sash", sashthickness=px(6), gripcount=0, lightcolor=BG, bordercolor=BG, background=BG)
    style.configure("TPanedwindow", background=BG)
    pictures.append(paint(root, 4, 1, [box(0, 0, 4, 1, 0, BORDER)], BORDER))
    style.element_create("Flat.separator", "image", pictures[-1], sticky="we")
    style.layout("TSeparator", [("Flat.separator", {"sticky": "we"})])
    style.configure("TNotebook", background=BG, bordercolor=BORDER, lightcolor=BG, darkcolor=BG)
    style.configure("TNotebook.Tab", padding=(px(12), px(4)), background=BG, bordercolor=BG, lightcolor=BG, foreground=MUTED)
    style.map("TNotebook.Tab", background=[("selected", BG), ("active", HOVER)], foreground=[("selected", ACCENT)],
              bordercolor=[("selected", BORDER)], lightcolor=[("selected", BG)], padding=[], expand=[])
    style.configure("Pages.TNotebook", bordercolor=BG, tabmargins=0, borderwidth=0, padding=0)
    style.layout("Pages.TNotebook.Tab", [])  # the sidebar picks the page
    style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=PRESSED, bordercolor=PRESSED,
                    lightcolor=ACCENT, darkcolor=ACCENT)
    style.configure("Big.TLabel", font=TITLE)
    style.configure("Page.TLabel", font=PAGE)

    # sidebar, result chips, steps, links
    style.configure("Side.TFrame", background=SIDE_BG)
    style.configure("Side.TLabel", background=SIDE_BG, foreground=MUTED, font=STRONG)
    flat = shape(SIDE_BG, under=SIDE_BG)
    here = [box(0, 0, px(32), px(20), px(4), HERE_BG), box(0, px(4), px(3), px(16), px(1.5), ACCENT)]
    chosen = paint(root, px(32), px(20), here, SIDE_BG)
    at_keys = paint(root, px(32), px(20), [box(0, 0, px(32), px(20), px(4), ACCENT)] + [
        box(px(1), px(1), px(31), px(19), px(3), HERE_BG), here[1]], SIDE_BG)
    pictures.extend((chosen, at_keys))
    stretch("Nav.button", flat, ("focus", "selected", at_keys), ("focus", shape(SIDE_BG, ACCENT, thick=2, under=SIDE_BG)),
            ("selected", chosen),
            ("active", shape(PRESSED, under=SIDE_BG)))
    stretch("Chip.button", shape(FIELD, BORDER, 10), ("focus", "selected", shape(NOTE_BG, ACCENT, 10, thick=2)), ("focus", shape(FIELD, ACCENT, 10, thick=2)),
            ("selected", shape(NOTE_BG, ACCENT, 10)), ("active", shape(HOVER, EDGE, 10)), radius=10)
    for name, under in (("Step.button", BG), ("Link.button", INFO_BG)):
        stretch(name, shape(under, under=under), ("focus", shape(under, ACCENT, under=under)),
                ("active", shape(PRESSED, under=under)))
    style.layout("Bar.TMenubutton", [("Step.button", {"sticky": "nswe", "children": [
        ("Menubutton.padding", {"sticky": "nswe", "children": [("Menubutton.label", {"sticky": "nswe"})]})]})])
    style.configure("Bar.TMenubutton", padding=(px(8), px(3)), width=0)
    for name, part in (("Nav", "Nav.button"), ("Chip", "Chip.button"), ("Step", "Step.button"), ("Link", "Link.button")):
        style.layout(f"{name}.Toolbutton", [(part, {"sticky": "nswe", "children": [
            ("Toolbutton.padding", {"sticky": "nswe", "children": [("Toolbutton.label", {"sticky": "nswe"})]})]})])
        style.map(f"{name}.Toolbutton", background=[], relief=[], foreground=[])
    style.configure("Nav.Toolbutton", background=SIDE_BG, padding=(px(10), px(6)), anchor="w")
    style.map("Nav.Toolbutton", foreground=[("selected", ACCENT_PRESSED if LOOK == "light" else ACCENT)], font=[("selected", STRONG)])
    style.configure("Small.Nav.Toolbutton", padding=(px(6), px(5)), anchor="center", font=(UI_FONT[0], 9))
    style.map("Small.Nav.Toolbutton", font=[])
    style.configure("Chip.Toolbutton", padding=(px(9), px(2)))
    style.configure("Step.Toolbutton", padding=(px(6), px(3)), foreground=MUTED)
    style.configure("Now.Step.Toolbutton", font=STRONG, foreground=HEADING)
    style.configure("Link.Toolbutton", padding=(px(6), px(1)), foreground=HEADING, background=INFO_BG)

    # Keyboard: Enter presses the button that has the focus; Tab leaves a text box instead of typing a tab
    root.bind_class("TButton", "<Return>", lambda e: (e.widget.invoke(), "break")[-1])
    root.bind_class("TButton", "<Control-Return>", lambda e: "break")  # a second Ctrl+Enter (Apply) must not press 'Write'
    for kind in ("TRadiobutton", "TCheckbutton"):  # those that look like buttons too: sidebar, result chips...
        root.bind_class(kind, "<Return>", lambda e: (e.widget.invoke(), "break")[-1]
                        if str(e.widget.cget("style")).endswith("Toolbutton") else None)
    root.bind_class("Text", "<Tab>", lambda e: (e.widget.tk_focusNext().focus_set(), "break")[-1])
    for back in ("<Shift-Tab>", "<ISO_Left_Tab>"):
        try:
            root.bind_class("Text", back, lambda e: (e.widget.tk_focusPrev().focus_set(), "break")[-1])
        except tk.TclError:
            pass  # a key only Linux has

    if LOOK == "dark":
        dark_title(root)
        root.bind_class("Toplevel", "<Map>", lambda e: dark_title(e.widget), add="+")

    # classic Tk widgets (text boxes, lists, menus): flat, thin border, blue line while typing
    for kind in ("Frame", "Label", "Toplevel", "Canvas", "Text", "Listbox", "Menu"):
        root.option_add(f"*{kind}.background", FIELD if kind in ("Text", "Listbox", "Menu") else BG)
        if kind not in ("Frame", "Toplevel", "Canvas"):
            root.option_add(f"*{kind}.foreground", INK)
    for opt, value in (("*Text.relief", "flat"), ("*Text.borderWidth", 0), ("*Text.highlightThickness", line_width(root)),
                       ("*Text.highlightBackground", EDGE), ("*Text.highlightColor", ACCENT), ("*Text.insertBackground", INK),
                       ("*Text.selectBackground", PICKED), ("*Text.inactiveSelectBackground", CHOSEN),
                       ("*Text.selectForeground", INK),
                       ("*Text.insertWidth", 2), ("*Text.padX", px(5)), ("*Text.padY", px(3)), ("*Listbox.relief", "flat"), ("*Listbox.borderWidth", 0),
                       ("*Listbox.highlightThickness", 1), ("*Listbox.highlightBackground", BORDER),
                       ("*Listbox.highlightColor", ACCENT), ("*Listbox.selectBackground", CHOSEN),
                       ("*Listbox.selectForeground", INK), ("*TCombobox*Listbox.font", UI_FONT),
                       ("*Menu.font", UI_FONT), ("*Menu.activeBackground", CHOSEN), ("*Menu.activeForeground", INK),
                       ("*Menu.disabledForeground", MUTED), ("*Menu.selectColor", INK),
                       ("*Menu.relief", "flat")):
        root.option_add(opt, value)


def dark_title(window):
    """A dark title bar, where Windows can (10 since 2020, and 11)."""
    try:
        import ctypes
        from ctypes import wintypes
        if window.overrideredirect():
            return  # a tooltip
        user, dwm = ctypes.WinDLL("user32"), ctypes.WinDLL("dwmapi")  # (own copies: argtypes are set on them)
        user.GetParent.argtypes, user.GetParent.restype = [wintypes.HWND], wintypes.HWND
        dwm.DwmSetWindowAttribute.argtypes = [wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
        handle, on = user.GetParent(window.winfo_id()), ctypes.c_int(1)
        for number in (20, 19):  # 19: before Windows 10 2004
            if dwm.DwmSetWindowAttribute(handle, number, ctypes.byref(on), 4) == 0:
                break
    except (ImportError, AttributeError, OSError, ValueError, tk.TclError):
        pass  # not Windows, or an old one


def line_width(widget):
    """The line around lists and text boxes: 1 pixel at 100 %, 2 at 150 % and 200 %, so the blue one can be seen."""
    return max(1, round(float(widget.tk.call("tk", "scaling")) / (96 / 72)))


def framed(parent, make, edge="BORDER"):
    """A frame with a thin line around it, blue while what make(frame) puts into it has the keyboard. The scrollbar goes
    inside the line too. edge: "EDGE" for something to type in. Returns (frame, widget)."""
    line = globals()[edge]
    frame = tk.Frame(parent, background=FIELD, highlightthickness=line_width(parent), highlightbackground=line, highlightcolor=ACCENT)
    widget = make(frame)
    widget.bind("<FocusIn>", lambda e: frame.configure(highlightbackground=ACCENT), add="+")
    widget.bind("<FocusOut>", lambda e: frame.configure(highlightbackground=line), add="+")
    return frame, widget


def list_scrollbar(frame, tree):
    """The scrollbar of a list in a framed(): it starts under the headings, whose grey band goes on above it."""
    bar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    band = tk.Frame(frame, background=HEAD_BG)

    def scrolled(first, last):
        """Without rows to scroll to, the bar gives its room to the rows: they go on to the right edge."""
        bar.set(first, last)
        needed = float(first) > 0 or float(last) < 1
        if tree.winfo_manager() != "pack" or tree.winfo_height() < 60 or needed == bool(bar.winfo_manager()) and band.winfo_manager():
            return
        high = next((y for y in range(8, 100) if tree.identify_region(20, y) != "heading"), 0)
        if needed:
            bar.pack(side="right", fill="y", before=tree, pady=(high, 0))
        else:
            bar.pack_forget()
        band.place(relx=1, y=0, anchor="ne", width=bar.winfo_reqwidth() + 2 if needed else 6, height=high)
    tree.configure(yscrollcommand=scrolled)


class ScrolledText(tk.Text):
    """tkinter.scrolledtext with the scrollbar of this look (that one always has the old Windows one)."""

    def __init__(self, master=None, **kw):
        self.frame = tk.Frame(master, background=FIELD, highlightthickness=line_width(master), highlightbackground=BORDER,
                              highlightcolor=ACCENT)
        self.vbar = ttk.Scrollbar(self.frame, orient="vertical")
        self.vbar.pack(side="right", fill="y")
        super().__init__(self.frame, yscrollcommand=self.vbar.set, **{"highlightthickness": 0, "takefocus": 1, **kw})
        self.bind("<FocusIn>", lambda e: self.frame.configure(highlightbackground=ACCENT), add="+")
        self.bind("<FocusOut>", lambda e: self.frame.configure(highlightbackground=BORDER), add="+")
        self.pack(side="left", fill="both", expand=True)
        self.vbar.configure(command=self.yview)
        for name in {*vars(tk.Pack), *vars(tk.Grid), *vars(tk.Place)} - set(vars(tk.Text)):
            if name[0] != "_" and name not in ("config", "configure"):
                setattr(self, name, getattr(self.frame, name))

    def __str__(self):
        return str(self.frame)
