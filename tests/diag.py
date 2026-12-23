"""One-off: what keeps moving on Windows."""
import collections, os, subprocess, sys, time, shutil, tempfile
from pathlib import Path
HERE = Path(__file__).resolve().parent
def child(which, size, scaling, bad, variant):
    import faulthandler; os.environ.pop("STIGTOOL_NEED_GUI", None); faulthandler.dump_traceback_later(40, exit=True)
    sys.path[:0] = [str(HERE), str(HERE.parent / "src")]
    if which == "old":
        d = tempfile.mkdtemp(); shutil.copy(HERE / "old_gui.txt", d + "/gui.py"); sys.path.insert(0, d)
        import gui
        sys.path.insert(1, str(HERE.parent / "src"))
    import tkinter as tk, _tkinter, unittest
    import test_gui as base, gui
    calls, moved, S = collections.Counter(), {}, {"t": None, "app": None}
    def watch():
        if S["t"] and time.monotonic() - S["t"] > 5:
            app = S["app"]; S["t"] = None
            import traceback
            print("   ENDLESS", dict(calls), "tiny/short", app.assess.tiny, app.assess.short, app.geometry())
            for k, v in sorted(moved.items(), key=lambda x: -len(x[1]))[:25]:
                try: w = app.nametowidget(k); cls = w.winfo_class(); text = str(w.cget("text"))[:50]
                except Exception: text = ""
                print("    ", len(v), k, cls, repr(text), v[-4:])
            print("".join(traceback.format_stack(limit=9)))
            sys.stdout.flush(); os._exit(3)
    def count(cls, name):
        f = getattr(cls, name, None)
        if f:
            def g(*a, **k):
                calls[f"{cls.__name__}.{name}"] += 1; watch()
                return f(*a, **k)
            setattr(cls, name, g)
    for c, n in ((gui.AssessTab, "arrange"), (gui.AssessTab, "place_notes"), (gui.AssessTab, "show_detail"), (gui.AssessTab, "show_results"),
                 (gui.StepBar, "fit"), (gui.PaneKeeper, "apply"), (gui.FlowFrame, "arrange"), (gui.FlowFrame, "layout"), (gui.FlowFrame, "place_all"),
                 (gui.ScrollFrame, "layout"), (gui.App, "leave_hidden"), (gui.App, "reload"), (gui.App, "show_page")): count(c, n)
    import threading
    last = collections.deque(maxlen=60)
    if variant == "nodetail": gui.AssessTab.show_detail = lambda self, *a, **k: None
    if variant == "nostripes": pass
    def outside():
        while not S["t"] or time.monotonic() - S["t"] < 6: time.sleep(.2)
        print("   STUCK", dict(calls), "\n   last events:\n    " + "\n    ".join(map(str, last)))
        for k, v in sorted(moved.items(), key=lambda x: -len(x[1]))[:8]: print("    ", len(v), k, v[-4:])
        sys.stdout.flush()
        for i in range(2):
            r = subprocess.run([sys.executable, "-m", "py_spy", "dump", "--native", "--pid", str(os.getpid())], capture_output=True, text=True, errors="replace")
            print("  SPY", (r.stdout + r.stderr)[:3500]); sys.stdout.flush()
        os._exit(3)
    threading.Thread(target=outside, daemon=True).start()
    class T(base.GuiCase):
        def runTest(self):
            app = self.start(); real = app.update
            def update():
                calls.clear(); moved.clear(); S.update(t=time.monotonic(), app=app)
                end, quiet = time.monotonic() + 4, 0
                for ev in ("Expose", "Map", "Unmap", "Visibility", "Configure"):
                    app.bind_all(f"<{ev}>", lambda e, ev=ev: last.append((ev, str(e.widget), e.width, e.height, round(time.monotonic() - S["t"], 3) if S["t"] else 0)), add="+")
                tag = app.bind_all("<Configure>", lambda e: (moved.setdefault(str(e.widget), []).append((e.width, e.height, e.x, e.y)), watch()), add="+")
                while time.monotonic() < end:
                    if app.tk.dooneevent(_tkinter.DONT_WAIT): quiet = 0
                    else:
                        quiet += 1; time.sleep(.002)
                        if quiet > 8: break
                else:
                    print("   ENDLESS", dict(calls), "tiny/short", app.assess.tiny, app.assess.short, app.geometry())
                    for k, v in sorted(moved.items(), key=lambda x: -len(x[1]))[:25]:
                        w = app.nametowidget(k); 
                        try: text = str(w.cget("text"))[:50]
                        except Exception: text = ""
                        print("    ", len(v), k, w.winfo_class(), repr(text), "viewable", w.winfo_viewable(), v[-3:])
                    sys.stdout.flush(); os._exit(3)
            app.update = update
            text = base.output(["LAB-1", "LAB-2"]) + (f"\nLAB-7 (192.0.2.7):\n\nConnection timed out\n{base.BAR}\n" if bad else "")
            self.app = app
            self.feed(text)
            print("   settled", app.geometry())
    T.size, T.scaling = size, scaling
    r = unittest.TextTestRunner(stream=sys.stdout).run(T()); sys.stdout.flush(); os._exit(0)
if len(sys.argv) > 1:
    a = sys.argv; child(a[1], (int(a[2]), int(a[3])), float(a[4]), a[5] == "1", a[6])
from concurrent.futures import ThreadPoolExecutor
def run(c):
    which, size, scaling, bad, variant = c
    r = subprocess.run([sys.executable, __file__, which, str(size[0]), str(size[1]), str(scaling), bad, variant], capture_output=True, text=True, errors="replace")
    return f"== {which} {size} {scaling} bad={bad} {variant} exit {r.returncode}\n" + "\n".join(l[:260] for l in (r.stdout + r.stderr[-2500:]).splitlines() if l.strip())
cases = [("new", (1920, 1080), x, b, v) for x, b in ((2.0, "0"), (1.667, "0"), (1.667, "1")) for v in ("plain", "nodetail")]
with ThreadPoolExecutor(3) as pool:
    for text in pool.map(run, cases): print(text, flush=True)
os.environ.pop("STIGTOOL_NEED_GUI", None)
r = subprocess.run([sys.executable, "-m", "unittest", "discover", str(HERE), "-p", "test_layout.py", "-k", "not_shown_settles"], capture_output=True, text=True, errors="replace")
print("== test 196\n" + (r.stdout + r.stderr)[-6000:])
