"""STIG Group Assessment Tool - start here.

    python main.py

Launches the GUI. All logic lives in src/. Needs only the Python standard library (3.8+).
"""
import logging
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))


def show_error(title, message):
    try:
        import tkinter
        from tkinter import messagebox
        root = tkinter.Tk()
        root.withdraw()
        messagebox.showerror(title, message)
        root.destroy()
    except Exception:
        print(f"{title}: {message}", file=sys.stderr)


def sharp_text():
    """Tell Windows the tool draws for the screen's real scaling itself. Without this, Windows stretches a small picture
    of the window at 125% or 150%, and all text is blurry."""
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (ImportError, AttributeError, OSError):
        pass  # not Windows, or an old one


def own_taskbar_button():
    """Without a name of its own, Windows shows the tool as Python in the taskbar, with Python's picture."""
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(ctypes.c_wchar_p("STIG.GroupAssessmentTool"))
    except (ImportError, AttributeError, OSError):
        pass  # not Windows


def main():
    sharp_text()
    own_taskbar_button()
    try:
        import store
        store.ensure_folders()
        logging.basicConfig(filename=store.paths.logs / "stigtool.log", level=logging.INFO,
                            format="%(asctime)s %(levelname)s %(message)s")
    except Exception as e:
        what = getattr(getattr(sys.modules.get("store"), "paths", None), "problem", "")
        show_error("Startup failed", what or f"Could not use the data folders:\n{e}")
        return 1
    again = {}
    try:
        import gui

        def on_error(exc, value, tb):
            logging.error("Unhandled error:\n%s", "".join(traceback.format_exception(exc, value, tb)))
            from tkinter import messagebox
            messagebox.showerror("Error", f"{value}\n\nDetails were written to logs/stigtool.log")

        logging.info("Started by %s", store.current_user())
        while again is not None:  # (light <-> dark: the window opens again)
            app = gui.App(again)
            app.report_callback_exception = on_error
            app.mainloop()
            again = app.again
    except Exception as e:
        logging.exception("Startup failed")
        if again:  # the new colours did not work: next time the old ones
            store.save_my_view({"look": again["before"]})
        show_error("Startup failed", f"{e}\n\nDetails were written to logs/stigtool.log")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
