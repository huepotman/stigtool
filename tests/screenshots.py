"""Pictures of the main screens on Windows, with made-up data:  python tests/screenshots.py FOLDER

They are also printed as text (base64), for whoever can read the build log but not download files. The environment
variable STIGTOOL_TEST_LOOK picks the look: light or dark.
"""
import base64
import subprocess
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "src"), str(HERE)]
FOLDER = Path(sys.argv.pop(1)).resolve()

import test_gui_walk  # noqa: E402

CAPTURE = """Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$p = New-Object System.Drawing.Bitmap $b.Width, $b.Height
[System.Drawing.Graphics]::FromImage($p).CopyFromScreen(0, 0, 0, 0, $p.Size)
$p.Save('{}')"""


class Pictures(test_gui_walk.Walk):
    size = (1366, 768)

    def runTest(self):
        FOLDER.mkdir(parents=True, exist_ok=True)
        self.yes(True)
        self.with_data()
        self.app.attributes("-topmost", True)
        for name, opener in self.screens().items():
            if name not in ("assess", "harden scripts", "checklists", "queue", "groups", "fixes", "editor", "group",
                            "condition", "share"):
                continue
            self.close_all()
            self.restore()
            window = opener()
            if window.winfo_toplevel() is not self.app:
                window.winfo_toplevel().attributes("-topmost", True)
            for _ in range(10):
                self.app.update()
                time.sleep(.05)
            path = FOLDER / (name.replace(" ", "_") + ".png")
            subprocess.run(["powershell", "-NoProfile", "-Command", CAPTURE.format(path)], check=True)
            print(f"PICTURE {path.name}")
            text = base64.b64encode(path.read_bytes()).decode()
            print("\n".join(text[k:k + 2000] for k in range(0, len(text), 2000)))  # (GitHub cuts long lines off)
        self.close_all()


if __name__ == "__main__":
    sys.exit(not unittest.TextTestRunner().run(Pictures()).wasSuccessful())
