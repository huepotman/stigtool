"""Before (or after) updating the tool: does the data of an install work the same with this version?

    python check_update.py "\\\\server\\share\\stigtool"     the folder that holds the 'data' folder
    python check_update.py                               the data this copy of the tool uses; without any (a new
                                                         version, just unpacked) it asks for the folder. The same
                                                         as a double-click on this file.

Only reads: it works on a temporary copy, so the install it checks is never changed. It tells whether every rule,
group and checklist can be read, whether all saved tests still give the expected result, and which results of the
newest assessment run would come out differently. The report is shown and saved as update_check.txt next to this file.
"""
import contextlib
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

import assess
import harden
import rules as engine
import store


def find_data(folder):
    """The 'data' folder of an install: given itself, its parent, or a copy of the tool that points to a share."""
    folder = Path(str(folder).strip().strip('"'))
    pointer = folder / "shared_data_path.txt"
    if pointer.exists() and store.read_pointer(pointer):
        folder = Path(store.read_pointer(pointer))
    for f in (folder / "data", folder):
        if (f / "rules").is_dir() and not (f / "src").is_dir():  # (the tool's own folder has shipped rules, not data)
            return f
    raise SystemExit(f"No 'data' folder with rules found in {folder}")


def ask_folder():
    """The install to check, picked in a window; "" when there is none or it was closed."""
    try:
        import tkinter
        from tkinter import filedialog
        root = tkinter.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        try:
            return filedialog.askdirectory(parent=root, mustexist=True,
                                           title="Pick your install: the folder that holds the 'data' folder")
        finally:
            root.destroy()
    except Exception:  # no screen
        return ""


def start(args):
    """Returns the exit code. A problem is shown as one line, and stays on screen after a double-click."""
    try:
        if not args:
            try:
                find_data(ROOT)
            except SystemExit:
                print("This folder has no data yet. Pick the install to check in the window that opens.")
                args = [ask_folder()]
                if not args[0]:
                    raise SystemExit("No folder picked: nothing was checked.")
        main(args)
        return 0
    except SystemExit as e:
        print(e)
    except Exception as e:
        print(f"The check could not be finished: {type(e).__name__}: {e}")
    return 1


def copy_for_check(data, to):
    """Everything but the evidence, the backups and the older runs."""
    for name in ("rules", "groups", "templates"):
        if (data / name).is_dir():
            shutil.copytree(data / name, to / name, dirs_exist_ok=True)
    if (data / "settings.json").exists():
        shutil.copy(data / "settings.json", to / "settings.json")
    runs = sorted((data / "runs").glob("*.json"), key=lambda f: f.name) if (data / "runs").is_dir() else []
    if runs:
        shutil.copy(runs[-1], to / "runs" / runs[-1].name)
        decisions = data / "runs" / "decisions" / runs[-1].name
        if decisions.exists():
            (to / "runs" / "decisions").mkdir(exist_ok=True)
            shutil.copy(decisions, to / "runs" / "decisions" / runs[-1].name)


def check(data):
    """The report as a list of lines. store must already point at the copy."""
    out, problems = [f"Checked: {data}", ""], []
    db, groups, settings = store.load_rules(), store.load_groups(), store.load_settings()
    engine.set_port_roles(settings["port_roles"])
    index = store.control_index()

    files = len(list((store.paths.data / "rules").glob("*.json")))
    out.append(f"RULES: {len(db['rules'])} of {files} files read")
    per = Counter((r.get("stig_id"), r.get("state")) for r in db["rules"])
    for stig in sorted({s for s, _ in per}, key=str):
        out.append(f"   {stig}: " + ", ".join(f"{n} {state}" for (s, state), n in sorted(per.items(), key=str) if s == stig)
                   + ("" if stig in index else "   (its checklist is not imported)"))
    out.append(f"DEVICE GROUPS: {len(groups.get('groups', []))}   CHECKLISTS (STIGs): {len(index)}")
    problems += [f"Cannot be read: {path} ({why})" for path, why in store.unreadable()]

    tests = failed = 0
    for r in db["rules"]:
        name = f"{r['id']} ({r.get('vuln_id')} {r.get('name', '')})"
        try:
            for t, actual, ok in engine.run_tests(r):
                tests += 1
                if not ok:
                    failed += 1
                    problems.append(f"Saved test '{t.get('name')}' of {name}: expected {assess.label(t.get('expected'))}, "
                                    f"gives {assess.label(actual)}")
            if r.get("state") == "active":
                problems += [f"Active rule {name}: {p}" for p in engine.activation_problems(r)
                             if "test" not in p.lower()]
        except Exception as e:  # one odd rule must not hide the others
            problems.append(f"Rule {name} cannot be used: {type(e).__name__}: {e}")
    out.append(f"SAVED TESTS: {tests - failed} of {tests} give the expected result")
    fixes = Counter(harden.fix_status(r) for r in db["rules"] if harden.has_fix(r))
    if fixes:
        out.append("FIX COMMANDS: " + ", ".join(f"{n} {harden.FIX_STATUS[k].lower()}" for k, n in fixes.items()))

    runs = store.list_runs()
    if not runs:
        out.append("NEWEST RUN: none")
    else:
        try:
            run = store.load_run(runs[0])
        except (store.StoreError, OSError, ValueError) as e:
            run = None
            out.append("NEWEST RUN: cannot be read")
            problems.append(f"The newest run cannot be read, so its results were not compared: {e}")
    if runs and run:
        if run.get("decisions_unreadable"):
            problems.append(f"The reviewers' decisions of the newest run cannot be read: {run['decisions_unreadable']}")
        before = {(g, k): (c.get("recommended"), c.get("final"), c.get("reviewer_comment"),
                           {h: r.get("status") for h, r in (c.get("per_device") or {}).items()})
                  for g, res in run.get("results", {}).items() for k, c in res["controls"].items()}
        stale = assess.out_of_date(run, groups, db, index)
        assess.evaluate_run(run, groups, db, index)
        after = {(g, k): c for g, res in run["results"].items() for k, c in res["controls"].items()}
        changed = [x for x in before if x in after and before[x][0] != after[x]["recommended"]]
        gone = [x for x in before if x not in after]
        # the group's result is the same, but not that of every device
        moved = {x: [(h, was, after[x]["per_device"][h]) for h, was in before[x][3].items() if h in after[x]["per_device"]
                     and after[x]["per_device"][h]["status"] != was] for x in before if x in after and x not in changed}
        moved = {x: devices for x, devices in moved.items() if devices}
        lost = [x for x in before if before[x][2] and not (after.get(x) or {}).get("reviewer_comment")]
        out.append(f"NEWEST RUN: {run['id']} ({run.get('source_name')}), {len(run.get('devices', []))} devices: "
                   f"{len(before) - len(changed) - len(gone) - len(moved)} of {len(before)} results are the same, "
                   f"{sum(1 for v in before.values() if v[2])} review comments, {len(lost)} lost")
        if stale["checks"] or stale["devices"]:
            out.append("   (rules or groups were changed after this run, so some differences are not from the update)")
        for g, k in changed:
            c = after[g, k]
            why = next((f"{h}: {'; '.join(map(str, r.get('reasons') or []))}" for h, r in c["per_device"].items()
                        if r["status"] == c["recommended"]), "")
            problems.append(f"Result differs: {g} {c['vuln_id']}: was {assess.label(before[g, k][0])}, now "
                            f"{assess.label(c['recommended'])}. {str(why)[:300]}")
        for (g, k), devices in moved.items():
            h, was, now = devices[0]
            problems.append(f"Same result, but not for every device: {g} {after[g, k]['vuln_id']}: {h} was {assess.label(was)}, now "
                            f"{assess.label(now['status'])}" + (f" (and {len(devices) - 1} more devices)" if len(devices) > 1 else "")
                            + f". {'; '.join(map(str, now.get('reasons') or []))[:300]}")
        problems += [f"No result any more for {n} check(s) of group {g}: the group, its devices or a checklist is missing"
                     for g, n in sorted(Counter(g for g, _ in gone).items())]
        problems += [f"Review comment not kept: {g} {k}" for g, k in lost]
    out += ["", "NOTHING TO LOOK AT: everything works the same with this version." if not problems else
            f"TO LOOK AT ({len(problems)}):"] + [f" - {p}" for p in problems]
    return out


def main(args):
    data = find_data(args[0] if args else ROOT)
    temp = Path(tempfile.mkdtemp(prefix="stigtool-check-"))
    try:
        store.use_root(temp)
        copy_for_check(data, store.paths.data)
        text = "\n".join(check(data)) + "\n"
    finally:
        for f in [temp, *temp.rglob("*")]:  # a copy of a read-only file or folder is read-only too, and would stay
            with contextlib.suppress(OSError):
                if not f.is_symlink():
                    f.chmod(0o700)
        shutil.rmtree(temp, ignore_errors=True)
    print(text)
    try:
        (ROOT / "update_check.txt").write_text(text, encoding="utf-8")
    except OSError:
        pass
    return text


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    code = start(sys.argv[1:])
    if sys.stdin and sys.stdin.isatty():
        input("Press Enter to close.")
    sys.exit(code)
