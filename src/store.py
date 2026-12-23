"""Project folders and data files - built so a team can share them.

Everything lives in plain JSON under data/:
  data/rules/<rule id>.json     one file per rule, so two people editing different rules never clash
  data/groups/<group id>.json   one file per device group
  data/settings.json            team settings: output format, manual-only controls, device overrides
  data/templates/               imported CKL/CKLB files (read-only) + one catalog .json each
  data/locks/                   "who is editing this rule" markers
  data/runs/, data/evidence/, data/scripts/
  data/runs/decisions/          the reviewers' decisions of each run, so Apply does not rewrite the whole run
  data/runs/index/              one line about each run, for the 'Open previous' list
  data/backups/                 a copy of settings.json per day it was changed

Saving a rule or group checks that nobody else saved it since you opened it (ConflictError).
Every read-change-write is done while holding a short write lock. A file that cannot be read is never treated as
empty: the last good copy is shown, it is listed in unreadable(), and nothing is written over it.

Shared location: put the path of a shared folder (e.g. \\\\server\\share\\stigtool) on the first line of
shared_data_path.txt next to main.py. data/, input/ and output/ then live there; logs stay local.
"""
import contextlib
import copy
import datetime
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import time
from pathlib import Path

import checklist
import collect
import redact
import rules as engine

LOCK_HOURS = 12


class ConflictError(Exception):
    """Someone else saved the record after you loaded it. .current holds their version."""

    def __init__(self, current):
        super().__init__("changed by someone else")
        self.current = current


class StoreError(OSError):
    """Shared data cannot be used right now; the message is written for the person at the screen."""


def read_pointer(path):
    """The folder named in shared_data_path.txt. Notepad may save it as UTF-8 with a mark or as UTF-16, and
    'Copy as path' puts quotes around it."""
    raw = Path(path).read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16", errors="replace")
    else:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("cp1252", errors="replace")
    line = next((l.strip() for l in text.splitlines() if l.strip()), "")
    return os.path.expandvars(line.strip("\"' \t"))


class Paths:
    def __init__(self, root):
        self.root = Path(root)
        self.workspace = self.root
        self.problem = ""  # why the shared folder cannot be used, for ensure_folders()
        pointer = self.root / "shared_data_path.txt"
        if pointer.exists():
            target = read_pointer(pointer)
            if target:
                self.workspace = Path(target)
                if not self.workspace.is_absolute():
                    self.problem = (f"shared_data_path.txt must hold the full path of the shared folder, e.g. "
                                    f"\\\\server\\share\\stigtool. It says: {target}")
                elif not self.workspace.is_dir():
                    self.problem = (f"The shared folder in shared_data_path.txt cannot be reached:\n{target}\n\n"
                                    "Check the network / VPN and that you can open it in File Explorer. If this is a "
                                    "new location, create the folder first.")
        self.data = self.workspace / "data"
        self.templates = self.data / "templates"
        self.rules = self.data / "rules"
        self.groups = self.data / "groups"
        self.locks = self.data / "locks"
        self.scripts = self.data / "scripts"
        self.evidence = self.data / "evidence"
        self.runs = self.data / "runs"
        self.decisions = self.runs / "decisions"
        self.run_index = self.runs / "index"
        self.backups = self.data / "backups"
        self.settings_file = self.data / "settings.json"
        self.input = self.workspace / "input"
        self.output = self.workspace / "output"
        self.logs = self.root / "logs"

    def folders(self):
        return [self.data, self.templates, self.rules, self.groups, self.locks, self.scripts, self.evidence,
                self.runs, self.decisions, self.run_index, self.backups, self.input, self.output, self.output / "scripts", self.logs]


paths = Paths(Path(__file__).resolve().parent.parent)


def use_root(root):
    """Point the tool at a different project root (used by tests)."""
    global paths
    paths = Paths(root)
    ensure_folders()


def ensure_folders():
    if paths.problem:
        raise StoreError(paths.problem)
    for folder in paths.folders():
        folder.mkdir(parents=True, exist_ok=True)
    migrate_legacy()


def now():
    return datetime.datetime.now().isoformat(timespec="seconds")


def stamp():
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")


def current_user():
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def current_host():
    try:
        return socket.gethostname()
    except Exception:
        return "unknown"


def load_my_view():
    """This PC's own screen preferences (e.g. which mode the tool opens in). Never shared."""
    try:
        view = load_json(paths.logs / "my_view.json", {})
        return view if isinstance(view, dict) else {}
    except (OSError, ValueError):
        return {}


def save_my_view(change):
    path = paths.logs / "my_view.json"
    try:
        view = load_json(path, {})
    except ValueError:  # damaged: start again
        view = {}
    except OSError:  # in use for a moment: rather lose this one change than all the others
        return
    try:
        save_json(path, {**(view if isinstance(view, dict) else {}), **change})
    except OSError:
        pass


def load_json(path, default):
    path = Path(path)
    if not path.exists():
        return copy.deepcopy(default)
    with open(path, encoding="utf-8-sig") as f:  # -sig: some editors put a byte-order mark in front
        return json.load(f)


# Reading shared data over a network share is slow per file opened. Records are cached by (modified time, size):
# a refresh lists each folder once and only opens files that are new or changed since the last read.
_file_cache = {}
_unreadable = {}  # path -> why, for files that could not be read; cleared when a read works again


def unreadable():
    """[(path, why)] of shared files that cannot be read now (damaged, or no access)."""
    return sorted((p, why) for p, why in _unreadable.items() if os.path.exists(p))


def _cached(path, stat_result):
    """The record, or the last good copy when it cannot be read (being replaced right now, or damaged). A failed
    read is never remembered, so the next refresh tries again."""
    path = str(path)
    key = (stat_result.st_mtime_ns, stat_result.st_size)
    hit = _file_cache.get(path)
    if not hit or hit[0] != key:
        try:
            hit = _file_cache[path] = (key, load_json(path, None))
            _unreadable.pop(path, None)
        except (OSError, ValueError) as e:
            _unreadable[path] = str(e) or type(e).__name__
    else:
        _unreadable.pop(path, None)
    return copy.deepcopy(hit[1]) if hit else None


def read_json_cached(path):
    """One JSON file, re-read only when it changed. None when it does not exist (or was never readable)."""
    try:
        return _cached(path, os.stat(path))
    except FileNotFoundError:
        _unreadable.pop(str(path), None)
        return None
    except OSError as e:
        _unreadable[str(path)] = str(e)
        hit = _file_cache.get(str(path))
        return copy.deepcopy(hit[1]) if hit else None


def read_strict(path, default):
    """Read a file that is about to be changed and written back. Tries again for a moment (it may be being
    replaced), then raises StoreError - never returns the default for a file that exists but cannot be read."""
    why = None
    for wait in (0, 0.05, 0.1, 0.2, 0.4):
        time.sleep(wait)
        try:
            return load_json(path, default)
        except (OSError, ValueError) as e:
            why = e
    raise StoreError(f"{path} cannot be read, so nothing was changed.\n\n{why}") from why


def read_folder_cached(folder, needs=()):
    """Every *.json record in a folder, sorted by file name, re-reading only files that changed. needs: fields a
    record must have; one without them (edited by hand) is left out and named by unreadable()."""
    try:
        entries = sorted((e for e in os.scandir(folder) if e.name.endswith(".json") and e.is_file()),
                         key=lambda e: e.name)
    except FileNotFoundError:
        return []
    out = []
    for e in entries:
        record = _cached(e.path, e.stat())  # on Windows the listing carries the file times
        if isinstance(record, dict) and all(isinstance(record.get(k), kind) for k, kind in needs):
            out.append(record)
        elif record is not None:
            _unreadable[e.path] = "it does not have the expected contents (edited by hand?)"
    return out


def save_json(path, data, indent=2):
    """Write to a temp file first so a crash never leaves a half-written data file. Windows refuses to replace a
    file somebody is reading at that moment, so that step is tried again for a couple of seconds."""
    path = Path(path)
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(3)}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(data, indent=indent, ensure_ascii=False))
            f.flush()
            os.fsync(f.fileno())
        _still_ours()
        for wait in (0.05, 0.1, 0.2, 0.4, 0.8, 1, None):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if wait is None:
                    raise
                time.sleep(wait)
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink()


def _still_ours():
    """Raise StoreError when a write lock we hold was taken over: this PC was away for so long (asleep, network
    gone) that another one went on, and what we are about to write is older than what it saved."""
    for lock, token in list(_held.items()):
        for wait in (0.05, 0.1, 0.2, 0.4, None):
            try:
                with open(lock, encoding="ascii", errors="replace") as f:
                    found = f.read()
                break
            except FileNotFoundError:
                found = ""
                break
            except OSError:
                found = None
                if wait:
                    time.sleep(wait)
        if found is not None and found != token:
            raise StoreError("Saving took too long and somebody else saved in the meantime. Nothing was changed: "
                             "please try again.")


_held = {}  # lock file -> our token in it
LOCK_WAIT = 8  # seconds the same write lock may sit there before its owner is taken to have crashed


@contextlib.contextmanager
def write_lock(name):
    """Hold a short lock around read-change-write, so two PCs saving at once do not undo each other. Not the
    'someone is editing this rule' lock: nobody keeps this one for longer than a save."""
    path = paths.locks / f"write_{re.sub(r'[^A-Za-z0-9_-]+', '_', name)}.lck"
    if str(path) in _held:  # already inside it
        yield
        return
    token, seen, since = secrets.token_hex(8), None, time.monotonic()
    paths.locks.mkdir(parents=True, exist_ok=True)
    denied = 0
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, token.encode("ascii"))
            os.close(fd)
            break
        except FileExistsError:
            pass
        except PermissionError:  # Windows, while another PC is removing it; or no write access at all
            denied += 1
            if denied > 40:
                raise
        try:
            now_seen = path.read_text(encoding="ascii", errors="replace")
        except OSError:
            now_seen = None
        if now_seen != seen or now_seen is None:
            seen, since = now_seen, time.monotonic()
        elif time.monotonic() - since > LOCK_WAIT:
            # Its owner crashed or lost the network. Others may be waiting too: only one of them can move the file
            # away, and one that moved a lock taken a moment ago puts it back.
            aside = path.with_name(f"{path.name}.{token}")
            with contextlib.suppress(OSError):
                path.rename(aside)
                if aside.read_text(encoding="ascii", errors="replace") == seen:
                    aside.unlink()
                else:
                    aside.rename(path)
        time.sleep(0.05)
    _held[str(path)] = token
    try:
        yield
    finally:
        _held.pop(str(path), None)
        for _ in range(20):  # Windows refuses while another PC is just reading it
            try:
                if path.read_text(encoding="ascii", errors="replace") == token:
                    path.unlink()
                break
            except FileNotFoundError:
                break
            except OSError:
                time.sleep(0.05)


def read_text(path):
    """Read a text export whose encoding is not guaranteed (SolarWinds output)."""
    return collect.decode_text(Path(path).read_bytes())


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---------------------------------------------------------------- team settings

# Where the reason/evidence text goes in the checklist for each result (team guidance).
DEFAULT_PLACEMENT = {"not_a_finding": "comments", "not_applicable": "comments", "open": "finding_details",
                     "not_reviewed": "comments"}
# Interface-description keywords that mark port roles (comma-separated alternatives).
DEFAULT_PORT_ROLES = {"uplink": "UPLINK", "downlink": "DOWNLINK", "access": "ACCESS, UNTRUSTED", "trusted": "TRUSTED"}
DEFAULT_SETTINGS = {"output_format": "ckl", "manual_controls": [], "device_overrides": {}, "known_devices": {},
                    "text_placement": DEFAULT_PLACEMENT, "port_roles": DEFAULT_PORT_ROLES, "site_values": {}}


def _newest_backup():
    for path in sorted(paths.backups.glob("settings-*.json"), reverse=True):
        try:
            data = load_json(path, None)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            return data
    return None


def load_settings():
    stored = read_json_cached(paths.settings_file)
    if stored is None:  # missing or damaged: yesterday's settings are better than none
        stored = _newest_backup()
    return _with_defaults(stored)


def _with_defaults(stored):
    s = {**copy.deepcopy(DEFAULT_SETTINGS),
         **{k: v for k, v in (stored if isinstance(stored, dict) else {}).items()
            if k not in DEFAULT_SETTINGS or isinstance(v, type(DEFAULT_SETTINGS[k]))}}
    s["text_placement"] = {**DEFAULT_PLACEMENT, **(s.get("text_placement") or {})}
    s["port_roles"] = {**DEFAULT_PORT_ROLES, **(s.get("port_roles") or {})}
    return s


def update_settings(change):
    """Re-read, apply change(settings), write - so a teammate's other edits are kept. Raises StoreError and
    writes nothing when the settings cannot be read."""
    with write_lock("settings"):
        stored = read_strict(paths.settings_file, None)
        if stored is None:
            stored = _newest_backup()
        s = _with_defaults(stored)
        wrong = [k for k in DEFAULT_SETTINGS if k in stored and stored[k] is not None
                 and not isinstance(stored[k], type(DEFAULT_SETTINGS[k]))] if isinstance(stored, dict) else ["contents"]
        if stored is not None and wrong:
            raise StoreError(f"{paths.settings_file} was edited by hand and is not right any more ({', '.join(wrong)}), "
                             "so nothing was changed. Correct it, or put back a copy from data/backups.")
        change(s)
        _back_up_settings()
        save_json(paths.settings_file, s)
    return s


def _back_up_settings(keep=30):
    """The settings as they were before the first change of each day."""
    dest = paths.backups / f"settings-{datetime.date.today():%Y%m%d}.json"
    try:
        if paths.settings_file.exists() and not dest.exists():
            paths.backups.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(paths.settings_file, dest)
            for old in sorted(paths.backups.glob("settings-*.json"))[:-keep]:
                old.unlink()
    except OSError:
        pass  # a backup must never stop the change itself


def set_setting(key, value):
    return update_settings(lambda s: s.__setitem__(key, value))


def set_manual(key, on):
    def change(s):
        manual = set(s["manual_controls"])
        manual.add(key) if on else manual.discard(key)
        s["manual_controls"] = sorted(manual)
    update_settings(change)


def set_override(host, group_id):
    set_overrides([host], group_id)


def set_overrides(hosts, group_id):
    """Put devices in a group by hand (group_id None = back to the hostname patterns), in one settings write."""
    def change(s):
        for host in hosts:
            if group_id:
                s["device_overrides"][host.upper()] = group_id
            else:
                s["device_overrides"].pop(host.upper(), None)
    update_settings(change)


def set_site_value(name, value):
    """Team site value used in fix commands as <NAME> (None removes it)."""
    def change(s):
        values = s.setdefault("site_values", {})
        if value is None:
            values.pop(name, None)
        else:
            values[name] = value
    update_settings(change)


def add_known_devices(mapping):
    update_settings(lambda s: s["known_devices"].update({h.upper(): ip for h, ip in mapping.items()}))


def forget_device(host):
    def change(s):
        s["known_devices"].pop(host.upper(), None)
        s["device_overrides"].pop(host.upper(), None)
    update_settings(change)


# ---------------------------------------------------------------- records (rules, groups)

def _save_record(path, record, check):
    path = Path(path)
    with write_lock(path.stem):
        try:
            disk = read_strict(path, None)
        except StoreError as e:
            if not isinstance(e.__cause__, ValueError):
                raise  # not damaged, only out of reach now: a teammate's newer version may be in it
            disk = None  # damaged: keep it for a look, and save the good copy in its place
            path.replace(path.with_name(f"{path.name}.damaged-{stamp()}"))
        if check and disk and disk.get("_rev", 0) != record.get("_rev", 0):
            raise ConflictError(disk)
        mark = {"_rev": (disk.get("_rev", 0) if disk else 0) + 1, "saved_by": current_user(), "saved_at": now()}
        save_json(path, {**record, **mark})
        record.update(mark)  # only now: after a failed save the caller still has the version it started from
    return record


def _modify_record(path, change):
    with write_lock(Path(path).stem):
        disk = read_strict(path, None)
        if disk is None:
            return None
        change(disk)
        return _save_record(path, disk, check=False)


def rule_path(rule_id):
    return paths.rules / f"{rule_id}.json"


def group_path(group_id):
    return paths.groups / f"{group_id}.json"


def load_rules():
    needs = (("id", str), ("stig_id", str), ("vuln_id", str))
    rules = read_folder_cached(paths.rules, needs)
    for r in [r for r in rules if not _good_links(r)]:
        _unreadable[str(rule_path(r["id"]))] = "its links to other checks are not right (edited by hand?)"
        rules.remove(r)
    for r in rules:
        r["commands"] = r.get("commands") or []
    return {"rules": rules, "manual_controls": load_settings()["manual_controls"]}


def new_rule_id():
    while True:
        rid = "R-" + secrets.token_hex(3).upper()
        if not rule_path(rid).exists():
            return rid


def save_rule(rule, check=True):
    return _save_record(rule_path(rule["id"]), rule, check)


def modify_rule(rule_id, change):
    return _modify_record(rule_path(rule_id), change)


def delete_rule(rule_id):
    rule_path(rule_id).unlink(missing_ok=True)


# A rule belongs to one control (stig_id / vuln_id) and can be shared with more controls that check the same thing
# (e.g. the same requirement in the Switch and Router NDM STIGs): rule["links"] = [{stig_id, vuln_id, check_hash}].
# Each control keeps its own check_hash, so a DISA change to one control flags only that control.

def rule_targets(rule):
    """Every control the rule answers: its own control first, then the ones it is shared with."""
    own = {"stig_id": rule.get("stig_id"), "vuln_id": rule.get("vuln_id"), "check_hash": rule.get("check_hash")}
    return [own] + list(rule.get("links") or [])


def rule_applies(rule, stig_id, vuln_id):
    return any(t["stig_id"] == stig_id and t["vuln_id"] == vuln_id for t in rule_targets(rule))


def rule_check_hash(rule, stig_id, vuln_id):
    """The control check text this rule was last written / reviewed against, for one of its controls."""
    return next((t.get("check_hash") for t in rule_targets(rule)
                 if t["stig_id"] == stig_id and t["vuln_id"] == vuln_id), None)


def set_rule_check_hash(rule, stig_id, vuln_id, check_hash):
    if rule.get("stig_id") == stig_id and rule.get("vuln_id") == vuln_id:
        rule["check_hash"] = check_hash
    for t in rule.get("links") or []:
        if t["stig_id"] == stig_id and t["vuln_id"] == vuln_id:
            t["check_hash"] = check_hash


def mark_rule_reviewed(rule_id, stig_id, vuln_id, check_hash, release,
                       note="Reviewed after STIG update - still valid"):
    def change(r):
        set_rule_check_hash(r, stig_id, vuln_id, check_hash)
        r.setdefault("review_log", []).append({"at": now(), "by": current_user(), "release": release,
                                               "vuln_id": vuln_id, "note": note})
    return modify_rule(rule_id, change)


RULES_EXPORT_FORMAT = "stigtool-rules"
# Fields that identify people or only make sense on this machine; never exported.
PERSONAL_FIELDS = ("created_by", "saved_by", "updated_by", "_rev", "history", "review_log")


def clean_rule(rule):
    """A copy of a rule without author names, edit history or local revision counters."""
    out = {k: copy.deepcopy(v) for k, v in rule.items() if k not in PERSONAL_FIELDS}
    for t in out.get("tests", []):
        t.pop("saved_by", None)
    (out.get("fix_review") or {}).pop("by", None)
    return out


def bundled_rules_path():
    """The rules file shipped with the program (rules/stigtool_rules.json next to main.py)."""
    return paths.root / "rules" / "stigtool_rules.json"


def mask_samples(rule):
    """Mask passwords, keys and communities in the rule's test samples (real device output). A sample whose result
    depends on a masked value is left out instead. Returns how many samples were left out."""
    dropped, kept = 0, []
    for t in rule.get("tests", []):
        masked = {**t, "outputs": {c: redact.redact(x) for c, x in (t.get("outputs") or {}).items()}}
        if masked["outputs"] != t.get("outputs") and (
                engine.evaluate(rule, engine.test_outputs(masked))["status"]
                != engine.evaluate(rule, engine.test_outputs(t))["status"]):
            dropped += 1
            continue
        kept.append(masked)
    if "tests" in rule:
        rule["tests"] = kept
    return dropped


def _holds_secret(c):
    """Does a condition spell out a password, key or community (and not just a pattern for one)?"""
    regex = c.get("how") == "regex" or c.get("check") in ("pattern", "no_pattern")
    hide = redact.redact_regex if regex else redact.redact_baseline
    text = c.get("text") or ""
    return hide(text) != text


def export_rules(path, rules=None, report=None):
    """Write every rule (cleaned) plus the manual-only list to one JSON file. Returns the rule count.
    report: a dict that gets "samples_left_out" (see mask_samples)."""
    db = load_rules()
    chosen = rules if rules is not None else db["rules"]
    data = {"format": RULES_EXPORT_FORMAT, "version": 1, "exported_at": now(),
            "manual_controls": sorted(db.get("manual_controls", [])),
            "rules": [clean_rule(r) for r in sorted(chosen, key=lambda r: (r["stig_id"], r["vuln_id"], r["id"]))]}
    left_out = sum(mask_samples(r) for r in data["rules"])
    if report is not None:
        report["samples_left_out"] = left_out
        report["secret_conditions"] = [r["id"] for r in data["rules"] if any(
            _holds_secret(c) for key in ("pass_logic", "na_logic") for c in (r.get(key) or {}).get("conditions", []))]
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    # One rule per line: still valid JSON, diff-friendly, and safe to copy / paste or split into parts.
    head = {k: v for k, v in data.items() if k != "rules"}
    lines = [json.dumps(r, ensure_ascii=True, separators=(",", ":")) for r in data["rules"]]
    text = json.dumps(head, ensure_ascii=True, separators=(",", ":"))[:-1] + ',"rules":[\n' + ",\n".join(lines) + "\n]}\n"
    json.loads(text)  # never write a file that would not load back
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return len(data["rules"])


SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")  # an ID becomes a file name


def _made_of(value, kind, item):
    """Is it a list / dict of this kind, with only such items in it?"""
    return isinstance(value, kind) and all(isinstance(x, item) for x in (value.values() if kind is dict else value))


def _good_links(rule):
    """Every page looks through the links of every rule: one bad link would stop them all, for the whole team."""
    links = rule.get("links") or []
    return _made_of(links, list, dict) and all(
        isinstance(t.get("stig_id"), str) and isinstance(t.get("vuln_id"), str) for t in links)


def _good_condition(c):
    c = {**engine.NEW_CONDITION, **c}
    return (all(isinstance(c[k], str) for k in engine.NEW_CONDITION if k not in ("value", "ignore_case"))
            and c["check"] in engine.CHECKS and c["scope"] in engine.SCOPES and c["op"] in engine.OPS
            and {c["how"], c["section_how"]} <= set(engine.HOWS))


def shape_problem(rule):
    """Which part of a rule from a file is not made the way this program makes it ('' = none). Parts without a value
    are left out of the rule, and the ones the editor needs are filled in."""
    for k in [k for k, v in rule.items() if v is None]:
        del rule[k]
    for k in ("pass_logic", "na_logic"):
        logic = rule.setdefault(k, {})
        if not isinstance(logic, dict):
            return k
        if logic.get("conditions") is None:
            logic["conditions"] = []
        logic.setdefault("mode", "ALL")
        if logic["mode"] not in ("ALL", "ANY") or not _made_of(logic["conditions"], list, dict) \
                or not all(map(_good_condition, logic["conditions"])):
            return f"{k} (its conditions)"
    if not _good_links(rule):
        return "links"
    results = ("not_a_finding", "open", "not_applicable", "not_reviewed")
    if not _made_of(rule.get("tests", []), list, dict) or not all(
            isinstance(t.get("name"), str) and t.get("expected") in results and _made_of(t.get("outputs", {}), dict, str)
            for t in rule.get("tests", [])):
        return "tests"
    for keys, good in ((("stig_id", "vuln_id", "name", "notes"), lambda v: isinstance(v, str)),
                       (("commands", "groups"), lambda v: _made_of(v, list, str)),
                       (("history", "review_log"), lambda v: _made_of(v, list, dict)),
                       (("outcome_text", "fix"), lambda v: _made_of(v, dict, str)),
                       (("fix_review",), lambda v: isinstance(v, dict)),
                       (("version",), lambda v: isinstance(v, int)),
                       (("state",), lambda v: v in ("draft", "active", "retired"))):
        for k in keys:
            if k in rule and not good(rule[k]):
                return k
    return ""


def read_rules_export(path):
    try:
        data = load_json(path, None)
    except ValueError:  # not JSON at all
        data = None
    if not isinstance(data, dict) or data.get("format") != RULES_EXPORT_FORMAT:
        raise ValueError(f"{Path(path).name} is not a STIGTOOL rules export")
    if not isinstance(data.get("rules", []), list) or not _made_of(data.get("manual_controls", []), list, str):
        raise ValueError(f"{Path(path).name} is damaged: its list of rules or of Manual only checks is not a list")
    return data


def import_rules(path, as_drafts=False, check=None):
    """Add rules from an export file. Rules whose ID already exists here are left alone.
    as_drafts: active rules come in as drafts whose fix commands still need a review here.
    check(rule): why an active rule does not work here ('' = it does); such a rule comes in as a draft.

    Returns {"added", "skipped", "manual_added"}.
    """
    data = read_rules_export(path)
    bad = [r.get("id") if isinstance(r, dict) else r for r in data.get("rules", [])
           if not isinstance(r, dict) or not SAFE_ID_RE.match(str(r.get("id") or ""))
           or not r.get("stig_id") or not r.get("vuln_id")]
    if bad:
        raise ValueError(f"{Path(path).name} has {len(bad)} rule(s) without a proper ID, STIG or Vuln ID "
                         f"(first: {bad[0]!r}). Nothing was imported.")
    odd = [f"{r['id']}: {what}" for r in data.get("rules", []) for what in [shape_problem(r)] if what]
    if odd:  # before the first one is saved: a rule that no page can show would be in everybody's way
        raise ValueError(f"{Path(path).name} has {len(odd)} rule(s) with contents this program can not use "
                         f"({'; '.join(odd[:5])}). Nothing was imported.")
    report = {"added": 0, "skipped": 0, "manual_added": 0, "second_rules": [], "problems": []}
    ours = {(t["stig_id"], t["vuln_id"]) for r in load_rules()["rules"]
            if r.get("state") == "active" and not r.get("groups") for t in rule_targets(r)}
    for rule in data.get("rules", []):
        if rule_path(rule["id"]).exists():
            report["skipped"] += 1
            continue
        rule = clean_rule(rule)
        rule.setdefault("history", [])
        rule["imported_at"] = now()
        if as_drafts:
            rule.pop("fix_review", None)
            if rule.get("state") == "active":
                rule["state"] = "draft"
        if rule.get("state") == "active" and not rule.get("groups") and any(
                (t["stig_id"], t["vuln_id"]) in ours for t in rule_targets(rule)):
            rule["state"], rule["is_default"] = "draft", False  # the check has a rule here: never replace it unseen
            report["second_rules"].append(f"{rule['vuln_id']} ({rule['id']})")
        problem = check(rule) if check and rule.get("state") == "active" else ""
        if problem:
            rule["state"], rule["is_default"] = "draft", False
            report["problems"].append(f"{rule['vuln_id']} ({rule['id']}): {problem}")
        save_rule(rule, check=False)
        report["added"] += 1
    incoming = set(data.get("manual_controls", []))

    def change(s):
        before = set(s["manual_controls"])
        report["manual_added"] = len(incoming - before)
        s["manual_controls"] = sorted(before | incoming)
    update_settings(change)
    return report


def load_groups():
    groups = read_folder_cached(paths.groups, (("id", str),))
    s = load_settings()
    return {"groups": groups, "device_overrides": s["device_overrides"],
            "known_devices": s["known_devices"]}


def save_group(group, check=True):
    return _save_record(group_path(group["id"]), group, check)


def modify_group(group_id, change):
    return _modify_record(group_path(group_id), change)


def delete_group(group_id):
    """Delete a device group; a copy of it stays in data/backups."""
    try:
        paths.backups.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(group_path(group_id), paths.backups / f"group-{group_id}-{stamp()}.json")
    except FileNotFoundError:
        pass  # a teammate deleted it already
    group_path(group_id).unlink(missing_ok=True)

    def change(s):
        s["device_overrides"] = {h: g for h, g in s["device_overrides"].items() if g != group_id}
    update_settings(change)


# ---------------------------------------------------------------- edit locks

def _lock_path(kind, record_id):
    return paths.locks / f"{kind}_{record_id}.lock"


def _read_lock(path):
    """The lock's contents; a lock file that is empty or damaged (PC lost power while writing) is no lock."""
    try:
        lock = load_json(path, None)
    except (OSError, ValueError):
        return None
    return lock if isinstance(lock, dict) else None


def lock_holder(kind, record_id):
    """Who else is editing this record, or None. Locks older than LOCK_HOURS are ignored."""
    lock = _read_lock(_lock_path(kind, record_id))
    if not lock:
        return None
    if lock.get("user") == current_user() and lock.get("host") == current_host():
        return None
    try:
        age = datetime.datetime.now() - datetime.datetime.fromisoformat(lock["since"])
        if age.total_seconds() > LOCK_HOURS * 3600:
            return None
    except (KeyError, ValueError):
        return None
    return lock


def acquire_lock(kind, record_id, force=False):
    """Returns the other holder (and does nothing) if someone else has it, else takes the lock."""
    holder = lock_holder(kind, record_id)
    if holder and not force:
        return holder
    save_json(_lock_path(kind, record_id), {"user": current_user(), "host": current_host(), "since": now()})
    return None


def release_lock(kind, record_id):
    path = _lock_path(kind, record_id)
    lock = _read_lock(path)
    if lock and lock.get("user") == current_user() and lock.get("host") == current_host():
        path.unlink(missing_ok=True)


# ---------------------------------------------------------------- checklist templates

def _upgrade(cat):
    """Fill in fields added after a catalog was first imported."""
    for s in cat["stigs"]:
        s.setdefault("short", checklist.short_name(s.get("title"), s["stig_id"]))
    if "viewer" not in cat:
        try:
            cat["viewer"] = checklist.viewer_of(template_path(cat), cat["format"])
        except OSError:
            cat["viewer"] = checklist.FORMAT_LABELS[cat["format"]]
    return cat


_catalog_cache = {}


def list_catalogs():
    """All imported templates, oldest import first. Cached by file time (catalogs never change)."""
    cats = []
    try:
        entries = [e for e in os.scandir(paths.templates) if e.name.endswith(".json") and e.is_file()]
    except FileNotFoundError:
        entries = []
    for e in entries:  # one folder listing; the file times come with it
        key = (e.path, e.stat().st_mtime)
        if key not in _catalog_cache:
            try:
                cat = _upgrade(load_json(e.path, None))
                _catalog_cache[key] = cat if cat.get("imported_at") and cat.get("id") else None
                _unreadable.pop(e.path, None)
            except (OSError, ValueError, KeyError, TypeError) as err:
                _unreadable[e.path] = str(err) or type(err).__name__
                continue
        if _catalog_cache[key]:
            cats.append(_catalog_cache[key])
    return sorted(cats, key=lambda c: c["imported_at"])


def _key(cat, stig):
    return checklist.release_key(stig.get("version"), stig.get("release_info")), cat["imported_at"]


def releases_for(stig_id):
    """[(catalog, stig)] for every imported file containing this STIG, oldest release first."""
    found = [(cat, s) for cat in list_catalogs() for s in cat["stigs"] if s["stig_id"] == stig_id]
    return sorted(found, key=lambda cs: _key(*cs))


def control_index():
    """The newest release of each STIG (any format), keyed by stig_id.

    {stig_id: {"family", "short", "title", "release_info", "release", "controls": {vuln_id: control},
               "order", "formats": {fmt: release label of newest file in that format}}}
    """
    index, fmt_keys = {}, {}
    for cat in list_catalogs():
        for stig in cat["stigs"]:
            sid, key = stig["stig_id"], _key(cat, stig)
            label = checklist.release_label(stig.get("version"), stig.get("release_info"))
            entry = index.get(sid)
            if entry is None or key >= entry["_key"]:
                index[sid] = {
                    "_key": key,
                    "family": stig["family"], "short": stig["short"], "title": stig["title"],
                    "release_info": stig["release_info"], "release": label, "version": stig.get("version"),
                    "template_id": cat["id"],
                    "controls": {c["vuln_id"]: c for c in stig["controls"]},
                    "order": [c["vuln_id"] for c in stig["controls"]],
                    "formats": entry["formats"] if entry else {},
                }
            fk = (sid, cat["format"])
            if fk not in fmt_keys or key >= fmt_keys[fk]:
                fmt_keys[fk] = key
                index[sid]["formats"][cat["format"]] = label
    return dict(sorted(index.items(), key=lambda kv: kv[1]["short"].lower()))


def templates_for(stig_id):
    """Newest-release template of each format (ckl / cklb) that contains this STIG."""
    found = {}
    for cat, _ in releases_for(stig_id):
        found[cat["format"]] = cat
    return found


def template_path(cat):
    return paths.templates / cat["file"]


def import_template(src, rules_db=None):
    """Copy a CKL/CKLB into data/templates (read-only) and build its control catalog.

    Returns (catalog or None, report lines). A file identical to one already imported is skipped.
    """
    src = Path(src)
    parsed = checklist.read_checklist(src)
    digest = sha256_file(src)
    label = checklist.FORMAT_LABELS[parsed["format"]]
    for cat in list_catalogs():
        if cat["sha256"] == digest:
            return None, [f"{src.name}: already imported on {cat['imported_at'][:10]} - skipped."]

    before = control_index()
    families = "-".join(s["family"] for s in parsed["stigs"]) or "CHECKLIST"
    tid = f"{families}_{parsed['format']}_{stamp()}_{secrets.token_hex(2)}"
    dest_name = f"{tid}{src.suffix.lower()}"
    dest = paths.templates / dest_name
    shutil.copy2(src, dest)
    os.chmod(dest, stat.S_IREAD)  # source templates are never edited
    catalog = {
        "id": tid, "file": dest_name, "source_name": src.name, "format": parsed["format"],
        "viewer": parsed["viewer"], "sha256": digest, "imported_at": now(), "imported_by": current_user(),
        "stigs": parsed["stigs"],
    }

    rules = (rules_db or load_rules())["rules"]
    report = []
    for stig in parsed["stigs"]:
        rel = checklist.release_label(stig.get("version"), stig.get("release_info"))
        head = f"{stig['short']} {rel} - {label} ({parsed['viewer']})"
        old = before.get(stig["stig_id"])
        new_key = checklist.release_key(stig.get("version"), stig.get("release_info"))
        if not old:
            report.append(f"{head}\n   NEW STIG: {len(stig['controls'])} checks added to the Rules page.")
            continue
        old_key = checklist.release_key(old.get("version"), old.get("release_info"))
        if new_key < old_key:
            report.append(f"{head}\n   OLDER than the current {old['release']} - kept for history only.")
            continue
        if new_key == old_key:
            report.append(f"{head}\n   Same release as already imported (now available in this format too).")
            continue
        diffs = checklist.compare_controls(list(old["controls"].values()), stig["controls"])
        try:
            moves = carry_over_renumbered(stig["stig_id"], diffs, rel)
        except OSError:  # not imported yet, so that importing it again moves the rest
            os.chmod(dest, stat.S_IWRITE)
            dest.unlink()
            raise
        moved_old = {o["vuln_id"] for o, _ in moves}
        rules = load_rules()["rules"] if moves else rules
        flagged = {d["vuln_id"] for d in diffs
                   if (d["kind"] == "removed" and d["vuln_id"] not in moved_old)
                   or (d["kind"] == "changed" and "check" in d["fields"])}
        flagged |= {n["vuln_id"] for o, n in moves if o["check_hash"] != n["check_hash"]}
        affected = [{"vuln_id": t["vuln_id"], "id": r["id"]} for r in rules if r.get("state") == "active"
                    for t in rule_targets(r) if t["stig_id"] == stig["stig_id"] and t["vuln_id"] in flagged]
        counts = {k: sum(1 for d in diffs if d["kind"] == k) for k in ("added", "removed", "changed")}
        report.append(f"{head}\n   NEW RELEASE (was {old['release']}): {counts['added']} added, "
                      f"{counts['removed']} removed, {counts['changed']} changed."
                      + (f"\n   {len(affected)} active rule(s) need review: "
                         + ", ".join(f"{r['vuln_id']} ({r['id']})" for r in affected) if affected
                         else "\n   No active rules are affected.")
                      + "".join(f"\n   {o['vuln_id']} was re-issued as {n['vuln_id']} ({n['rule_ver']}): its rules, "
                                f"Manual-only flag and group choices moved over"
                                + ("" if o["check_hash"] == n["check_hash"] else " - check text changed, review it")
                                + "." for o, n in moves)
                      + "\n   Use 'Compare releases' on the Checklists page to see the changes.")
    save_json(paths.templates / f"{tid}.json", catalog)
    fmt = load_settings()["output_format"]
    if parsed["format"] != fmt:
        lacking = [s["short"] for s in parsed["stigs"] if fmt not in templates_for(s["stig_id"])]
        if lacking:
            report.append(f"WARNING: the team writes {checklist.FORMAT_LABELS[fmt]} files. {', '.join(lacking)} cannot be "
                          "written until that file is imported too (or the format is changed under Team settings).")
    return catalog, report


def carry_over_renumbered(stig_id, diffs, release):
    """DISA sometimes retires a Vuln ID and re-issues the same requirement under a new one. When a removed control
    and an added one have the same STIG ID (e.g. CISC-ND-000010) or identical check text, everything attached to
    the old Vuln ID follows it: rules (their own control or a shared link), Manual-only flags and groups' rule
    version choices. Each rule keeps the check text it was written against, so a changed check is flagged for
    review. Returns [(old control, new control)]."""
    removed = [d["old"] for d in diffs if d["kind"] == "removed"]
    added = [d["new"] for d in diffs if d["kind"] == "added"]
    moves = []
    for old in removed:
        match = (next((n for n in added if old.get("rule_ver") and n.get("rule_ver") == old["rule_ver"]), None)
                 or next((n for n in added if n["check_hash"] == old["check_hash"]), None))
        if match:
            added.remove(match)
            moves.append((old, match))
    if not moves:
        return moves
    to_new = {o["vuln_id"]: n["vuln_id"] for o, n in moves}
    for rule in load_rules()["rules"]:
        if not any(t["stig_id"] == stig_id and t["vuln_id"] in to_new for t in rule_targets(rule)):
            continue

        def change(r):
            for t in [r] + list(r.get("links") or []):
                if t.get("stig_id") == stig_id and t.get("vuln_id") in to_new:
                    old_id = t["vuln_id"]
                    t["vuln_id"] = to_new[old_id]
                    r.setdefault("review_log", []).append({
                        "at": now(), "by": current_user(), "release": release,
                        "note": f"DISA re-issued {old_id} as {t['vuln_id']} - rule moved over automatically"})
        modify_rule(rule["id"], change)
    old_keys = {f"{stig_id}|{o}": f"{stig_id}|{n}" for o, n in to_new.items()}

    def move_manual(s):
        s["manual_controls"] = sorted({old_keys.get(k, k) for k in s["manual_controls"]})
    update_settings(move_manual)
    for group in load_groups()["groups"]:
        if any(k in old_keys for k in group.get("rule_choices") or {}):
            modify_group(group["id"], lambda g: g.update(
                rule_choices={old_keys.get(k, k): v for k, v in (g.get("rule_choices") or {}).items()}))
    return moves


def remove_template(cat):
    path = template_path(cat)
    if path.exists():
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        path.unlink()
    (paths.templates / f"{cat['id']}.json").unlink(missing_ok=True)


def find_control_version(stig_id, vuln_id, check_hash):
    """(release label, control) of the release whose check text has this fingerprint, newest first."""
    for cat, stig in reversed(releases_for(stig_id)):
        for c in stig["controls"]:
            if c["vuln_id"] == vuln_id and c["check_hash"] == check_hash:
                return checklist.release_label(stig.get("version"), stig.get("release_info")), c
    return None, None


# ---------------------------------------------------------------- runs and scripts

# A run file is large (every device's output). The reviewer's decisions are kept beside it in a small file, one entry
# per check with its own token: Apply writes only that file, and two reviewers working on the same run only clash
# when they decide the SAME check.
DECISION_FIELDS = ("final", "reviewer_changed", "reviewer_comment", "decided", "recheck", "decided_by",
                   "decided_at", "token")


def run_path(run_id):
    return paths.runs / f"{run_id}.json"


def decisions_path(run_id):
    return paths.decisions / f"{run_id}.json"


def _open_results(c):
    """The devices behind an Open / Not Reviewed result, as 'SW1:open'."""
    return sorted(f"{h}:{r['status']}" for h, r in (c.get("per_device") or {}).items()
                  if r["status"] in ("open", "not_reviewed"))


def decision_basis(c):
    """What a reviewer's decision on this check is based on."""
    return {"recommended": c["recommended"], "check_hash": c.get("check_hash"), "devices": _open_results(c)}


def basis_changed(c, decided):
    """The recommendation or the STIG's check text is another one than when it was decided, or a device fails that
    did not then."""
    decided = decided or {}
    return (decided.get("recommended", c["recommended"]) != c["recommended"]
            or (decided.get("check_hash") or c.get("check_hash")) != c.get("check_hash")
            or ("devices" in decided and not set(_open_results(c)) <= set(decided["devices"])))


def _checked_decisions(stored, path):
    """The decisions file's contents, or StoreError when they do not have the right shape."""
    items = (stored or {"decisions": {}}).get("decisions") if isinstance(stored or {}, dict) else None
    if not isinstance(items, dict) or not all(
            isinstance(g, dict) and all(isinstance(d, dict) for d in g.values()) for g in items.values()):
        raise StoreError(f"{path} is damaged, so nothing was changed.")
    return stored


def _apply_decisions(run, stored):
    """Put saved decisions into the run's results. Returns the (group, check) pairs that were new to it."""
    changed = []
    run.pop("decisions_unreadable", None)
    for gid, items in ((stored or {}).get("decisions") or {}).items():
        controls = run.get("results", {}).get(gid, {}).get("controls", {})
        for key, d in items.items():
            c = controls.get(key)
            if c is None:
                run.setdefault("kept_decisions", {}).setdefault(gid, {})[key] = d
            elif c.get("token") != d.get("token"):
                for f in DECISION_FIELDS:
                    c.pop(f, None)
                c.update(d)
                if not (d.get("decided") or d.get("reviewer_changed") or d.get("reviewer_comment")):
                    c["final"] = c["recommended"]  # taken back: the result is the one of THIS evaluation
                elif basis_changed(c, d.get("decided")):
                    c["recheck"] = True  # decided on an older evaluation
                    if not d.get("reviewer_changed"):  # agreed with what was suggested then: that is no result of now
                        c["final"] = c["recommended"]
                    c["reviewer_changed"] = c.get("final") != c["recommended"]
                changed.append((gid, key))
    return changed


def merge_decisions(run):
    """Take over what teammates decided in this run since it was loaded."""
    path = decisions_path(run["id"])
    changed = _apply_decisions(run, _checked_decisions(read_json_cached(path), path))
    if str(path) in _unreadable:  # nobody may write a checklist without the decisions in it
        run["decisions_unreadable"] = f"{path} cannot be read.\n\n{_unreadable[str(path)]}"
    return changed


def save_decisions(run_id, group_id, changes, known, force=False):
    """Save decisions of one group's checks. changes: {check: decision fields}; known: {check: the token the
    reviewer was looking at}. When a teammate decided one of the same checks in the meantime nothing is saved.
    Returns (conflicts {check: their decision}, saved {check: decision with its token})."""
    path = decisions_path(run_id)
    with write_lock(f"decisions_{run_id}"):
        stored = _checked_decisions(read_strict(path, None), path) or {"run": run_id, "decisions": {}}
        items = stored["decisions"].setdefault(group_id, {})
        conflicts = {k: items[k] for k in changes if k in items and items[k].get("token") != known.get(k)}
        if conflicts and not force:
            return conflicts, {}
        # (an undo puts back whose decision it was)
        saved = {k: {**d, "decided_by": d.get("decided_by") or current_user(), "decided_at": d.get("decided_at") or now(),
                     "token": secrets.token_hex(6)}
                 for k, d in changes.items()}
        items.update(saved)
        save_json(path, stored)
    return {}, saved


def run_summary(run):
    return {"id": run["id"], "source_name": run.get("source_name", ""), "devices": len(run.get("devices", [])),
            "created_by": run.get("created_by", "?"), "saved_by": run.get("saved_by", ""),
            "groups": sorted(run.get("results", {}))}


def save_run(run):
    """Write the whole run (after an import or a re-run). Teammates' decisions saved meanwhile are kept."""
    with write_lock(f"decisions_{run['id']}"):
        path = decisions_path(run["id"])
        _apply_decisions(run, _checked_decisions(read_strict(path, None), path))
        run["saved_by"], run["saved_at"] = current_user(), now()
        save_json(run_path(run["id"]), run, indent=None)
        try:
            save_json(paths.run_index / f"{run['id']}.json", run_summary(run))
        except OSError:
            pass  # only makes the list of runs faster
    return run_path(run["id"]).stat().st_mtime


def list_runs():
    return sorted(paths.runs.glob("*.json"), reverse=True)


def load_run(path):
    """A run with the reviewers' decisions put in. Raises StoreError when the file is damaged."""
    run = read_strict(path, None)
    if run is not None and not (isinstance(run, dict) and run.get("id") and "devices" in run):
        raise StoreError(f"{path} is not an assessment run.")
    if run:
        path = decisions_path(run["id"])
        try:
            _apply_decisions(run, _checked_decisions(read_strict(path, None), path))
        except StoreError as e:
            _unreadable[str(path)] = run["decisions_unreadable"] = str(e)
    return run


def list_run_summaries(limit=200):
    """[(path, summary)] newest first, without opening the runs. A damaged run has "error" in its summary."""
    out = []
    for path in list_runs()[:limit]:
        summary = read_json_cached(paths.run_index / path.name)
        if not summary:  # made by an older version of the tool
            try:
                summary = run_summary(load_run(path))
                try:
                    save_json(paths.run_index / path.name, summary)
                except OSError:
                    pass  # made again the next time
            except (OSError, ValueError, KeyError, TypeError) as e:
                summary = {"id": path.stem, "error": str(e) or type(e).__name__}
        out.append((path, summary))
    return out


def new_run_id():
    return f"{stamp()}-{secrets.token_hex(2)}"  # two people may import in the same second


def archive_evidence(src):
    """Keep an untouched copy of the imported SolarWinds file, original name preserved."""
    src = Path(src)
    folder = paths.evidence / f"{stamp()}_{secrets.token_hex(2)}"
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / src.name
    shutil.copy2(src, dest)
    return dest


def save_script_record(record):
    save_json(paths.scripts / f"{record['script_id']}.json", record)


def load_script_record(script_id):
    if not script_id:
        return None
    try:
        return load_json(paths.scripts / f"{script_id}.json", None)
    except (OSError, ValueError):
        return None  # only used to recognise commands; the import does without


# ---------------------------------------------------------------- one-time upgrade of older data

def migrate_legacy():
    """Split the single rules.json / groups.json used by the first version into per-record files."""
    legacy_rules = paths.data / "rules.json"
    if legacy_rules.exists():
        db = load_json(legacy_rules, {})
        for r in db.get("rules", []):
            if not rule_path(r["id"]).exists():
                save_json(rule_path(r["id"]), r)
        manual = db.get("manual_controls", [])
        update_settings(lambda s: s.__setitem__("manual_controls", sorted(set(s["manual_controls"]) | set(manual))))
        legacy_rules.rename(legacy_rules.with_name(f"rules.json.migrated-{stamp()}"))
    legacy_groups = paths.data / "groups.json"
    if legacy_groups.exists():
        db = load_json(legacy_groups, {})
        for g in db.get("groups", []):
            if not group_path(g["id"]).exists():
                save_json(group_path(g["id"]), g)

        def change(s):
            s["device_overrides"].update({k.upper(): v for k, v in db.get("device_overrides", {}).items()})
            s["known_devices"].update({k.upper(): v for k, v in db.get("known_devices", {}).items()})
        update_settings(change)
        legacy_groups.rename(legacy_groups.with_name(f"groups.json.migrated-{stamp()}"))
