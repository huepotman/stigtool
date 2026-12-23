"""Groups, rule selection, assessment runs, and output packages.

Group record (data/groups.json):
  {"id": "CAMPUS-ACCESS", "description": "...", "patterns": ["*-ACCESS"],
   "stigs": ["Cisco_IOS_XE_Switch_NDM_STIG", ...],
   "rule_choices": {"<stig_id>|<vuln_id>": "<rule id>" | "manual"}}

Group result for a control (worst device wins):
  any device Not Reviewed (missing / bad evidence) -> Not Reviewed
  else any device Open                             -> Open
  else every device Not Applicable                 -> Not Applicable
  else                                             -> Not a Finding
Controls with no rule are "manual": the template's values are left untouched unless a
reviewer sets a status.
"""
import contextlib
import difflib
import fnmatch
import re
from collections import Counter, defaultdict
from pathlib import Path

import checklist
import collect
import rules as engine
import store
from redact import redact
from checklist import STATUS_LABELS

TOOL = "STIGTOOL"


def key_of(stig_id, vuln_id):
    return f"{stig_id}|{vuln_id}"


NOT_AUTOMATED = "Not automated (left as is)"  # no rule for this check: the checklist keeps its current value


def label(status):
    return STATUS_LABELS.get(status, NOT_AUTOMATED if status is None else str(status))


def is_expected_open(c, which="final"):
    """Open on purpose: the rule says this finding is intentional (e.g. risk acceptance recommended)."""
    return c.get(which) == "open" and bool(c.get("expected_open"))


def needs_decision(c):
    """Open / Not Reviewed that nobody has looked at yet. Applying a result with a reviewer comment (the same
    result to confirm it, or a different one) counts as the reviewer's decision. A decision has to be confirmed
    again when what it was based on changed (see review_reasons)."""
    if review_reasons(c):
        return True
    return (c.get("final") in ("open", "not_reviewed") and not is_expected_open(c)
            and not (c.get("reviewer_comment") or "").strip())


def has_decision(c):
    return bool(c.get("reviewer_changed") or c.get("decided") or (c.get("reviewer_comment") or "").strip())


def review_reasons(c):
    """Why a result needs a look even if it reads Not a Finding, or was decided before: [plain sentences]."""
    out = []
    if c.get("stig_changed") and (c.get("decided") or {}).get("check_hash") != c.get("check_hash"):
        out.append("DISA changed the check text after this rule was last reviewed, so the rule may be checking the "
                   "wrong thing.")
    before = (c.get("decided") or {}).get("before")
    if c.get("recheck") and before:
        now, then = result_label({**c, "final": c["recommended"]}), result_label({**c, "final": before.get("recommended")})
        more = [d.rsplit(":", 1)[0] for d in store.decision_basis(c)["devices"] if d not in before.get("devices", [])]
        out.append(f"Comment brought over from run {before.get('run', '?')}, where the result was {label(before.get('final'))}"
                   + (f" (by {before['by']})" if before.get("by") else "") + ". "
                   + (f"The tool found {then} then and finds {now} now: does the comment still fit?" if then != now else
                      f"Same result now, but not on the same devices. New: {', '.join(more[:6])}{'...' if len(more) > 6 else ''}." if more
                      else "Nothing new fails now.")
                   + (" DISA changed the check text since then." if (before.get("check_hash") or c.get("check_hash"))
                      != c.get("check_hash") else ""))
    elif c.get("recheck"):
        out.append("The recommended result, which devices fail, or the STIG's check text changed after the reviewer "
                   "decided this.")
    return out


def comment_misfit(c):
    """The result the reviewer's comment was written for (also in the run it was brought over from), when it is not the
    result now and that was not confirmed yet; else None."""
    decided = (c.get("decided") or {}) if c.get("recheck") and (c.get("reviewer_comment") or "").strip() else {}
    then = (decided.get("before") or decided).get("final")
    return then if then != c.get("final") else None


def decision(c, final, comment):
    """The fields that record a reviewer's decision on this check (see store.DECISION_FIELDS)."""
    return {"final": final, "reviewer_comment": comment, "reviewer_changed": final != c["recommended"],
            "decided": {**store.decision_basis(c), "final": final}, "recheck": False}


def no_decision(c):
    return {"final": c["recommended"], "reviewer_comment": "", "reviewer_changed": False, "decided": None,
            "recheck": False}


def result_label(c, which="final"):
    """Like label(), but shows intentional findings as 'Open (expected)'."""
    return "Open (expected)" if is_expected_open(c, which) else label(c.get(which))


def outcome_prefix(c):
    """The rule author's Finding Details text for this control's final result, placeholders filled in."""
    status = c.get("final")
    devices = [h for h, r in c.get("per_device", {}).items() if r["status"] == status]
    return engine.outcome_text({"outcome_text": c.get("outcome_text")}, status, devices)


# ---------------------------------------------------------------- rules and groups

def rules_for_control(rules_db, stig_id, vuln_id, include_retired=False):
    """Rules that answer this control: its own rules, then rules shared from other controls."""
    rs = [r for r in rules_db["rules"] if store.rule_applies(r, stig_id, vuln_id)
          and (include_retired or r.get("state") != "retired")]
    return sorted(rs, key=lambda r: (r["stig_id"], r["vuln_id"]) != (stig_id, vuln_id))


def same_words(text):
    """Text compared across STIGs: case, spacing and the device word (switch / router) do not matter."""
    text = re.sub(r"\b(switch|router|device)(es|s)?\b", "device", (text or "").lower())
    return " ".join(text.replace(".", " ").split())


def _word_key(word):
    """A word as compared across STIGs: case, surrounding punctuation and switch / router do not matter."""
    w = word.lower().strip(".,;:()\"'")
    return "device" if re.fullmatch(r"(switch|router|device)(es|s)?", w) else w


def text_similarity(mine, other):
    """How alike two texts are, 0-100, comparing words loosely (see _word_key)."""
    a, b = [_word_key(w) for w in (mine or "").split()], [_word_key(w) for w in (other or "").split()]
    if not a and not b:
        return 100
    return round(100 * difflib.SequenceMatcher(None, a, b, autojunk=False).ratio())


def text_diff(mine, other, loose=True):
    """Word diff of two texts: [(kind, text)] with kind 'same', 'mine' (only in mine) or 'other' (only in other).

    loose ignores case, punctuation, spacing and switch / router wording; 'same' parts show the other text's words.
    """
    a, b = re.split(r"(\s+)", mine or ""), re.split(r"(\s+)", other or "")

    def key(tok):
        if not loose:
            return tok
        return " " if not tok.strip() else _word_key(tok)
    out = []
    matcher = difflib.SequenceMatcher(None, [key(t) for t in a], [key(t) for t in b], autojunk=False)
    for op, i1, i2, j1, j2 in matcher.get_opcodes():
        if op == "equal":
            out.append(("same", "".join(b[j1:j2])))
            continue
        if i2 > i1:
            out.append(("mine", "".join(a[i1:i2])))
        if j2 > j1:
            out.append(("other", "".join(b[j1:j2])))
    return out


# The part of a product a DISA network STIG covers: Cisco IOS XE Switch NDM / RTR / L2S are one product's STIGs.
STIG_PARTS = ("NDM", "RTR", "L2S", "ALG", "FW", "IDPS", "VPN", "MCAST")


def stig_family(stig_short):
    """('Cisco IOS XE Switch', 'NDM') for 'Cisco IOS XE Switch NDM'. A STIG with no part (an OS or application STIG)
    is its own family: ('Microsoft Windows Server 2022', '')."""
    head, _, last = stig_short.rpartition(" ")
    return (head, last) if head and last.upper() in STIG_PARTS else (stig_short, "")


def platform(stig_short):
    """Device OS a STIG is written for, from its short name ('Cisco NX OS Switch NDM' -> 'NX-OS')."""
    name = stig_short.lower()
    return "NX-OS" if "nx os" in name or "nx-os" in name else "IOS-XE" if "ios xe" in name or "ios-xe" in name \
        else stig_short


def match_reason(control, refs):
    """Why this control looks like the same check as one of refs, or ''."""
    for ref in refs:
        if control["check_hash"] == ref["check_hash"] or same_words(control["check"]) == same_words(ref["check"]):
            return "same check text"
    for ref in refs:
        if control["rule_ver"] and control["rule_ver"] == ref["rule_ver"]:
            return "same STIG ID"
    for ref in refs:
        if same_words(control["title"]) == same_words(ref["title"]):
            return "same title"
    return ""


def resolve_rule(group, rules_db, stig_id, vuln_id):
    """The active rule this group uses for a check, or None (manual).

    1. the group's own choice for this check (Rule versions), 2. a version made for this group (rule["groups"]),
    3. the default version - one meant for all groups. A version made only for other groups is never used.
    """
    choice = (group.get("rule_choices") or {}).get(key_of(stig_id, vuln_id))
    if choice == "manual":
        return None
    active = [r for r in rules_for_control(rules_db, stig_id, vuln_id) if r.get("state") == "active"]
    for r in active:
        if r["id"] == choice:
            return r
    for r in active:
        if group.get("id") in (r.get("groups") or []):
            return r
    general = [r for r in active if not r.get("groups")]
    for r in general:
        if r.get("is_default"):
            return r
    return general[0] if general else None


def used_by_text(rule):
    """Which device groups use a rule version, in words for lists and the editor."""
    if rule.get("groups"):
        return "Only " + ", ".join(rule["groups"])
    if rule.get("is_default", True):
        return "All groups (default)"
    return "Spare version - used only where a group picks it"


def control_state(rules_db, stig_id, control):
    """Work queue state for a control."""
    key = key_of(stig_id, control["vuln_id"])
    if key in rules_db.get("manual_controls", []):
        return "Manual only"
    rs = rules_for_control(rules_db, stig_id, control["vuln_id"])
    if not rs:
        return "Needs rule"
    active = [r for r in rs if r.get("state") == "active"]
    if any(store.rule_check_hash(r, stig_id, control["vuln_id"]) != control["check_hash"] for r in active):
        return "STIG changed - review"
    return "Active" if active else "Draft"


def group_plan(group, rules_db, index):
    """[(stig_id, control, rule_or_None)] for every control in the group's STIGs."""
    plan = []
    for stig_id in group.get("stigs", []):
        stig = index.get(stig_id)
        if not stig:
            continue
        for vuln_id in stig["order"]:
            control = stig["controls"][vuln_id]
            plan.append((stig_id, control, resolve_rule(group, rules_db, stig_id, vuln_id)))
    return plan


def coverage(group, rules_db, index):
    """Per STIG in the group: how many controls are automated, manual-only, or not built yet."""
    manual = set(rules_db.get("manual_controls", []))
    choices = group.get("rule_choices") or {}
    rows = []
    for stig_id in group.get("stigs", []):
        stig = index.get(stig_id)
        if not stig:
            continue
        row = {"stig_id": stig_id, "short": stig["short"], "release": stig["release"], "total": 0,
               "automated": 0, "manual": 0, "no_rule": 0, "draft": 0, "changed": 0}
        for vuln_id in stig["order"]:
            control = stig["controls"][vuln_id]
            key = key_of(stig_id, vuln_id)
            rule = resolve_rule(group, rules_db, stig_id, vuln_id)
            row["total"] += 1
            if rule:
                row["automated"] += 1
                if store.rule_check_hash(rule, stig_id, vuln_id) != control["check_hash"]:
                    row["changed"] += 1
            elif key in manual or choices.get(key) == "manual":
                row["manual"] += 1
            elif rules_for_control(rules_db, stig_id, vuln_id):
                row["draft"] += 1
            else:
                row["no_rule"] += 1
        rows.append(row)
    return rows


def commands_for_groups(groups, rules_db, index):
    """{command: set('NDM V-220524', ...)} for every active rule the groups use."""
    sources = defaultdict(set)
    for g in groups:
        for stig_id, control, rule in group_plan(g, rules_db, index):
            if rule:
                for cmd in rule["commands"]:
                    if cmd.strip():
                        sources[cmd.strip()].add(f"{index[stig_id]['short']} {control['vuln_id']}")
    return dict(sources)


HOST_SPLIT = re.compile(r"[\s,;]+")
IP_LIKE = re.compile(r"^\(?(?=[^.:]*[.:])[0-9a-fA-F.:]+\)?$")  # (DC1 or BED2 is a name)


def parse_hostnames(text):
    """Hostnames from pasted text: one per line, or separated by commas / spaces / tabs (an Excel column, a
    SolarWinds list). IP addresses and '(...)' bits are ignored. Returned upper-case, in order, without repeats."""
    out = []
    for tok in HOST_SPLIT.split(text or ""):
        tok = tok.strip().strip("\"'")
        if not tok or IP_LIKE.match(tok) or tok.startswith("("):
            continue
        tok = tok.rstrip(":").upper()
        if tok and tok not in out:
            out.append(tok)
    return out


def assign_group(host, groups_db):
    """(group_id or "", how) - explicit override first, then hostname pattern."""
    override = groups_db.get("device_overrides", {}).get(host.upper())
    if override and find_group(groups_db, override):  # not one to a group that was deleted
        return override, "override"
    for g in groups_db.get("groups", []):
        for pat in g.get("patterns", []):
            if pat.strip() and fnmatch.fnmatch(host.upper(), pat.strip().upper()):
                return g["id"], f"pattern {pat.strip()}"
    return "", "unassigned"


def find_group(groups_db, group_id):
    return next((g for g in groups_db.get("groups", []) if g["id"] == group_id), None)


# ---------------------------------------------------------------- runs

def new_run(parsed, source_file, groups_db):
    membership = {}
    for d in parsed["devices"]:
        gid, how = assign_group(d["host"], groups_db)
        membership[d["host"]] = {"group": gid, "how": how}
        d["imported"] = store.now()
    return {
        "id": store.new_run_id(),
        "created": store.now(),
        "created_by": store.current_user(),
        "source_file": str(source_file),
        "source_name": Path(source_file).name,
        "warnings": parsed["warnings"],
        "devices": parsed["devices"],
        "membership": membership,
        "results": {},
    }


def missing_devices(run, groups_db):
    """{group: [known devices of that group with no output in this run]}, for the groups the run covers."""
    have = {d["host"].upper() for d in run["devices"]}
    covered = {m["group"] for m in run["membership"].values() if m["group"]}
    out = defaultdict(list)
    for host in sorted(groups_db.get("known_devices", {})):
        gid = assign_group(host, groups_db)[0]
        if gid in covered and host.upper() not in have:
            out[gid].append(host)
    return dict(out)


ABSENT = " known device(s) are not in this "


def absent_warnings(run, groups_db):
    return [f"{gid}: {len(hosts)}{ABSENT}run: {', '.join(hosts[:8])}"
            + (f" and {len(hosts) - 8} more" if len(hosts) > 8 else "")
            for gid, hosts in missing_devices(run, groups_db).items()]


def add_to_run(run, other, groups_db=None):
    """Put the devices of another import into this run: new ones are added, ones already there are replaced (a
    retry). A failed retry never replaces output that was good. Evaluate the run afterwards.
    Returns {"added": [...], "replaced": [...], "kept": [...]}."""
    report = {"added": [], "replaced": [], "kept": []}
    at = {d["host"].upper(): i for i, d in enumerate(run["devices"])}
    for d in other["devices"]:
        i = at.get(d["host"].upper())
        if i is None:
            run["devices"].append(d)
            run["membership"][d["host"]] = other["membership"][d["host"]]
            report["added"].append(d["host"])
        elif d["status"] != "ok" and run["devices"][i]["status"] == "ok":
            report["kept"].append(d["host"])
        else:
            old = run["devices"][i]["host"]
            run["devices"][i] = d
            run["membership"].pop(old, None)
            run["membership"][d["host"]] = other["membership"][d["host"]]
            report["replaced"].append(d["host"])
    run.setdefault("more_sources", []).append({"source_file": other["source_file"],
                                               "source_name": other["source_name"], "added": store.now()})
    # What was said about the earlier output of a replaced device, or about devices missing from one file, is over
    new = tuple(f"{h}:" for h in report["replaced"])
    run["warnings"] = [w for w in run.get("warnings", []) if not (new and w.startswith(new)) and ABSENT not in w]
    run["warnings"] += [w for w in other.get("warnings", []) if w not in run["warnings"] and ABSENT not in w
                        and not w.startswith(tuple(f"{h}:" for h in report["kept"]) or ("\0",))]
    run["warnings"] += absent_warnings(run, groups_db) if groups_db else []
    run["script_ids"] = sorted(set(run.get("script_ids", [])) | set(other.get("script_ids", [])))
    return report


def carry_decisions(old_run, run):
    """Bring the reviewer's comments and changed results of an earlier run into a freshly evaluated one, for the
    same group and check. Each one has to be confirmed again (recheck). Returns how many were brought over."""
    n = 0
    for gid, res in run["results"].items():
        before = old_run.get("results", {}).get(gid, {}).get("controls", {})
        for k, c in res["controls"].items():
            prev = before.get(k)
            if not prev:  # DISA re-issued the check under a new Vuln ID
                prev = next((p for p in before.values() if c["rule_ver"] and p.get("rule_ver") == c["rule_ver"]
                             and p.get("stig_id") == c["stig_id"]), None)
            if not prev or not has_decision(prev):
                continue
            # (another rule answers it now: the comment comes along, the result does not)
            same = prev["recommended"] == c["recommended"] and prev.get("rule_id") == c["rule_id"]
            c.update(reviewer_comment=prev.get("reviewer_comment", ""), recheck=True,
                     final=prev["final"] if same else c["recommended"],
                     reviewer_changed=bool(same and prev.get("reviewer_changed")))
            # Not confirmed there either: the comment was written for what was found when it was decided, not for prev
            then = (prev.get("decided") or {}) if prev.get("recheck") else {}
            c["decided"] = {"recommended": c["recommended"], "final": c["final"], "before": then.get("before") or {
                "run": old_run.get("id"), "final": prev["final"], "recommended": prev["recommended"],
                "by": prev.get("decided_by"), **store.decision_basis(prev),
                **{f: then[f] for f in ("final", "recommended", "check_hash", "devices") if f in then}}}
            n += 1
    return n


def evaluate_run(run, groups_db, rules_db, index, progress=None):
    """(Re)compute recommendations for every group in the run. Keeps reviewer decisions; one whose recommended
    result changed is marked "recheck". progress(done, total) is called after each device."""
    for d in run["devices"]:  # runs imported by an older version did not check the output this strictly
        for cmd, ev in d["outputs"].items():
            if ev["status"] == "ok":
                status, problem = collect.check_output(cmd, ev["text"])
                if status != "ok":
                    ev.update(status=status, problem=problem)
    by_group = defaultdict(list)
    for d in run["devices"]:
        gid = run["membership"].get(d["host"], {}).get("group")
        if gid:
            by_group[gid].append(d)
    old, kept = run.get("results", {}), run.get("kept_decisions") or {}
    results, orphans = {}, {}
    total, done = sum(len(v) for g, v in by_group.items() if find_group(groups_db, g)), 0
    for gid, devices in sorted(by_group.items()):
        group = find_group(groups_db, gid)
        if not group:
            continue
        controls = {}
        plan = group_plan(group, rules_db, index)
        old_controls = old.get(gid, {}).get("controls", {})
        planned = {key_of(sid, control["vuln_id"]) for sid, control, _ in plan}
        reissued = {(c.get("stig_id"), c["rule_ver"]): c for k, c in {**kept.get(gid, {}), **old_controls}.items()
                    if k not in planned and c.get("rule_ver") and has_decision(c)}
        # One device at a time: its outputs are split into lines and sections once for all the rules.
        rules_used = {rule["id"]: rule for _, _, rule in plan if rule}
        found = {rid: {} for rid in rules_used}
        for d in devices:
            for rid, rule in rules_used.items():
                if d["status"] != "ok":
                    res = {"status": "not_reviewed", "reasons": [f"Collection failed: {d['error']}"], "evidence": []}
                else:
                    res = engine.evaluate(rule, d["outputs"])
                found[rid][d["host"]] = {
                    "status": res["status"], "reasons": [redact(r) for r in res["reasons"]],
                    "evidence": [redact(e) for e in res["evidence"]],
                    "failed_sections": res.get("failed_sections", []),
                    "failed_by_condition": res.get("failed_by_condition", {}),
                    "no_sections": res.get("no_sections", [])}
            done += 1
            if progress:
                progress(done, total)
        for stig_id, control, rule in plan:
            k = key_of(stig_id, control["vuln_id"])
            rec = {
                "stig_id": stig_id, "family": index[stig_id]["short"],
                "vuln_id": control["vuln_id"], "rule_ver": control["rule_ver"],
                "title": control["title"], "severity": control["severity"],
                "template_status": control.get("template_status", "not_reviewed"),
                "check_hash": control["check_hash"],
                "stig_changed": bool(rule) and store.rule_check_hash(rule, stig_id, control["vuln_id"])
                != control["check_hash"],
                "rule_id": rule["id"] if rule else None,
                "rule_name": rule.get("name", "") if rule else "",
                "rule_version": rule.get("version", 1) if rule else None,
                "outcome_text": dict(rule.get("outcome_text") or {}) if rule else {},
                "expected_open": bool(rule.get("expected_open")) if rule else False,
                "per_device": {}, "recommended": None, "details": "",
            }
            if rule:
                rec["per_device"] = found[rule["id"]]
                rec["recommended"] = rollup([v["status"] for v in rec["per_device"].values()])
                rec["details"] = finding_details(rec, run)
            prev = old_controls.get(k) or kept.get(gid, {}).get(k) or {}
            if not prev and (stig_id, control["rule_ver"]) in reissued:  # the same check under a new Vuln ID
                prev = {**reissued[stig_id, control["rule_ver"]], "recheck": True, "token": None}
            prev = _with_basis(prev)
            rec["reviewer_comment"] = prev.get("reviewer_comment", "")
            for f in ("decided", "decided_by", "decided_at", "token"):
                if prev.get(f):
                    rec[f] = prev[f]
            rec["recheck"] = has_decision(prev) and (
                bool(prev.get("recheck")) or store.basis_changed(rec, prev.get("decided") or
                                                                 {"recommended": prev.get("recommended")}))
            decided = prev.get("decided") or {}
            if prev.get("reviewer_changed") or decided.get("final", decided.get("recommended")) != decided.get(
                    "recommended"):
                want = decided["final"] if "final" in decided else prev["final"]
                rec.update(final=want, reviewer_changed=want != rec["recommended"])
            else:
                rec.update(final=rec["recommended"], reviewer_changed=False)
            controls[k] = rec
        lost = {k: c for k, c in {**kept.get(gid, {}), **old.get(gid, {}).get("controls", {})}.items()
                if k not in controls and has_decision(c)}
        if lost:
            orphans[gid] = {k: _only_decision(c) for k, c in lost.items()}
        results[gid] = {"devices": [d["host"] for d in devices], "controls": controls}
        run.setdefault("coverage", {})[gid] = coverage(group, rules_db, index)
    for gid in {*old, *kept} - set(results):  # the group has no devices (or no longer exists) right now
        lost = {k: _only_decision(c) for k, c in {**kept.get(gid, {}), **old.get(gid, {}).get("controls", {})}.items()
                if has_decision(c)}
        if lost:
            orphans[gid] = lost
    run["kept_decisions"] = orphans  # come back when the check or group does
    run["results"] = results
    run["stig_names"] = {sid: s["short"] for sid, s in index.items()}
    run["stig_releases"] = {sid: s["release"] for sid, s in index.items()}
    run["evaluated"] = store.now()
    run["port_roles"] = dict(engine.PORT_ROLES)
    ours = [str(store.paths.rules), str(store.paths.groups)]
    run["unreadable"] = [Path(p).name for p, _ in store.unreadable() if str(Path(p).parent) in ours]
    return run


def _with_basis(c):
    """An evaluated check whose decision was saved by an older version of the tool, which did not write down what it was
    based on (or not which devices failed): that is what this evaluation says."""
    decided = c.get("decided") or {}
    if not has_decision(c) or not c.get("per_device") or "devices" in decided:
        return c
    return {**c, "decided": {"recommended": c["recommended"], "final": c["final"], **decided,
                             "devices": store.decision_basis(c)["devices"]}}


def _only_decision(c):
    c = _with_basis(c)
    return {"recommended": c.get("recommended"), "stig_id": c.get("stig_id"), "rule_ver": c.get("rule_ver"), **{f: c[f] for f in store.DECISION_FIELDS if f in c}}


# Rules used to have an "Extra comment" that was added to the checklist for EVERY result. It was removed: text
# that is true for one result (the usual case, e.g. "Not a finding because logging is enabled") said the wrong
# thing on the others. Old rules are converted once into per-result Reason text.
RESULT_PHRASES = {"not_a_finding": r"\bnot\s+a\s+finding\b", "not_applicable": r"\bnot\s+applicable\b",
                  "open": r"\b(this\s+is\s+a\s+finding|is\s+open|open\s+finding)\b"}
REASON_RESULTS = ("not_a_finding", "open", "not_applicable")


def comment_to_reasons(rule):
    """{result: new Reason text} for a rule's old Extra comment: only the result it names, if it names exactly
    one; otherwise every result, as before (added after any Reason text the result already has)."""
    text = (rule.get("comment") or "").strip()
    if not text:
        return {}
    named = [res for res, rx in RESULT_PHRASES.items() if re.search(rx, text, re.I)]
    targets = named if len(named) == 1 else REASON_RESULTS
    current = rule.get("outcome_text") or {}
    return {res: ((current.get(res) or "").rstrip() + "\n\n" + text).strip() for res in targets}


def move_extra_comments(rules):
    """One-time tidy: each rule's Extra comment becomes Reason text (see comment_to_reasons). Returns how many
    rules changed."""
    changed = 0
    for rule in rules:
        if "comment" not in rule:
            continue

        def change(r):
            moved = comment_to_reasons(r)
            r["outcome_text"] = {**(r.get("outcome_text") or {}), **moved}
            r.pop("comment", None)
            if moved:
                r.setdefault("review_log", []).append({
                    "at": store.now(), "by": store.current_user(),
                    "note": "'Extra comment' moved into the Reason text for: " + ", ".join(label(x) for x in moved)})
        store.modify_rule(rule["id"], change)
        changed += 1
    return changed


def out_of_date(run, groups_db, rules_db, index):
    """What changed since the run was assessed: {"checks": n, "devices": n}. A check counts when the rule the
    group would use now differs (another rule, a new revision, retired) or the group's STIGs changed; a device
    counts when it would now land in another group."""
    checks = 0
    roles_changed = (run or {}).get("port_roles", engine.PORT_ROLES) != engine.PORT_ROLES
    for gid, res in (run or {}).get("results", {}).items():
        group = find_group(groups_db, gid)
        if not group:
            checks += len(res["controls"])
            continue
        plan = {key_of(sid, c["vuln_id"]): (rule, c) for sid, c, rule in group_plan(group, rules_db, index)}
        checks += len(set(res["controls"]) ^ set(plan))
        for k, (rule, control) in plan.items():
            rec = res["controls"].get(k)
            if rec and ((rule or {}).get("id") != rec["rule_id"]
                        or (rule and rule.get("version", 1) != rec["rule_version"])
                        or (rule and roles_changed and "role:" in str(rule.get("pass_logic")) + str(rule.get("na_logic")))
                        or rec.get("check_hash", control["check_hash"]) != control["check_hash"]
                        or (rule and "stig_changed" in rec and rec["stig_changed"] !=
                            (store.rule_check_hash(rule, rec["stig_id"], rec["vuln_id"]) != control["check_hash"]))):
                checks += 1
    devices = sum(1 for host, m in (run or {}).get("membership", {}).items()
                  if assign_group(host, groups_db)[0] != m.get("group"))
    return {"checks": checks, "devices": devices}


def rollup(statuses):
    if not statuses:
        return "not_reviewed"
    if "not_reviewed" in statuses:
        return "not_reviewed"
    if "open" in statuses:
        return "open"
    if all(s == "not_applicable" for s in statuses):
        return "not_applicable"
    return "not_a_finding"


def finding_details(rec, run):
    by_status = defaultdict(list)
    for host, r in rec["per_device"].items():
        by_status[r["status"]].append(host)
    counts = ", ".join(f"{len(h)} {label(s)}" for s, h in sorted(by_status.items()))
    out = [
        f"{TOOL} automated assessment (run {run['id']}, evidence file {run['source_name']})",
        f"Rule {rec['rule_id']} v{rec['rule_version']} \"{rec['rule_name']}\"",
        f"Devices assessed: {len(rec['per_device'])} - {counts}",
        f"Group result: {label(rec['recommended'])}",
    ]
    for status in ("open", "not_reviewed", "not_applicable", "not_a_finding"):
        hosts = by_status.get(status)
        if not hosts:
            continue
        out.append("")
        out.append(f"{label(status)} ({len(hosts)}): {', '.join(hosts)}")
        sample = rec["per_device"][hosts[0]]
        if status in ("open", "not_reviewed"):
            for h in hosts:
                bad = [r for r in rec["per_device"][h]["reasons"]
                       if r.strip().startswith(("FAIL", "ERROR", "No usable", "Collection", "Rule", "Could"))]
                for r in bad or rec["per_device"][h]["reasons"][:3]:
                    out.append(f"  {h}: {r.strip()}")
        if sample["evidence"]:
            out.append(f"  Evidence from {hosts[0]}:")
            out += [f"    {line}" for line in sample["evidence"]]
    return "\n".join(out)


# ---------------------------------------------------------------- output package

def unresolved_controls(results):
    """Controls that will still read Not Reviewed in the output checklist."""
    return [c for c in results["controls"].values()
            if c["final"] == "not_reviewed"
            or (c["final"] is None and c.get("template_status", "not_reviewed") == "not_reviewed")]


FIELD_LABELS = {"comments": "Comments", "finding_details": "Finding Details"}


def reason_text(c, stamp_line=""):
    """Why the control got its result: rule author's text, automated evidence, reviewer change, sign-off."""
    parts = [p for p in (outcome_prefix(c), redact(c.get("details") or "")) if p]
    if c.get("reviewer_changed"):
        parts.append(f"Reviewer changed result from {label(c['recommended'])} to {label(c['final'])}.")
    text = "\n\n".join(parts)
    return (text + "\n" if text else "") + stamp_line if stamp_line else text


def checklist_text(c, placement, stamp_line):
    """The status / finding details / comments to write for one control.

    The reason goes in the field the team's guidance names for that result (default: Not a Finding and
    Not Applicable -> Comments, Open -> Finding Details). The reviewer's comment always goes in Comments.
    A field with nothing to say is left as the template has it. (Runs made before rules lost their 'Extra
    comment' still carry it as rule_comment, so writing such a run again gives the same checklist.)
    """
    reason = reason_text(c, stamp_line) if c["final"] else ""  # no result: only the reviewer's comment is written
    where = (placement or store.DEFAULT_PLACEMENT).get(c["final"], "comments")
    comments = [p for p in (reason if where == "comments" else "",
                            f"Reviewer: {redact(c['reviewer_comment'])}" if c.get("reviewer_comment") else "",
                            c.get("rule_comment")) if p]
    return {
        "status": c["final"],
        "finding_details": reason if where == "finding_details" else None,
        "comments": "\n\n".join(comments) if comments else None,
    }


def write_package(run, group_id, reviewer, groups_db, rules_db, fmt, placement=None):
    """Write one checklist per STIG (in the team's output format) plus reports for one group.

    placement: {result: "comments" | "finding_details"} - where the reason text goes (team setting).
    Returns (folder, ok, messages).
    """
    placement = placement or store.load_settings()["text_placement"]
    results = run["results"][group_id]
    group = find_group(groups_db, group_id)
    if not group:
        raise ValueError(f"The device group {group_id} no longer exists, so its STIGs are not known. Re-run the "
                         "assessment, or create the group again.")
    if run.get("decisions_unreadable"):
        raise ValueError("The reviewers' decisions on this run cannot be read, so the checklists would be written "
                         "without them.\n\n" + run["decisions_unreadable"])
    assessed = {c["stig_id"] for c in results["controls"].values()}
    new_stigs = [s for s in group.get("stigs", []) if s not in assessed]
    unresolved = unresolved_controls(results)
    recheck = [c for c in results["controls"].values() if review_reasons(c)]
    folder_name = f"{group_id}_{store.stamp()}"
    undecided = [c for c in results["controls"].values() if needs_decision(c)]
    stale = out_of_date({**run, "results": {group_id: results}}, groups_db, rules_db, store.control_index())
    unfinished = bool(unresolved or recheck or undecided or new_stigs or run.get("unreadable") or any(stale.values()))
    folder, n = store.paths.output / folder_name, 1
    while folder.exists() or folder.with_name(folder.name + "_REVIEW_REQUIRED").exists():  # two packages in the same second (e.g. two reviewers)
        n += 1
        folder = store.paths.output / f"{folder_name}_{n}"
    folder.mkdir(parents=True)
    messages, all_ok, written, validation, notes = [], True, [], [], []
    if run.get("unreadable"):
        notes.append("These rule or group files could not be read when the run was evaluated, so other rules (or none) "
                     "may have answered their checks: " + ", ".join(run["unreadable"])
                     + ". Restore them (data/backups, the share's previous versions) and click 'Re-run now'.")
    if any(stale.values()):
        notes.append(f"These results may be OUT OF DATE: after they were made, the rules behind {stale['checks']} check(s) were "
                     f"changed and {stale['devices']} device(s) moved to another group. Click 'Re-run now' and write the "
                     "package again.")
    absent = missing_devices(run, groups_db).get(group_id)
    if absent:
        notes.append(f"{len(absent)} known device(s) of this group are NOT in this assessment (no output imported): "
                     + ", ".join(absent))
    fmt_label = checklist.FORMAT_LABELS[fmt]

    for stig_id in new_stigs:
        short = (run.get("stig_names") or {}).get(stig_id, stig_id)
        notes.append(f"{short} was NOT ASSESSED: the group got this STIG after the run was evaluated. Its checklist is "
                     "blank. Click 'Re-run now' and write the package again.")

    # Group controls by the template file they live in (normally one file per STIG).
    targets = {}
    for stig_id in group.get("stigs", []):
        cat = store.templates_for(stig_id).get(fmt)
        short = (run.get("stig_names") or {}).get(stig_id, stig_id)
        if not cat:
            all_ok = False
            notes.append(f"NOT WRITTEN: {short} - its blank {fmt_label} file was never imported. "
                         f"Import the {fmt_label} file on the Checklists page.")
            continue
        targets.setdefault(cat["id"], (cat, []))[1].append(stig_id)

    stamp_line = f"Final determination by {reviewer} on {store.now()}"
    for cat, stig_ids in targets.values():
        in_template = {(s["stig_id"], c["vuln_id"]) for s in cat["stigs"] for c in s["controls"]}
        updates, skipped = {}, []
        for c in results["controls"].values():
            if c["stig_id"] not in stig_ids or (c["final"] is None and not c.get("reviewer_comment")):
                continue
            if (c["stig_id"], c["vuln_id"]) not in in_template:
                skipped.append(c["vuln_id"])
                continue
            updates[(c["stig_id"], c["vuln_id"])] = checklist_text(c, placement, stamp_line)
        for s in cat["stigs"]:
            if s["stig_id"] in stig_ids:
                rel = checklist.release_label(s.get("version"), s.get("release_info"))
                newest = (run.get("stig_releases") or {}).get(s["stig_id"])
                here = checklist.release_key(s.get("version"), s.get("release_info"))[:2]
                if newest and here > _release_of(newest):
                    unfinished = True
                    notes.append(f"{s['short']}: {rel} was imported after this run was assessed against {newest}, so some "
                                 "results may be for an older check text. Click 'Re-run now' and write again.")
                elif newest and newest != rel:
                    unfinished = True
                    notes.append(f"{s['short']}: the {fmt_label} template is {rel} but rules were assessed "
                                 f"against {newest}. Import the {newest} {fmt_label} file.")
        if skipped:
            notes.append(f"{len(skipped)} check(s) are not in the {fmt_label} template and were left out: "
                         + ", ".join(skipped))
        names = "-".join(_safe(s["short"]) for s in cat["stigs"] if s["stig_id"] in stig_ids)
        dst = folder / f"{group_id}_{names}.{fmt}"
        src = store.template_path(cat)
        try:
            checklist.write_patched(src, dst, updates, title=dst.stem)
            ok, lines = checklist.validate(src, dst)
        except (checklist.ChecklistError, OSError, UnicodeError) as e:
            ok, lines = False, [f"Output: {dst.name}", f"RESULT: FAILED - {e}"]
        validation += lines + [""]
        if not ok:
            all_ok = False
            if dst.exists():
                dst.replace(dst.with_name(dst.name + ".FAILED_VALIDATION"))
            messages.append(f"{dst.name} FAILED validation - see preservation_validation_report.txt")
        else:
            written.append(dst.name)
            by_stig = {s["stig_id"]: [c for c in s["controls"] if c["template_status"] == "not_reviewed"]
                       for s in checklist.read_checklist(dst)["stigs"]}
            known = {(c["stig_id"], c["vuln_id"]) for c in unresolved}
            blank = [f"{c['vuln_id']}" for sid in stig_ids for c in by_stig.get(sid, []) if (sid, c["vuln_id"]) not in known]
            if blank:
                unfinished = True
                notes.append(f"{dst.name}: {len(blank)} check(s) are Not Reviewed that this run does not know: "
                             + ", ".join(blank[:20]))
            others = [s["short"] for s in cat["stigs"] if s["stig_id"] not in stig_ids and by_stig.get(s["stig_id"])]
            if others:
                notes.append(f"{dst.name} also contains STIGs this group does not have, left as they were: "
                             + ", ".join(others))

    evidence_dir = folder / "source_evidence"
    evidence_dir.mkdir()
    _write(evidence_dir / f"{group_id}_device_output.txt", _evidence_file(run, group_id))
    if recheck:
        notes.append(f"{len(recheck)} result(s) have to be confirmed again because the STIG check text or the "
                     "recommended result changed - see exceptions_and_review_required.txt.")

    _write(folder / "preservation_validation_report.txt", validation or ["No checklists written."])
    _write(folder / "applicable_devices.txt", _devices_report(run, group_id))
    _write(folder / "group_assessment_summary.txt",
           _summary_report(run, group_id, reviewer, written, all_ok, unresolved, fmt_label, notes))
    _write(folder / "exceptions_and_review_required.txt", _exceptions_report(run, group_id))
    _write(folder / "device_drift_report.txt", _drift_report(run, group_id))
    _write(folder / "unused_command_report.txt", _command_report(run, group_id, group, rules_db))
    _write(folder / "assessment_register.txt", _register(run, group_id, reviewer))
    if unfinished or not all_ok:
        unfinished = True
        with contextlib.suppress(OSError):  # (somebody has it open already)
            folder = folder.rename(folder.with_name(folder.name + "_REVIEW_REQUIRED"))
    messages.insert(0, f"Package written to {folder}")
    messages += notes
    if unresolved:
        messages.append(f"{len(unresolved)} check(s) still Not Reviewed.")
    if unfinished:
        messages.append("Package marked REVIEW_REQUIRED.")
    return folder, all_ok, messages


def _release_of(label):
    """(version, release) of a label like 'V3R6 (01 Apr 2026)'."""
    m = re.match(r"V(\d+)R(\d+)", label or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def _safe(name):
    return re.sub(r"[^A-Za-z0-9.-]+", "_", name).strip("_")


def _write(path, lines):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines).rstrip() + "\n")


def _header(run, group_id, title):
    return [f"{TOOL} - {title}", f"Group: {group_id}", f"Run: {run['id']}  Evidence: {run['source_name']}",
            "=" * 78, ""]


def _evidence_file(run, group_id):
    """The output of this group's devices only, with passwords and keys masked: the package goes to other people."""
    out = _header(run, group_id, "Device output used for this package")
    out.append("Passwords, keys and SNMP communities are masked. The untouched SolarWinds file(s), kept by the team:")
    for src in [run] + run.get("more_sources", []):
        path = Path(src["source_file"])
        try:
            mark = f"SHA-256 {store.sha256_file(path)}"
        except OSError:
            mark = "file not found any more"
        out.append(f"  {path.parent.name}/{path.name}  {mark}")
    devices = {d["host"]: d for d in run["devices"]}
    for host in run["results"][group_id]["devices"]:
        d = devices[host]
        out += ["", "_" * 60, f"{host} ({d['ip']}):", ""]
        if d["status"] != "ok":
            out.append(f"COLLECTION FAILED: {d['error']}")
        for cmd, ev in d["outputs"].items():
            out += [f"! CMD: {cmd}" + ("" if ev["status"] == "ok" else f"   [not used: {ev.get('problem') or ev['status']}]"),
                    redact(ev["text"]), ""]
    return out


def _devices_report(run, group_id):
    out = _header(run, group_id, "Applicable devices")
    devices = {d["host"]: d for d in run["devices"]}
    for host in run["results"][group_id]["devices"]:
        d, m = devices[host], run["membership"][host]
        state = "collected" if d["status"] == "ok" else f"COLLECTION FAILED: {d['error']}"
        out.append(f"{host:<30} {d['ip']:<28} {m['how']:<22} {state}")
    return out


def coverage_table(rows):
    """Text table of how many controls each STIG has automated / manual / not built."""
    out = [f"{'STIG':<40}{'Release':<22}{'Checks':>9}{'Automated':>11}{'Manual':>8}{'No rule':>9}"
           f"{'Draft':>7}{'Review':>8}"]
    for r in rows:
        out.append(f"{r['short'][:39]:<40}{r['release'][:21]:<22}{r['total']:>9}{r['automated']:>11}"
                   f"{r['manual']:>8}{r['no_rule']:>9}{r['draft']:>7}{r['changed']:>8}")
    out.append("  Automated = an active rule is used for this group.  Manual = marked manual-only.")
    out.append("  No rule / Draft = still to be built.  Review = automated, but the STIG text changed since the "
               "rule was written.")
    return out


def _summary_report(run, group_id, reviewer, written, all_ok, unresolved, fmt_label, notes):
    res = run["results"][group_id]
    out = _header(run, group_id, "Group assessment summary")
    out.append(f"Reviewer: {reviewer}")
    out.append(f"Devices: {len(res['devices'])}")
    out.append(f"Checklist format: {fmt_label}")
    out.append(f"Checklists written: {', '.join(written) or 'none'}")
    out.append(f"Preservation validation: {'PASSED' if all_ok else 'FAILED / INCOMPLETE'}")
    if unresolved:
        out.append("")
        out.append(f"*** REVIEW PACKAGE - {len(unresolved)} check(s) are Not Reviewed. "
                   "Not a validated final turnover. ***")
    if notes:
        out.append("")
        out.append("Notes:")
        out += [f"  - {n}" for n in notes]
    out.append("")
    out.append("Rule coverage per STIG (at the time of assessment):")
    out += ["  " + line for line in coverage_table(run.get("coverage", {}).get(group_id, []))]
    out.append("")
    out.append("Final results per STIG:")
    by_stig = defaultdict(Counter)
    for c in res["controls"].values():
        by_stig[c["family"]][result_label(c)] += 1
    names = ["Not a Finding", "Open", "Open (expected)", "Not Applicable", "Not Reviewed", NOT_AUTOMATED]
    out.append(f"  {'STIG':<40}" + "".join(f"{n:>20}" for n in names))
    for stig, counts in sorted(by_stig.items()):
        out.append(f"  {stig[:39]:<40}" + "".join(f"{counts.get(n, 0):>20}" for n in names))
    return out


def _exceptions_report(run, group_id):
    out = _header(run, group_id, "Exceptions and review-required items")
    controls = list(run["results"][group_id]["controls"].values())
    expected = [c for c in controls if is_expected_open(c)]
    for c in controls:
        why = review_reasons(c)
        if c["final"] == "not_a_finding" and not c["reviewer_changed"] and not why:
            continue
        if (c["final"] is None or is_expected_open(c)) and not why:
            continue
        out.append(f"{c['family']} {c['vuln_id']} ({c['rule_ver']}) - final {result_label(c)}, "
                   f"recommended {result_label(c, 'recommended')}")
        out.append(f"  {c['title']}")
        out += [f"  CONFIRM AGAIN: {w}" for w in why]
        if c.get("reviewer_comment"):
            out.append(f"  Reviewer comment: {redact(c['reviewer_comment'])}")
        for host, r in c["per_device"].items():
            if r["status"] != "not_a_finding":
                out.append(f"  {host}: {label(r['status'])}")
                for reason in r["reasons"]:
                    if reason.strip().startswith(("FAIL", "ERROR", "No usable", "Collection", "Rule", "Could",
                                                  "TRUE")):
                        out.append(f"      {redact(reason.strip())}")
        out.append("")
    if expected:
        out.append(f"Expected (intentional) findings - Open on purpose, e.g. risk acceptance recommended: "
                   f"{len(expected)}")
        for c in expected:
            out.append(f"  {c['family']} {c['vuln_id']} ({c['rule_ver']}) {c['title'][:80]}")
            out.append(f"      {outcome_prefix(c).replace(chr(10), ' ')}")
        out.append("")
    manual = [c for c in run["results"][group_id]["controls"].values() if c["final"] is None]
    if manual:
        out.append(f"Checks not automated (no rule; checklist values left as they were): {len(manual)}")
        out += [f"  {c['family']} {c['vuln_id']} {c['title'][:90]}" for c in manual]
    return out


def _drift_report(run, group_id):
    out = _header(run, group_id, "Device drift (devices whose result differs from the group majority)")
    found = False
    for c in run["results"][group_id]["controls"].values():
        statuses = Counter(r["status"] for r in c["per_device"].values())
        if len(statuses) < 2:
            continue
        found = True
        majority = statuses.most_common(1)[0][0]
        odd = [f"{h} ({label(r['status'])})" for h, r in c["per_device"].items() if r["status"] != majority]
        out.append(f"{c['family']} {c['vuln_id']}: majority {label(majority)}; differs: {', '.join(odd)}")
    if not found:
        out.append("No drift: every device returned the same result for every automated check.")
    return out


def _command_report(run, group_id, group, rules_db):
    out = _header(run, group_id, "Command usage")
    used, by_id = set(), {r["id"]: r for r in rules_db["rules"]}
    for c in run["results"][group_id]["controls"].values():
        rule = by_id.get(c["rule_id"])
        if rule:
            used |= {x.strip() for x in rule["commands"] if x.strip()}
    devices = {d["host"]: d for d in run["devices"]}
    collected = set()
    for host in run["results"][group_id]["devices"]:
        collected |= set(devices[host]["outputs"])
    out.append("Collected but not used by this group's rules:")
    out += [f"  {c}" for c in sorted(collected - used)] or ["  (none)"]
    out.append("")
    out.append("Needed by rules but missing, invalid or failed, per device:")
    any_missing = False
    for host in run["results"][group_id]["devices"]:
        d = devices[host]
        for cmd in sorted(used):
            ev = d["outputs"].get(cmd)
            if not ev or ev["status"] != "ok":
                any_missing = True
                out.append(f"  {host}: {cmd} ({ev['status'] if ev else d['status'] if d['status'] != 'ok' else 'missing'})")
    if not any_missing:
        out.append("  (none)")
    return out


def _register(run, group_id, reviewer):
    out = _header(run, group_id, "Assessment register")
    out.append(f"Reviewer: {reviewer}   Written: {store.now()}")
    out.append("")
    out.append(f"{'STIG':<34}{'Vuln':<11}{'Rule_Ver':<17}{'Rule':<14}{'Recommended':<17}{'Final':<17}Changed")
    for c in run["results"][group_id]["controls"].values():
        rule = f"{c['rule_id']} v{c['rule_version']}" if c["rule_id"] else "manual"
        out.append(f"{c['family'][:33]:<34}{c['vuln_id']:<11}{c['rule_ver']:<17}{rule:<14}"
                   f"{result_label(c, 'recommended'):<17}{result_label(c):<17}{'yes' if c['reviewer_changed'] else ''}")
        if c.get("reviewer_comment"):
            by = f" ({c['decided_by']}, {c.get('decided_at', '')})" if c.get("decided_by") else ""
            out.append(f"{'':<34}rationale{by}: {redact(c['reviewer_comment'])}")
    return out


def import_solarwinds(path, groups_db, rules_db, keep_evidence=True):
    """Parse a SolarWinds output file into a new run (not yet evaluated). keep_evidence=False (trying draft rules)
    reads the file without filing a copy of it as assessment evidence."""
    text = store.read_text(path)
    script_ids = set(re.findall(r"^.{0,80}?! script_id:[ \t]*([0-9a-f]+)", text, re.M))
    expected = set()
    for sid in script_ids:
        rec = store.load_script_record(sid)
        if rec:
            expected |= set(rec["commands"])
    if not expected:
        expected = {c.strip() for r in rules_db["rules"] for c in r["commands"] if c.strip()}
    parsed = collect.parse_output(text, expected)
    archived = store.archive_evidence(path) if keep_evidence else Path(path)
    run = new_run(parsed, archived, groups_db)
    run["script_ids"] = sorted(script_ids)
    run["warnings"] += absent_warnings(run, groups_db)
    return run
