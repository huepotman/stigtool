"""Hand a rule to another AI (LLM) to write its conditions, and read its answer back.

build_prompt() writes one self-contained prompt: what the tool can check (generated from the rule engine, so it
always matches what the engine supports), the team's port roles, worked examples, the STIG check text, the
rule's commands and sample output (secrets masked), and the reviewer's goal and good / bad examples. The AI must
answer with one JSON object. parse_answer() reads that answer back, fills in defaults and checks every
condition, so nothing reaches the rule editor that the engine cannot run.

JSON, not CSV: rule texts are regular expressions full of commas, quotes and | characters.
"""
import json
import re

import rules as engine
from redact import redact, redact_baseline, redact_prose, redact_regex

FORMAT = "stigtool-conditions-1"

# ---------------------------------------------------------------- the prompt

def reference():
    """What a condition can say - generated from the engine's own lists."""
    roles = "\n".join(f"    role:{name:<10} interface description starts with {' / '.join(engine.role_words(name))}"
                      for name in engine.PORT_ROLES)
    checks = "\n".join(f'    "{k}": {v}' for k, v in engine.CHECKS.items())
    ops = ", ".join(f'"{k}" ({v})' for k, v in engine.OP_WORDS.items())
    return f"""(Values below are written as JSON strings, so a regex backslash appears doubled: \\\\s means \\s.)

HOW THE TOOL EVALUATES A RULE
- A rule lists the show commands to collect, then NOT A FINDING conditions combined with "ALL" (AND) or "ANY" (OR).
  If they are not met the result is OPEN.
- Optional NOT APPLICABLE conditions (also ALL / ANY) are checked first; if they are met the result is NOT APPLICABLE.
- Missing, failed or rejected command output ("% Invalid input") always gives NOT REVIEWED. Never design a
  condition that passes because something is absent from output that was not collected.
- Matching is line by line on the raw text output, using Python regular expressions where a regex is asked for.

A CONDITION is a JSON object with these fields:
  "command"      exactly one of the rule's commands - which output to look in.
  "scope"        "all"   = {engine.SCOPES['all']}
                 "every" = every SECTION found must pass (the usual choice for interfaces, vty lines...)
                 "any"   = at least one SECTION must pass
  A SECTION is a line plus the lines under it that are indented deeper (stops at the first line that is not
  indented deeper, e.g. "!" or the next "interface ..."). This is how IOS-XE / NX-OS configuration is laid out.
  "section"      (scope every / any) text that finds the section FIRST lines, e.g. "interface" or "line vty".
  "section_how"  how "section" matches the first line: {', '.join(f'"{h}"' for h in engine.HOWS)}.
                 Useful regexes: front-panel switch ports on IOS-XE (no Vlan / Loopback / Port-channel /
                 AppGigabitEthernet): "^interface (?!AppGig)\\\\S*(Ethernet|GigE)\\\\d"; NX-OS: "^interface Ethernet\\\\d".
  "only"         list of filters; a section is checked only if it matches EVERY one (searched in the first line
                 and the body).
  "exclude"      list of filters; a section is skipped if it matches ANY one.
                 A filter is one of:
                   "text"        a line STARTING with the text (after indentation), so "shutdown" does not match
                                 "no shutdown"
                   "re:REGEX"    a line matching the regex, e.g. "re:^\\\\s*shutdown\\\\s*$"
                   "role:NAMES"  a port role (or several, comma separated: "role:uplink, downlink, trusted")
  "if_none"      "pass" or "fail": the result when no section is found (after only / exclude).
  "check"        what must be true of the section body (scope every / any) or of the whole output (scope all):
{checks}
                 has / lacks / number / count look at single lines. For scope every / any they look only at
                 the section BODY (not its first line). pattern / no_pattern search the text as one block
                 (multi-line regex, ^ and $ match at each line).
  "text"         what to look for.
  "how"          how "text" matches a line: {', '.join(f'"{h}"' for h in engine.HOWS)}.
                 "contains" = anywhere in the line, "starts with" = after indentation, "whole line" = the whole
                 line apart from indentation and trailing spaces, "regex" = Python regex searched in the line.
                 Not used by pattern / no_pattern (always regex).
  "ignore_case"  true / false.
  "op", "value"  for "number" and "count" only: op is one of {ops}; value is a number.
                 "number" reads the first number after the matched text on each matching line, and every
                 matching line must satisfy the comparison; no matching line = fail.
                 "count" compares how many lines match, e.g. the number of neighbors.
  "order"        for "exact" only: "any" (default) or "same" when the order of the lines matters (access lists).
                 "exact" is a drift check: "text" is a block of configuration, one line per line, and the output (or
                 each section, without its first line) must have exactly those lines. Keep the indentation; start a
                 line with "re:" for a regex where devices differ, e.g. "re:description .*". The regex must fit
                 the whole line and stands for ONE line; "re*:" stands for any number of lines, also none.
  "text" may also be "role:NAME" with check "has" to require a description in that role.

PORT ROLES (this team's interface-description keywords; a port with no matching description has no role):
{roles}
    role:any        any of the above (any labelled port)
  RULE: whenever ports are picked by their description and the keyword belongs to a role above (e.g. "ports whose
  description starts with ACCESS"), use role:NAME - in "only" / "exclude", or as "text" with check has / lacks.
  NEVER match the description text itself ("description ACCESS", "re:^\\\\s*description\\\\s+ACCESS"): a role can
  have several keywords (all of them count) and the team can change them.
"""


def _answer_condition(cond):
    """A stored condition in the answer format (only / exclude as lists, defaults left out)."""
    c = {**engine.NEW_CONDITION, **cond}
    out = {"command": c["command"], "scope": c["scope"]}
    if c["scope"] != "all":
        out.update(section=c["section"], section_how=c["section_how"],
                   only=engine.filter_lines(c.get("only")), exclude=engine.filter_lines(c["exclude"]),
                   if_none=c["if_none"])
    out.update(check=c["check"], text=c["text"])
    if c["check"] == "exact":
        out["order"] = c.get("order", "any")
    elif c["check"] not in ("pattern", "no_pattern"):
        out["how"] = c["how"]
    if c["ignore_case"]:
        out["ignore_case"] = True
    if c["check"] in ("number", "count"):
        out.update(op=c["op"], value=c["value"])
    return out


def answer_for_rule(rule, explanation=""):
    """The rule's logic in the answer format (used for the examples and for 'the rule today')."""
    na = (rule.get("na_logic") or {}) if rule.get("na_enabled") else {}
    return {"format": FORMAT, "commands": list(rule.get("commands") or []),
            "pass_mode": (rule.get("pass_logic") or {}).get("mode", "ALL"),
            "pass_conditions": [_answer_condition(c) for c in (rule.get("pass_logic") or {}).get("conditions", [])],
            "na_mode": na.get("mode", "ALL"),
            "na_conditions": [_answer_condition(c) for c in na.get("conditions", [])],
            "tests": [], "explanation": explanation}


def _examples():
    import drafts  # late: drafts imports store / harden, which the prompt does not otherwise need
    lib = drafts.LIBRARY["IOSXE_SW"]
    picks = [("CISC-ND-000720", "Timeouts: numbers in sections, plus a line that must not exist anywhere."),
             ("CISC-L2-000130", "Port roles: trust on every uplink and on nothing else."),
             ("CISC-L2-000020", "Either / or per port: every port that is not an uplink, downlink or trusted "
                                "port runs 802.1x (conditions 1-2) or is shut down in the parking VLAN "
                                "(condition 3, which skips ports that have 802.1x); condition 4 catches open "
                                "authentication anywhere except trusted ports.")]
    out = []
    for ver, why in picks:
        spec = lib[ver]
        rule = {"commands": spec["cmds"] or list(dict.fromkeys(c["command"] for c in spec["conds"] + spec["na"])),
                "pass_logic": {"mode": spec["mode"], "conditions": spec["conds"]},
                "na_enabled": bool(spec["na"]), "na_logic": {"mode": "ALL", "conditions": spec["na"]}}
        out.append(f"Example - {why}\n```json\n{json.dumps(answer_for_rule(rule, why), indent=1)}\n```")
    return "\n\n".join(out)


def build_prompt(control, rule, platform, goal="", good="", bad="", samples=None, mask=True):
    """The whole prompt as text. samples: {command: output} to include (masked when mask is True)."""
    clean = redact if mask else (lambda t: t)
    parts = [
        "You are helping write a compliance-check rule for a STIG assessment tool. The tool runs show commands on "
        "Cisco network devices and decides Not a Finding / Open / Not Applicable from the text output using ONLY "
        "the conditions described below. Your job: write the conditions for the requirement below.",
        "Answer with ONE JSON object in a ```json code block and nothing else outside it, in exactly the "
        "format at the end. Use only the fields and values listed. Prefer simple checks (has / lacks with "
        "\"starts with\" or \"whole line\") over regexes; use a regex only when it is really needed. Pick ports "
        "by PORT ROLE (role:NAME), never by matching description text. Do not invent commands the device does "
        "not have.",
        reference(),
        "WORKED EXAMPLES (real rules from this tool, in the answer format)\n\n" + _examples(),
        f"THE REQUIREMENT\nPlatform: {platform or 'Cisco'}\n{control.get('vuln_id', '')} {control.get('rule_ver', '')} "
        f"(severity {control.get('severity', '')}): {control.get('title', '')}\n\nCHECK TEXT:\n"
        f"{(control.get('check') or '').strip()}\n\nFIX TEXT:\n{(control.get('fix') or '').strip()}",
    ]
    if (rule.get("pass_logic") or {}).get("conditions"):
        today = answer_for_rule(rule)
        for c in today["pass_conditions"] + today["na_conditions"]:  # a baseline or a quoted line may hold a secret
            if mask:
                is_regex = c.get("how") == "regex" or c.get("check") in ("pattern", "no_pattern")
                c["text"] = (redact_regex if is_regex else redact_baseline)(c.get("text", ""))
                for key in ("section", "only", "exclude"):
                    if isinstance(c.get(key), list):
                        c[key] = [redact_regex(x) for x in c[key]]
                    elif c.get(key):
                        c[key] = redact_regex(c[key])
        parts.append("THE RULE TODAY (improve it or replace it):\n```json\n"
                     f"{json.dumps(today, indent=1)}\n```")
    elif rule.get("commands"):
        parts.append("Commands the rule already collects: " + ", ".join(rule["commands"]))
    if goal.strip():
        parts.append(f"WHAT THE REVIEWER WANTS (this wins over everything else):\n"
                     + (redact_prose(goal.strip()) if mask else goal.strip()))
    if good.strip():
        parts.append("An example that MUST give Not a Finding (pass):\n```\n" + clean(good.strip("\n")) + "\n```")
    if bad.strip():
        parts.append("An example that MUST give Open (fail):\n```\n" + clean(bad.strip("\n")) + "\n```")
    for cmd, text in (samples or {}).items():
        parts.append(f"Real output of '{cmd}' from a device (for the layout; it may pass or fail):\n```\n"
                     f"{clean(text.strip(chr(10)))}\n```")
    parts.append(
        "ANSWER FORMAT - one JSON object:\n```json\n" + json.dumps({
            "format": FORMAT,
            "commands": ["show running-config"],
            "pass_mode": "ALL",
            "pass_conditions": [{"command": "show running-config", "scope": "every", "section": "interface",
                                 "section_how": "starts with", "only": [], "exclude": ["role:uplink"],
                                 "if_none": "pass", "check": "has", "text": "...", "how": "whole line"}],
            "na_mode": "ALL",
            "na_conditions": [],
            "tests": [{"name": "short name", "expected": "not_a_finding",
                       "outputs": {"show running-config": "...device output that should pass..."}},
                      {"name": "short name", "expected": "open",
                       "outputs": {"show running-config": "...device output that should fail..."}}],
            "explanation": "One short paragraph: what each condition checks and anything the reviewer must "
                           "confirm by hand."}, indent=1) + "\n```\n"
        "- \"commands\": every show command the conditions use (exact text).\n"
        "- \"na_conditions\": empty list unless the requirement can be Not Applicable (e.g. a feature not in use).\n"
        "- \"tests\": at least one sample that should pass and one that should fail, as realistic device output. "
        "expected is one of not_a_finding, open, not_applicable.")
    return "\n\n".join(parts)


# ---------------------------------------------------------------- reading the answer

CONDITION_KEYS = set(engine.NEW_CONDITION) | {"order"}
STATUSES = ("not_a_finding", "open", "not_applicable", "not_reviewed")


def _json_text(text):
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    if fence:
        return fence.group(1)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("No JSON object found in the answer.")
    return text[start:end + 1]


SIMPLE_DESCRIPTION_RE = re.compile(r"^\s*description\s+([\w-]+)[\s-]*$", re.I)


def _description_roles(text):
    """The roles whose keywords a filter / text looks for in an interface description, e.g.
    'description ACCESS' or 're:^\\s*description\\s+(ACCESS|TRUSTED)' -> ['access', 'trusted']."""
    if not text or engine.is_role(text) or not re.search(r"description", text, re.I):
        return []
    found = []
    for role in engine.PORT_ROLES:
        for word in engine.role_words(role):
            if re.search(r"description\b.{0,40}?(?<![\w-])" + re.escape(word) + r"(?![\w-])", text, re.I):
                found.append(role)
                break
    return found


def _use_roles(c, n, where, problems):
    """Port roles instead of description text: a plain 'description KEYWORD' becomes role:NAME (so every keyword
    of the role counts, and later keyword changes follow); anything more complicated is flagged."""
    for key, label in (("only", "only"), ("exclude", "skip")):
        lines = []
        for f in engine.filter_lines(c[key]):
            roles = _description_roles(f)
            simple = SIMPLE_DESCRIPTION_RE.match(f)
            if len(roles) == 1 and simple:
                lines.append(f"role:{roles[0]}")
                problems.append(f"{where} {n}: '{label}' filter '{f}' changed to role:{roles[0]} (port roles "
                                f"count every keyword: {', '.join(engine.role_words(roles[0]))}).")
            else:
                lines.append(f)
                if roles:
                    problems.append(f"{where} {n}: '{label}' filter '{f}' matches description text - use "
                                    f"role:{', '.join(roles)} instead (Which ports, in the condition editor).")
        c[key] = "\n".join(lines)
    roles = _description_roles(c["text"])
    if roles and c["check"] in ("has", "lacks") and len(roles) == 1 and c["how"] != "regex" \
            and SIMPLE_DESCRIPTION_RE.match(c["text"]):
        problems.append(f"{where} {n}: text '{c['text']}' changed to role:{roles[0]}.")
        c["text"] = f"role:{roles[0]}"
    elif roles:
        problems.append(f"{where} {n}: text '{c['text']}' matches description text - consider role:"
                        f"{', '.join(roles)} instead.")


def _condition(raw, n, where, commands, problems):
    if not isinstance(raw, dict):
        problems.append(f"{where} {n}: not an object - left out.")
        return None
    unknown = sorted(set(raw) - CONDITION_KEYS)
    if unknown:
        problems.append(f"{where} {n}: ignored unknown field(s) {', '.join(unknown)}.")
    c = {**engine.NEW_CONDITION, **{k: v for k, v in raw.items() if k in CONDITION_KEYS}}
    for key in ("only", "exclude"):
        if isinstance(c[key], list):
            c[key] = "\n".join(str(f).strip() for f in c[key] if str(f).strip())
        c[key] = str(c[key] or "")
    for key in ("command", "section", "section_how", "if_none", "check", "text", "how", "op"):
        if key == "text" and isinstance(c[key], list):  # a baseline given as a list of lines
            c[key] = "\n".join(str(line) for line in c[key])
        c[key] = str(c[key] if c[key] is not None else "")
    c["value"] = "" if c["value"] in (None, "") else str(c["value"])
    if c["check"] == "exact" and c.get("order") not in (None, "any", "same"):
        problems.append(f"{where} {n}: order must be any or same - using any.")
        c["order"] = "any"
    elif c["check"] != "exact":
        c.pop("order", None)
    if c["scope"] == "all" and (c["section"].strip() or c["only"].strip() or c["exclude"].strip()):
        c["scope"] = "every"
        problems.append(f"{where} {n}: it names a section but not its scope - using 'every' (every such section). "
                        "Check that.")
    c["ignore_case"] = bool(c["ignore_case"]) and str(c["ignore_case"]).lower() != "false"
    _use_roles(c, n, where, problems)
    if c["scope"] not in engine.SCOPES:
        problems.append(f"{where} {n}: unknown scope {c['scope']!r}.")
    if c["if_none"] not in ("pass", "fail"):
        problems.append(f"{where} {n}: if_none must be pass or fail.")
    if c["how"] not in engine.HOWS or c["section_how"] not in engine.HOWS:
        problems.append(f"{where} {n}: how / section_how must be one of {', '.join(engine.HOWS)}.")
    if c["scope"] in engine.SCOPES and c["how"] in engine.HOWS and c["section_how"] in engine.HOWS:
        problems += [f"{where} {n}: {e}." for e in engine.condition_problems(c, commands)]
    return c


def parse_answer(text):
    """Read an AI answer. Returns (answer, problems): answer has commands, pass_mode, pass_conditions, na_mode,
    na_conditions, tests and explanation in the tool's own format. Raises ValueError when it is not usable."""
    try:
        data = json.loads(_json_text(text))
    except json.JSONDecodeError as e:
        raise ValueError(f"The answer is not valid JSON: {e}") from e
    if not isinstance(data, dict):
        raise ValueError("The answer must be one JSON object.")
    problems = []
    if not isinstance(data.get("commands") or [], (list, str)):
        raise ValueError("'commands' must be a list.")
    raw = data.get("commands") or []
    commands = [str(c).strip() for c in ([raw] if isinstance(raw, str) else raw) if str(c).strip()]
    conds = {}
    for key, label in (("pass_conditions", "Not a Finding condition"), ("na_conditions", "Not Applicable condition")):
        raw = data.get(key) or []
        if not isinstance(raw, list):
            raise ValueError(f"'{key}' must be a list.")
        conds[key] = [c for c in (_condition(r, n, label, commands, problems) for n, r in enumerate(raw, 1)) if c]
    for c in conds["pass_conditions"] + conds["na_conditions"]:  # a used command left out of the list: add it
        if c["command"] and c["command"] not in commands:
            commands.append(c["command"])
            problems = [p for p in problems if f"command {c['command']!r} is not in" not in p]
    if not conds["pass_conditions"]:
        raise ValueError("The answer has no Not a Finding conditions.")
    modes = {}
    for key in ("pass_mode", "na_mode"):
        modes[key] = str(data.get(key) or "ALL").upper()
        if modes[key] not in ("ALL", "ANY"):
            problems.append(f"{key} {modes[key]!r} is not ALL or ANY - using ALL.")
            modes[key] = "ALL"
    tests = []
    for n, t in enumerate(data.get("tests") or [], 1):
        outputs = (t or {}).get("outputs") if isinstance(t, dict) else None
        if not isinstance(outputs, dict) or t.get("expected") not in STATUSES:
            problems.append(f"AI test {n}: needs 'expected' ({', '.join(STATUSES)}) and 'outputs' - left out.")
            continue
        tests.append({"name": str(t.get("name") or f"test {n}"), "expected": t["expected"],
                      "outputs": {str(k): "\n".join(map(str, v)) if isinstance(v, list) else str(v)
                                  for k, v in outputs.items()}})
    return {"commands": commands, **modes, **conds, "tests": tests,
            "explanation": str(data.get("explanation") or "")}, problems
