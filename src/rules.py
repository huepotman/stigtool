"""Rule engine: plain-English conditions evaluated against show-command output.

A rule belongs to one STIG control and says:
  - which show commands to collect
  - NOT A FINDING when ALL / ANY of its conditions are true (otherwise OPEN)
  - optionally NOT APPLICABLE when ALL / ANY of a second set of conditions are true (checked first)
Missing, failed or invalid command output always gives NOT REVIEWED.

A condition is a dict:
  command   which collected command's output to look at
  scope     "all"   - the whole output
            "every" - every section whose first line matches `section` must pass
            "any"   - at least one such section must pass
  section, section_how   how to find section first lines (e.g. starts with "line vty")
  only      only check sections that have a line starting with this (e.g. "ip address")
  exclude   skip sections that have a line starting with this (e.g. "shutdown" - not "no shutdown")
            (only / exclude: start the text with "re:" to use a regular expression instead; one filter per
            line - a section must match EVERY only line and is skipped when it matches ANY exclude line)
            Port roles: "role:uplink", "role:trusted", "role:uplink, downlink" or "role:any" (in only / exclude,
            or as the text to look for) mean an interface description starting with that role's keyword(s),
            which are a team setting (default UPLINK / DOWNLINK / ACCESS, UNTRUSTED / TRUSTED, plus any roles
            the team adds).
  if_none   "fail" or "pass" when no sections are found
  check     has | lacks | number | count | pattern | no_pattern | exact
  text, how, ignore_case   what to look for and how to match it
  op, value              comparison for number / count
  order     only for check "exact": "same" when the lines must also be in the same order (default: any order)

  check "exact" is the drift check: `text` is a block of configuration, and the output (or each section, without its
  first line) must have exactly those lines - nothing missing, nothing extra. Indented lines are compared under the
  line they belong to. A line starting with "re:" is a regular expression for the parts that differ per device.

A "section" is a line plus the indented lines under it, which is how IOS / NX-OS
configuration is laid out (line vty 0 4 -> transport input ssh, interface X -> ...).
"""
import bisect
import math
import re
from collections import OrderedDict
from functools import lru_cache

HOWS = ["contains", "starts with", "whole line", "regex"]
SCOPES = {
    "all": "the whole output",
    "every": "EVERY section that",
    "any": "AT LEAST ONE section that",
}
CHECKS = {
    "has": "has a line that",
    "lacks": "has NO line that",
    "number": "has a line with a value (e.g. exec-timeout 10)",
    "count": "has this many matching lines (count)",
    "pattern": "matches multi-line pattern (advanced regex)",
    "no_pattern": "does NOT match multi-line pattern (advanced regex)",
    "exact": "has EXACTLY these lines (drift check)",
}
OPS = {
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
}
OP_WORDS = {">=": "at least", "<=": "at most", "==": "exactly", "!=": "not", ">": "more than", "<": "less than"}

# Highlight tags, strongest first. One line can only show one colour.
TAG_ORDER = ["problem", "match", "section", "skipped"]

INVALID_RE = re.compile(
    r"^\s*(% ?(Invalid input|Incomplete command|Ambiguous command|Unknown command|Unrecognized command"
    r"|Invalid command|Invalid (number|range|interface|value|parameter)|Authorization denied"
    r"|This command is not authori[sz]ed)"
    r"|(% ?)?(Permission|Access) denied|.* at '\^' marker\.?\s*$|\^\s*$"
    r"|(% ?|Error: ?)?((AAA |Command )?authorization failed|Command authorization (failed|denied))"
    r"|Line has invalid autocommand|Syntax error)", re.I | re.M)

NEW_CONDITION = {
    "command": "", "scope": "all", "section": "", "section_how": "starts with", "only": "", "exclude": "",
    "if_none": "fail", "check": "has", "text": "", "how": "contains", "ignore_case": False,
    "op": ">=", "value": "",
}


def output_status(text):
    """'invalid' if the device rejected the command, otherwise 'ok' (empty output is valid evidence)."""
    return "invalid" if INVALID_RE.search(text or "") else "ok"


@lru_cache(maxsize=64)
def _split(text):
    return tuple(re.sub(r"\r+\n", "\n", text).replace("\r", "\n").split("\n"))


def split_lines(text):
    """The lines of an output. The same few outputs are asked for by every rule, so recent answers are kept."""
    return _split(text or "")


# Port-role keywords (team setting, see set_port_roles). An interface is in a role when its description starts
# with one of the role's keywords, e.g. "description UPLINK - DIST-SW-01 Te2/0/14". The built-in roles are always
# there; teams can add their own (e.g. "camera": "CAMERA, CCTV").
PORT_ROLES = {"uplink": "UPLINK", "downlink": "DOWNLINK", "access": "ACCESS, UNTRUSTED", "trusted": "TRUSTED"}
DEFAULT_PORT_ROLES = dict(PORT_ROLES)
ROLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]*$")


def set_port_roles(roles):
    PORT_ROLES.clear()
    PORT_ROLES.update(DEFAULT_PORT_ROLES)
    PORT_ROLES.update({k: v for k, v in (roles or {}).items()
                       if ROLE_NAME_RE.match(k) and k != "any" and str(v).strip()})


def role_words(role):
    names = list(PORT_ROLES) if role == "any" else [role]
    return [w.strip() for name in names for w in PORT_ROLES.get(name, "").split(",") if w.strip()]


def is_role(text):
    return (text or "").strip().lower().startswith("role:")


def role_names(text):
    """'role:uplink, downlink, trusted' -> ['uplink', 'downlink', 'trusted']."""
    names = [n.strip().lower() for n in text.strip()[5:].split(",") if n.strip()]
    for name in names:
        if name != "any" and name not in PORT_ROLES:
            raise re.error(f"unknown port role '{name}' (roles: {', '.join(PORT_ROLES)} or any)")
    if not names:
        raise re.error("no port role named after 'role:'")
    return names


def role_regex(text):
    words = [w for name in role_names(text) for w in role_words(name)]
    # ACCESS also means ACCESS_Room2 and ACCESS2, not ACCESSORY
    ends = [re.escape(w) + ("(?![A-Za-z])" if w[-1].isalpha() else r"(?!\d)" if w[-1].isdigit() else "") for w in words]
    return re.compile(r"^\s*description\s+[\"']?(" + "|".join(ends) + ")", re.I)


def describe_filter(text):
    if is_role(text):
        names = [n.strip().lower() for n in text.strip()[5:].split(",") if n.strip()]
        words = [w for name in names for w in role_words(name)]
        unknown = [n for n in names if n != "any" and n not in PORT_ROLES]
        if unknown or not names:  # (a rule from another team: it must still be shown)
            return f"the '{' / '.join(unknown)}' port role (NOT DEFINED HERE)"
        return (f"the {' / '.join(names)} port role{'s' if len(names) > 1 else ''} "
                f"(description starting {' / '.join(words)})")
    return _quote(text)


def filter_lines(text):
    """only / exclude hold one filter per line: a section must match EVERY 'only' line and is skipped when it
    matches ANY 'exclude' line."""
    return [t.strip() for t in (text or "").split("\n") if t.strip()]


SHUT_FILTER = "re:^\\s*shutdown\\s*$"
_SHUT_FILTERS = {"shutdown", SHUT_FILTER}


def split_port_filters(only, exclude):
    """Pull the port-role and 'skip shut ports' filters out of only / exclude, for the condition editor's
    'Which ports' controls. Returns {mode: 'all' | 'only' | 'except', roles: [...], skip_shut, only, exclude}
    where only / exclude keep the remaining filter lines."""
    only_lines, exclude_lines = filter_lines(only), filter_lines(exclude)
    mode, roles = "all", []
    for name, lines in (("only", only_lines), ("except", exclude_lines)):
        role_line = next((f for f in lines if is_role(f)), None)
        if role_line:
            mode, roles = name, [n.strip().lower() for n in role_line.strip()[5:].split(",") if n.strip()]
            lines.remove(role_line)
            break
    skip_shut = any(f in _SHUT_FILTERS for f in exclude_lines)
    exclude_lines = [f for f in exclude_lines if f not in _SHUT_FILTERS]
    return {"mode": mode, "roles": roles, "skip_shut": skip_shut,
            "only": "\n".join(only_lines), "exclude": "\n".join(exclude_lines)}


def join_port_filters(mode, roles, skip_shut, only, exclude):
    """The reverse of split_port_filters: (only, exclude) as stored in the condition."""
    role_line = [f"role:{', '.join(roles)}"] if mode in ("only", "except") and roles else []
    only_lines = (role_line if mode == "only" else []) + filter_lines(only)
    exclude_lines = (role_line if mode == "except" else []) + ([SHUT_FILTER] if skip_shut else []) \
        + filter_lines(exclude)
    return "\n".join(only_lines), "\n".join(exclude_lines)


def matcher(text, how, ignore_case=False):
    if is_role(text):
        return role_regex(text)
    flags = re.I if ignore_case else 0
    if how == "regex":
        return re.compile(text, flags)
    if how == "starts with":
        return re.compile(r"^\s*" + re.escape(text.strip()), flags)
    if how == "whole line":
        return re.compile(r"^\s*" + re.escape(text.strip()) + r"\s*$", flags)
    return re.compile(re.escape(text), flags)


def line_filter(text, ignore_case=False):
    """Section filters (only / exclude): a line starting with the text, a regex after "re:", or a port role."""
    if is_role(text):
        return role_regex(text)
    if text.startswith("re:"):
        return re.compile(text[3:], re.I if ignore_case else 0)
    return matcher(text, "starts with", ignore_case)


def _indent(line):
    return len(line) - len(line.lstrip(" \t"))


def find_sections(lines, header_rx):
    """[(header_index, [body_indexes])] - body is every following line indented deeper than the header. A blank line
    ends it, unless the text goes on deeper than the header (show ip bgp neighbors has blank lines inside)."""
    out = []
    for i, line in enumerate(lines):
        if not line.strip() or not header_rx.search(line):
            continue
        depth, body, j = _indent(line), [], i + 1
        while j < len(lines):
            k = j
            while k < len(lines) and not lines[k].strip():
                k += 1
            if k == len(lines) or _indent(lines[k]) <= depth:
                break
            body.append(k)
            j = k + 1
        out.append((i, body))
    return out


_section_cache = OrderedDict()


def _sections_of(text, lines, header_rx):
    """find_sections for a whole output, kept for the next rule that asks for the same sections."""
    key = (text, header_rx.pattern, header_rx.flags)
    if key in _section_cache:
        _section_cache.move_to_end(key)
        return _section_cache[key]
    found = _section_cache[key] = find_sections(lines, header_rx)
    if len(_section_cache) > 256:
        _section_cache.popitem(last=False)
    return found


# ---------------------------------------------------------------- the drift check ("exact")

# Lines the device changes by itself; never part of a comparison.
VOLATILE_RE = re.compile(r"^\s*(!.*|Building configuration.*|Current configuration ?:.*|ntp clock-period .*"
                         r"|!?(Command|Time|Running configuration last done at): .*|end"
                         r"|Load for five secs: .*|Time source is .*)?\s*$")
COUNTER_RE = re.compile(r"\s*(\(\d+ (estimate )?match(es)?\)|\[match=\d+\])")  # how often an access list line was hit


def _tree(items):
    """[(line index, line)] -> [(index, text, [children])], nesting by indentation. Blank lines, comments and lines
    the device rewrites by itself are left out."""
    root, stack = [], []
    for i, line in items:
        if VOLATILE_RE.match(line):
            continue
        depth, node = _indent(line), (i, " ".join(COUNTER_RE.sub("", line).split()), [])
        while stack and stack[-1][0] >= depth:
            stack.pop()
        (stack[-1][1][2] if stack else root).append(node)
        stack.append((depth, node))
    return root


def baseline_block(cond):
    """The expected lines as a tree. For sections the first line (interface X, line vty 0 4) may be pasted too: a
    single outermost line that is such a first line, with everything else under it, is not compared."""
    tree = _tree(list(enumerate(split_lines(cond["text"]))))
    if cond["scope"] != "all" and len(tree) == 1 and tree[0][2] and cond["section"].strip() \
            and matcher(cond["section"], cond["section_how"], cond["ignore_case"]).search(tree[0][1]):
        return tree[0][2]
    return tree


def _line_pattern(text, ignore_case=False):
    """(regex, any number) of a baseline line 're:PATTERN' (one line) or 're*:PATTERN' (any number of lines, also
    none), or (None, False) for an ordinary line. The pattern has to fit the whole line."""
    m = re.match(r"re(\*?):\s*(.*)$", text)
    return (re.compile(m.group(2), re.I if ignore_case else 0), bool(m.group(1))) if m else (None, False)


def _compare(expected, actual, ordered, ignore_case, path=""):
    """(missing [text], extra [(index, text)], matched [index], out of order [(index, text)])"""
    def norm(t):
        return t.lower() if ignore_case else t

    left, missing, extra, matched, moved, pairs = list(actual), [], [], [], [], []
    patterns = [(e, *_line_pattern(e[1], ignore_case)) for e in expected]
    def fits(want, a):
        """0 when the lines under it are right too: such a pair is preferred."""
        return 0 if not want[2] and not a[2] else int(any(_compare(want[2], a[2], ordered, ignore_case)[k] for k in (0, 1, 3)))

    def pair_up(singles):
        """{expected index: device line} for the 're:' lines, so that as many as possible get one: a loose pattern
        must not take the only line that a stricter one accepts."""
        owner, by_index = {}, {a[0]: a for a in left}
        options = {w[0]: [(fits(w, a), a[0]) for a in left if rx.fullmatch(a[1])] for w, rx in singles}

        def take(w, worst, seen):
            for bad, i in options[w]:
                if bad <= worst and i not in seen:
                    seen.add(i)
                    if i not in owner or take(owner[i], worst, seen):
                        owner[i] = w
                        return True
            return False
        for worst in (0, 1):
            for w, _ in singles:
                if w[0] not in owner.values():
                    take(w[0], worst, set())
        return {w: by_index[i] for i, w in owner.items()}

    paired = None
    # the exact lines take theirs first, then the patterns for one line, then the ones for any number
    for want, rx, many in sorted(patterns, key=lambda p: (p[1] is not None, p[2])):
        if rx and many:
            got = [a for a in left if rx.fullmatch(a[1])]
        elif rx:
            if paired is None:
                paired = pair_up([(e, r) for e, r, m in patterns if r and not m])
            got = [paired[want[0]]] if want[0] in paired else []
        else:
            got = [a for a in left if norm(a[1]) == norm(want[1])][:1]
        if not got and not many:
            missing.append(path + want[1])
        for a in got:
            left.remove(a)
            matched.append(a[0])
            pairs.append((want[0], a))
            m, e, ok, mv = _compare(want[2], a[2], ordered, ignore_case, f"{path}{a[1]} > ")
            missing += m
            extra += e
            matched += ok
            moved += mv
    for a in left:
        extra.append((a[0], path + a[1]))
        extra += [(i, f"{path}{a[1]} > {t}") for i, t in _flat(a[2])]
    if ordered:
        last = -1
        for want_i, a in sorted(pairs, key=lambda p: p[1][0]):
            if want_i < last:
                moved.append((a[0], path + a[1]))
            last = max(last, want_i)
    return missing, extra, matched, moved


def _flat(nodes):
    for i, t, kids in nodes:
        yield i, t
        yield from _flat(kids)


def _some(items, n=10):
    shown = "; ".join(_quote(t) for t in items[:n])
    return shown + (f"; and {len(items) - n} more" if len(items) > n else "")


def _quote(s):
    return f"'{s}'"


# Common section patterns, in plain words for describe()
SECTION_NAMES = {
    ("regex", r"^interface (?!AppGig)\S*(Ethernet|GigE)\d"): "front-panel switch port",
    ("regex", r"^interface Ethernet\d"): "Ethernet port",
}


def describe(cond):
    """One plain-English sentence for a condition."""
    command, where, tail = describe_parts(cond)
    return f"[{command}] {where} {tail}"


def clarify(cond):
    """What describe() leaves out and decides the result, for the person who writes the rule."""
    c = {**NEW_CONDITION, **cond}
    more = []
    if c["check"] == "number":
        more.append("every line that fits must have such a number, and there must be one")
    if c["scope"] != "all":
        more.append("if there is no such section: " + ("FAILS" if c["if_none"] == "fail" else "PASSES"))
    return f"  ({'; '.join(more)})" if more else ""


def unknown_roles(rule):
    """The port roles a rule uses that this team has not defined."""
    conds = [c for logic in ("pass_logic", "na_logic") for c in (rule.get(logic) or {}).get("conditions") or []]
    texts = [f for c in conds for k in ("only", "exclude", "text") for f in filter_lines(c.get(k)) if is_role(f)]
    names = {n.strip().lower() for f in texts for n in f.strip()[5:].split(",") if n.strip()}
    return sorted(names - set(PORT_ROLES) - {"any"})


def describe_parts(cond):
    """(command, where it looks, what must be true) - the condition in three short plain-English pieces."""
    c = {**NEW_CONDITION, **cond}
    if c["scope"] == "all":
        where = "the output"
    elif (c["section_how"], c["section"]) in SECTION_NAMES:
        where = ("EVERY " if c["scope"] == "every" else "AT LEAST ONE ") + SECTION_NAMES[c["section_how"], c["section"]]
    else:
        where = f"{SCOPES[c['scope']]} {c['section_how']} {_quote(c['section'])}"
    if c["scope"] != "all":
        def has_line(f):
            if f in _SHUT_FILTERS:
                return "shut-down ports" if "interface" in c["section"] else "sections that are shut down"
            if f.startswith("re:"):
                return f"sections with a line matching {_quote(f[3:])}"
            return f"sections with a line starting {_quote(f)}"

        only = [f"in {describe_filter(f)}" if is_role(f) else "that is shut down" if f in _SHUT_FILTERS
                else has_line(f).replace("sections ", "", 1) for f in filter_lines(c.get("only"))]
        if only:
            where += " " + " and ".join(only)
        skip = [describe_filter(f) if is_role(f) else has_line(f) for f in filter_lines(c["exclude"])]
        if skip:
            where += f" (skipping {' or '.join(skip)})"
    check = c["check"]
    what = (f"is a description for {describe_filter(c['text'])}" if is_role(c["text"]) else
            f"{c['how']} {_quote(c['text'])}" + (" (any case)" if c["ignore_case"] else ""))
    if check == "has":
        tail = f"has a line that {what}"
    elif check == "lacks":
        tail = f"has NO line that {what}"
    elif check == "number":
        tail = f"has a line that {what} with a number {OP_WORDS[c['op']]} {c['value']}"
    elif check == "count":
        tail = f"has {OP_WORDS[c['op']]} {c['value']} line(s) that {what}"
    elif check == "pattern":
        tail = f"matches pattern {_quote(c['text'])}"
    elif check == "exact":
        n = sum(1 for _ in _flat(baseline_block(c)))
        tail = (f"has exactly the {n} baseline line(s)" + (" in the same order" if c.get("order") == "same" else "")
                + ", nothing missing or extra")
    else:
        tail = f"does NOT match pattern {_quote(c['text'])}"
    return c['command'], where, tail


def condition_problems(cond, commands=None):
    """Reasons a condition cannot run (bad regex, missing values...)."""
    c = {**NEW_CONDITION, **cond}
    errs = []
    if not c["command"]:
        errs.append("no command chosen")
    elif commands is not None and c["command"] not in commands:
        errs.append(f"command {c['command']!r} is not in the rule's command list")
    if c["check"] not in CHECKS:
        errs.append(f"unknown check {c['check']!r}")
    if not c["text"]:
        errs.append("nothing to look for (text is empty)")
    if c["scope"] != "all" and not c["section"].strip():
        errs.append("section start text is empty")
    if c["check"] in ("number", "count"):
        try:
            if not math.isfinite(float(c["value"])):
                raise ValueError
        except (TypeError, ValueError):
            errs.append(f"'{c['value']}' is not a number")
        if c["op"] not in OPS:
            errs.append(f"unknown comparison {c['op']!r}")
    try:
        if c["check"] == "exact":
            block = baseline_block(c)
            if c["text"].strip() and not block:
                errs.append("the baseline has no configuration lines (only blank lines or comments)")
            for _, t in _flat(block):
                _line_pattern(t)
        else:
            how = "regex" if c["check"] in ("pattern", "no_pattern") else c["how"]
            matcher(c["text"], how, c["ignore_case"])
        if c["scope"] != "all":
            matcher(c["section"], c["section_how"], c["ignore_case"])
            for f in filter_lines(c.get("only")) + filter_lines(c["exclude"]):
                line_filter(f, c["ignore_case"])
    except re.error as e:
        errs.append(f"pattern error: {e}")
    return errs


def _first_number(line, m, how="contains"):
    """The number after the text. A regex may mark it with (...). A number in front of the text ('60 days') only
    counts when it cannot be mistaken for another column: a neighbour that is down has a state where its count
    would be, and its address is not the count."""
    if how == "regex" and m.re.groups:
        found = re.search(r"-?\d+(?:\.\d+)?", m.group(1) or "")
        return float(found.group(0)) if found else None
    found = re.search(r"-?\d+(?:\.\d+)?", line[m.end():])
    if not found:
        numbers = list(re.finditer(r"(?<![\w.:-])-?\d+(?:\.\d+)?(?![\w.:])", line))
        found = numbers[0] if len(numbers) == 1 else None
    return float(found.group(0)) if found else None


def _check_unit(c, lines, idxs, rx):
    """Run the check over the given line indexes. Returns (ok, note, marks[(idx, tag)])."""
    check = c["check"]
    marks = []
    if check == "exact":
        missing, extra, matched, moved = _compare(
            baseline_block(c), _tree([(i, lines[i]) for i in idxs]),
            c.get("order") == "same", c["ignore_case"])
        notes = [f"{len(items)} line(s) {what}: {_some(items)}" for what, items in (
            ("missing", missing), ("extra", [t for _, t in extra]), ("out of order", [t for _, t in moved])) if items]
        bad = [i for i, _ in extra + moved]
        marks = [(i, "problem") for i in bad] + [(i, "match") for i in matched if i not in bad]
        return not notes, "; ".join(notes) or "same as the baseline", marks
    if check in ("pattern", "no_pattern"):
        text = "\n".join(lines[i] for i in idxs)
        offsets, pos = [], 0
        for i in idxs:
            offsets.append((pos, i))
            pos += len(lines[i]) + 1
        starts = [start for start, _ in offsets]
        hit_lines, empty_hit = set(), False
        for m in rx.finditer(text):
            if m.end() == m.start():
                empty_hit = True  # a pattern of lookaheads only: true, but there is nothing to colour
                continue
            k = max(bisect.bisect_right(starts, m.start()) - 1, 0)
            while k < len(offsets) and starts[k] <= m.end() - 1:
                hit_lines.add(offsets[k][1])
                k += 1
        tag = "match" if check == "pattern" else "problem"
        marks = [(i, tag) for i in sorted(hit_lines)]
        # (one that is also true for no text at all says nothing: it does not count as found)
        found = bool(hit_lines) or (empty_hit and (check == "no_pattern" or not rx.search("")))
        ok = found if check == "pattern" else not found
        return ok, ("pattern found" if found else "pattern not found"), marks

    hits = [i for i in idxs if rx.search(lines[i])]
    if check == "has":
        return bool(hits), (f"found on line {hits[0] + 1}" if hits else "no matching line"), \
            [(i, "match") for i in hits]
    if check == "lacks":
        return not hits, (f"found on line {', '.join(str(i + 1) for i in hits[:5])}" if hits else "not present"), \
            [(i, "problem") for i in hits]
    value, op = float(c["value"]), OPS[c["op"]]
    if check == "count":
        ok = op(len(hits), value)
        return ok, f"{len(hits)} matching line(s)", [(i, "match" if ok else "problem") for i in hits]
    # number
    if not hits:
        return False, "no matching line", []
    ok, notes = True, []
    for i in hits:
        n = _first_number(lines[i], rx.search(lines[i]), c["how"])
        good = n is not None and op(n, value)
        ok = ok and good
        marks.append((i, "match" if good else "problem"))
        notes.append(f"line {i + 1}: {('no number' if n is None else f'{n:g}')}")
    return ok, "; ".join(notes[:5]), marks


def eval_condition(cond, outputs):
    """Evaluate one condition.

    outputs: {command: {"status": "ok"|"invalid"|"error"|"missing", "text": str}}
    Returns {"ok": True/False/None, "note": str, "marks": {command: [(idx, tag)]}}  (ok None = no evidence)
    """
    c = {**NEW_CONDITION, **cond}
    ev = outputs.get(c["command"])
    if not ev or ev.get("status") != "ok":
        state = (ev.get("problem") or ev.get("status")) if ev else "missing"
        return {"ok": None, "note": f"no usable output for '{c['command']}' ({state})", "marks": {}}
    errs = condition_problems(c)
    if errs:
        return {"ok": None, "note": "rule error: " + "; ".join(errs), "marks": {}}
    lines = split_lines(ev.get("text", ""))
    how = "regex" if c["check"] in ("pattern", "no_pattern") else c["how"]
    rx = matcher(c["text"], how, c["ignore_case"]) if c["check"] != "exact" else None
    if c["check"] in ("pattern", "no_pattern"):
        rx = re.compile(rx.pattern, rx.flags | re.M)

    if c["scope"] == "all":
        ok, note, marks = _check_unit(c, lines, range(len(lines)), rx)
        return {"ok": ok, "note": note, "marks": {c["command"]: marks}}

    header_rx = matcher(c["section"], c["section_how"], c["ignore_case"])
    exclude_rxs = [line_filter(f, c["ignore_case"]) for f in filter_lines(c["exclude"])]
    only_rxs = [line_filter(f, c["ignore_case"]) for f in filter_lines(c.get("only"))]
    marks, passed, failed, skipped, drift = [], [], [], 0, []
    for head, body in _sections_of(ev.get("text", ""), lines, header_rx):
        unit = [lines[i] for i in [head] + body]
        if not all(any(rx.search(line) for line in unit) for rx in only_rxs):
            continue
        if any(rx.search(line) for rx in exclude_rxs for line in unit):
            marks.append((head, "skipped"))
            skipped += 1
            continue
        ok, unit_note, unit_marks = _check_unit(c, lines, body, rx)
        if not ok and c["check"] == "exact":
            drift.append(f"{lines[head].strip()} - {unit_note}")
        marks += unit_marks
        marks.append((head, "section" if ok or c["scope"] == "any" else "problem"))
        (passed if ok else failed).append(head)
    total = len(passed) + len(failed)
    skip_note = f", {skipped} skipped" if skipped else ""
    if total == 0:
        ok = c["if_none"] == "pass"
        return {"ok": ok, "note": f"no matching sections found{skip_note} (counts as {'pass' if ok else 'fail'})",
                "marks": {c["command"]: marks}, "no_sections": True}
    if c["scope"] == "every":
        ok = not failed
        note = f"{len(passed)} of {total} section(s) OK{skip_note}"
        if failed:
            note += "; failing: " + ", ".join(f"'{lines[i].strip()}' (line {i + 1})" for i in failed[:5])
    else:
        ok = bool(passed)
        note = f"{len(passed)} of {total} section(s) OK{skip_note}"
    if drift and not ok:
        note += " | " + " | ".join(drift[:5]) + (f" | and {len(drift) - 5} more section(s)" if len(drift) > 5 else "")
    # The first line of each failing section (e.g. "interface GigabitEthernet1/0/5") - used by hardening scripts.
    # A section inside another one keeps its indentation: its first line alone is not enough to get back to it.
    failed_sections = [lines[i].rstrip() for i in failed] if c["scope"] == "every" else []
    return {"ok": ok, "note": note, "marks": {c["command"]: marks}, "failed_sections": failed_sections}


def _combine(mode, results):
    values = [r["ok"] for r in results]
    if mode == "ANY":
        return True if any(v is True for v in values) else (None if None in values else False)
    return False if any(v is False for v in values) else (None if None in values else True)


def _merge_marks(into, marks):
    for cmd, items in marks.items():
        slot = into.setdefault(cmd, {})
        for idx, tag in items:
            if idx not in slot or TAG_ORDER.index(tag) < TAG_ORDER.index(slot[idx]):
                slot[idx] = tag


def evaluate(rule, outputs):
    """Evaluate a rule against one device's evidence.

    Returns {"status", "reasons": [str], "marks": {command: {idx: tag}}, "evidence": [str]}
    """
    marks, reasons = {}, []
    commands = [c for c in rule.get("commands") or [] if c.strip()]
    if not commands:
        return {"status": "not_reviewed", "reasons": ["Rule has no commands."], "marks": {}, "evidence": []}
    bad = [f"{c} ({(outputs[c].get('problem') or outputs[c]['status']) if c in outputs else 'missing'})"
           for c in commands if outputs.get(c, {}).get("status") != "ok"]
    if bad:
        return {"status": "not_reviewed", "reasons": ["No usable evidence for: " + ", ".join(bad)],
                "marks": {}, "evidence": []}
    pass_logic = rule.get("pass_logic") or {"mode": "ALL", "conditions": []}
    if not pass_logic.get("conditions"):
        return {"status": "not_reviewed", "reasons": ["Rule has no conditions."], "marks": {}, "evidence": []}

    status, failed_sections, failed_by_condition, no_sections = None, [], {}, []
    na_logic = rule.get("na_logic") or {}
    if rule.get("na_enabled") and na_logic.get("conditions"):
        na_results = [eval_condition(c, outputs) for c in na_logic["conditions"]]
        na = _combine(na_logic.get("mode", "ALL"), na_results)
        if na is True:
            status = "not_applicable"
            reasons.append(f"Not Applicable because {na_logic.get('mode', 'ALL')} of these are true:")
            for cond, r in zip(na_logic["conditions"], na_results):
                reasons.append(f"  {'TRUE ' if r['ok'] else 'FALSE'}  {describe(cond)} - {r['note']}")
                _merge_marks(marks, r["marks"])
        elif na is None:
            status = "not_reviewed"
            reasons.append("Could not decide Not Applicable check: " +
                           "; ".join(r["note"] for r in na_results if r["ok"] is None))

    if status is None:
        results = [eval_condition(c, outputs) for c in pass_logic["conditions"]]
        verdict = _combine(pass_logic.get("mode", "ALL"), results)
        status = {True: "not_a_finding", False: "open", None: "not_reviewed"}[verdict]
        reasons.append(f"Needs {pass_logic.get('mode', 'ALL')} of these to pass:")
        for n, (cond, r) in enumerate(zip(pass_logic["conditions"], results), 1):
            label = {True: "PASS ", False: "FAIL ", None: "ERROR"}[r["ok"]]
            reasons.append(f"  {label}  {describe(cond)} - {r['note']}")
            _merge_marks(marks, r["marks"])
            if r.get("no_sections"):
                no_sections.append(str(n))
            if r["ok"] is False:
                failed_sections += [h for h in r.get("failed_sections", []) if h not in failed_sections]
                failed_by_condition[str(n)] = r.get("failed_sections", [])

    evidence = []
    for cmd, slot in marks.items():
        lines = split_lines(outputs[cmd]["text"])
        shown = [i for i in sorted(slot) if slot[i] in ("match", "problem", "section")]
        if shown:
            evidence.append(f"{cmd}:")
            for i in shown[:40]:
                evidence.append(f"  {'!!' if slot[i] == 'problem' else '  '} {lines[i]}")
            if len(shown) > 40:
                evidence.append(f"     ... {len(shown) - 40} more line(s)")
    return {"status": status, "reasons": reasons, "marks": marks, "evidence": evidence,
            "failed_sections": failed_sections, "failed_by_condition": failed_by_condition,
            "no_sections": no_sections}


def outcome_text(rule, status, devices=()):
    """The rule author's Finding Details text for this result, with {devices} / {device_count} filled in."""
    text = ((rule or {}).get("outcome_text") or {}).get(status, "").strip()
    if not text:
        return ""
    names = ", ".join(devices) or "(none)"
    return text.replace("{devices}", names).replace("{device_count}", str(len(devices)))


def test_outputs(test):
    """Saved test samples are stored as plain text per command."""
    return {cmd: {"status": output_status(text), "text": text} for cmd, text in (test.get("outputs") or {}).items()}


def run_tests(rule):
    """[(test, actual_status, passed)]"""
    out = []
    for t in rule.get("tests", []):
        actual = evaluate(rule, test_outputs(t))["status"]
        out.append((t, actual, actual == t.get("expected")))
    return out


def activation_problems(rule):
    """Everything that must be fixed before a rule may be set Active."""
    errs = []
    commands = [c for c in rule.get("commands") or [] if c.strip()]
    if not commands:
        errs.append("Add at least one show command.")
    conds = (rule.get("pass_logic") or {}).get("conditions") or []
    if not conds:
        errs.append("Add at least one Not a Finding condition.")
    all_conds = list(conds)
    if rule.get("na_enabled"):
        na = (rule.get("na_logic") or {}).get("conditions") or []
        if not na:
            errs.append("Not Applicable check is switched on but has no conditions.")
        all_conds += na
    for n, c in enumerate(all_conds, 1):
        for e in condition_problems(c, commands):
            errs.append(f"Condition {n}: {e}.")
    if rule.get("expected_open") and not (rule.get("outcome_text") or {}).get("open", "").strip():
        errs.append("Open is marked as an intentional finding: write the reason (e.g. risk acceptance) in the "
                    "Finding Details text for Open.")
    tests = rule.get("tests", [])
    if len(tests) < 2 or len({t.get("expected") for t in tests}) < 2:
        errs.append("Save two samples as tests: a good device (Not a Finding) and a bad one (Open).")
    for t, actual, ok in run_tests(rule):
        if not ok:
            errs.append(f"Test '{t.get('name')}' should be {RESULT_WORDS.get(t.get('expected'), t.get('expected'))}, "
                        f"but the rule says {RESULT_WORDS.get(actual, actual)}.")
    return errs


RESULT_WORDS = {"open": "Open", "not_a_finding": "Not a Finding", "not_applicable": "Not Applicable",
                "not_reviewed": "Not Reviewed"}


def never_fails(rule):
    """True: no saved test proves that this rule can say Open (a typo in it would then pass every device)."""
    return not any(t.get("expected") == "open" for t in rule.get("tests", []))


# Settings that stand inside a section of the configuration: {start of the line: start of the section}
INSIDE = [(r"(transport (input|output)|exec-timeout|access-class|session-timeout)\b", "line vty"),
          (r"(switchport|spanning-tree (bpduguard|guard|portfast)|dot1x pae|storm-control|authentication (order|priority"
           r"|port-control|periodic)|access-session|ip verify source|ip dhcp snooping (trust|limit))\b", "interface")]


def hidden_section(c, output=""):
    """(first line of a section, text to look for all such sections) when a condition on the whole output looks for a
    line that stands inside a section: ONE section with the line is enough for it to pass. Else None."""
    if c["scope"] != "all" or c["check"] not in ("has", "number") or not c["text"].strip():
        return None
    try:
        rx = matcher(c["text"], c["how"], c["ignore_case"])
    except re.error:
        return None
    head = None
    for line in split_lines(output or ""):
        if line[:1] not in (" ", "\t"):
            head = line.strip()
        elif head and rx.search(line):
            first = re.match(r"line (vty|con|aux)|\S+", head).group(0)
            return head, first
    if not output.strip() and c["how"] != "regex":
        for pattern, section in INSIDE:
            if re.match(pattern, c["text"].strip()):
                return section, section
    return None
