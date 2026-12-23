"""SolarWinds side: build the show-command script, and split SolarWinds output back into
per-device, per-command evidence.

Expected SolarWinds "Execute Command Script" output (see _resources/test_output1.txt):

    ____________________________________________________________
    HOSTNAME (IP):
    <device output, or "ERROR: ..." if the connection failed>
    ____________________________________________________________

The generated script puts "! sources:" and "! CMD:" marker lines before every command, and
these come back in the output, so each block of output can be tied to its command safely.
If the markers are ever stripped, the echoed command line itself is used instead.

A collection can fail half way (session dropped, command not authorised, paging left on). Output that is not
trustworthy is never "ok": it gets another status and a "problem" that says why, and every rule that needs it is Not
Reviewed. The script ends with an END_MARKER line, so output that stops before it is known to be cut off.
"""
import datetime
import hashlib
import re

from rules import output_status, split_lines

SEPARATOR_RE = re.compile(r"^\s*_{10,}\s*$")
HEADER_RE = re.compile(r"^(?P<host>[^\s()]+)\s*\((?P<ip>[^()]*)\)\s*:\s*$")
# A node name with spaces ("Building 5 Core (192.0.2.1):") only counts when a real address follows it.
SPACED_HEADER_RE = re.compile(r"^(?P<host>[^\s()].*?)\s*\((?P<ip>\d+(?:\.\d+){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]*)\)"
                              r"\s*:\s*$")
ANY_HEADER_RE = re.compile(r"\(\d+(\.\d+){3}\)\s*:$")  # a device's line, even when its name is not understood
PROMPT_RE = re.compile(r"^[\w.\-]+(\([\w\-]+\))?[#>]\s?")
SCROLLED_RE = re.compile(r"^[\w.\-]+(\([\w\-]+\))?[#>]\s*\$")
END_MARKER = "! STIGTOOL END OF SCRIPT"
HAS_END = "! end_marker: yes"

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[()][A-Z0-9]|\x1b[=>]")
# "--More--" and whatever the device sent to wipe it off the line again. The next line's own indentation stays.
MORE_RE = re.compile(r" ?<?--+ ?More ?--+>?(?: ?\(\d+%\))?(?: ?\x08+(?: +\x08+)?| ?\r(?: *\r)?| {9}| (?= {0,3}\S))?", re.I)
MORE_LINE_RE = re.compile(r"^[ \t]*<?--+ ?More ?--+>?(?: ?\(\d+%\))?[ \t\x08\r]*\n", re.I | re.M)
CONTROL_RE = re.compile(r"[\x00-\x07\x08\x0b\x0c\x0e-\x1f\x7f]")
LOST_RE = re.compile(r"^\s*(ERROR ?:|% ?Connection (timed out|refused|reset|closed)|Connection (to \S+ )?"
                     r"(refused|timed out|time-?out|closed|reset|lost)|(Request|Session|Command) timed out"
                     r"|Timeout expired)", re.I)
FULL_CONFIG_RE = re.compile(r"^sh(ow?)? (run\S*|start\S*)( all)?$", re.I)
CONFIG_LINE_RE = re.compile(r"^(version |hostname |switchname |interface |line |feature |vrf |aaa |username )", re.M)
# Commands that always print something; nothing at all means the collection failed. (Many others, such as
# show access-lists, are properly empty when nothing is configured.)
NEVER_EMPTY_RE = re.compile(r"^sh(ow?)? (run\S*|start\S*|ver\S*|clock|inventory|interfaces?|ip interface brief"
                            r"|vlan( brief)?|module|boot\S*|processes.*|users)( all)?$", re.I)


def build_script(command_sources, groups):
    """command_sources: {command: set of source labels like 'NDM V-220524'}.

    Returns (script_text, script_id). The id is a fingerprint of the command list, so the
    same set of commands always gets the same id.
    """
    commands = sorted(command_sources)
    script_id = hashlib.sha256("\n".join(commands).encode("utf-8")).hexdigest()[:12]
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    out = [
        "! STIGTOOL collection script",
        f"! script_id: {script_id}",
        f"! generated_at_utc: {now}",
        HAS_END,
        f"! groups: {', '.join(groups)}",
        "! reviewer_notice: Evidence collection only; no automated compliance determination.",
        "",
    ]
    for cmd in commands:
        out.append(f"! sources: {','.join(sorted(command_sources[cmd]))}")
        out.append(f"! CMD: {cmd}")
        out.append(cmd)
        out.append("")
    out += [END_MARKER, END_MARKER, ""]  # twice: some setups do not send the very last line back
    return "\n".join(out), script_id


def clean_output(text):
    """Undo what terminals and transfers add: odd line endings, paging prompts, colour codes, backspaces."""
    text = ANSI_RE.sub("", re.sub(r"\r+\n", "\n", text or ""))
    text = MORE_LINE_RE.sub("", text)  # with its line end: what is left would look like a blank line in a section
    text = MORE_RE.sub("", text)
    return CONTROL_RE.sub("", text.replace("\r", "\n"))


def check_output(cmd, text):
    """(status, problem) of one command's output: 'ok', or why it cannot be used as evidence."""
    status = output_status(text)
    if status != "ok":
        return status, "the device refused the command"
    lost = next((l.strip() for l in split_lines(text) if LOST_RE.match(l)), "")
    if lost:
        return "error", f"collection failed: {lost[:80]}"
    cmd = " ".join(cmd.split())
    if not text.strip():
        return ("empty", "the command returned nothing") if NEVER_EMPTY_RE.match(cmd) else ("ok", "")
    if FULL_CONFIG_RE.match(cmd):
        if not CONFIG_LINE_RE.search(text):
            return "invalid", "this is not a device configuration"
        if re.search(r"^(interface|line) \S", text, re.M) and not re.search(r"^[ \t]+\S", text, re.M):
            return "invalid", "the indentation was lost, so sections cannot be told apart"
    if "|" not in cmd and re.search(r"^(Building configuration|Current configuration ?:)", text, re.M) \
            and not re.search(r"^end\s*$", text, re.M):
        return "incomplete", "the configuration is cut off (no 'end' line)"
    return "ok", ""


def _evidence(cmd, text, cut_off=False):
    status, problem = check_output(cmd, text)
    if cut_off and status == "ok":
        status, problem = "incomplete", "the session ended before this command finished"
    return {"status": status, "text": text, **({"problem": problem} if problem else {})}


def _strip_prompt(line):
    return PROMPT_RE.sub("", line, count=1).strip()


def _trim(lines):
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def _is_echo(line, cmd):
    """The device's echo of a command: with or without its prompt, extra spaces, or scrolled sideways ('$...')."""
    typed, cmd = " ".join(_strip_prompt(line).split()), " ".join(cmd.split())
    if typed == cmd:
        return True
    tail = typed.split("$", 1)[1].strip("\x08 ") if "$" in typed[:40] else ""
    return len(tail) > 5 and cmd.endswith(tail)


def _marker(line):
    """The script's own '! ...' line in this output line (devices may echo it after their prompt), or ''."""
    bare = _strip_prompt(line)
    return bare if bare.startswith(("! CMD:", "! sources:", "! script_id:", HAS_END, END_MARKER)) else ""


def _parse_device(host, body, expected):
    device = {"host": " ".join(host["host"].split()), "ip": host["ip"], "status": "ok", "error": "",
              "script_id": "", "outputs": {}, "warnings": [], "_ended": None, "_last": None}
    markers = [_marker(l) for l in body]
    has_markers = any(m.startswith("! CMD:") for m in markers)
    errors = [l.strip() for l in body if l.strip().upper().startswith("ERROR") or LOST_RE.match(l)]
    if errors and not has_markers:
        device["status"] = "error"
        device["error"] = errors[0]
        return device

    short = re.escape(host["host"].split(".")[0])
    prompt_only = re.compile(rf"^{short}[\w.\-]*(\([\w\-]+\))?[#>]\s*$", re.I)
    blocks, current, buf = [], None, []

    def flush():
        if current is not None:
            blocks.append((current, list(buf)))

    # The node's name in SolarWinds can differ from the device's hostname: learn the prompt from the echoed markers.
    prompts = {l[:l.index("!")].strip().lower() for l, m in zip(body, markers) if m and not l.strip().startswith("!")}
    known, lost = set(expected or []), False
    for line, marker in zip(body, markers):
        if marker.startswith("! script_id:"):
            device["script_id"] = marker.split(":", 1)[1].strip()
            continue
        if has_markers and SCROLLED_RE.match(line) and not (
                current is not None and not any(l.strip() for l in buf) and _is_echo(line, current)):
            # A long line the device scrolled sideways ('SW1#$...'): one of the script's own, so what follows is not
            # the output of the command before it.
            flush()
            current, buf, lost = None, [], True
            continue
        if lost and current is None and line.strip() and _strip_prompt(line) in known:
            current, buf, lost = _strip_prompt(line), [], False
            continue
        if has_markers:
            if marker.startswith("! CMD:"):
                flush()
                current, buf = marker[6:].strip(), []
                continue
            if marker:
                flush()
                current, buf = None, []
                continue
        elif _strip_prompt(line) in known and line.strip():
            flush()
            current, buf = _strip_prompt(line), []
            continue
        if current is None:
            continue
        if prompt_only.match(line.strip()) or line.strip().lower() in prompts:
            continue
        buf.append(line)
    open_at_end = current is not None
    flush()

    for cmd, lines in blocks:
        lines = _trim(lines)
        if lines and _is_echo(lines[0], cmd):
            lines = _trim(lines[1:])
        if cmd in device["outputs"]:
            device["warnings"].append(f"'{cmd}' appears more than once; last copy used")
        device["outputs"][cmd] = _evidence(cmd, "\n".join(lines))
    # Did the session reach the end of the script? Decided per file in parse_output: some job setups do not send
    # back the very last line for any device.
    device["_ended"] = END_MARKER in markers if HAS_END in markers else None
    device["_last"] = blocks[-1][0] if blocks and open_at_end else None
    outputs = device["outputs"]
    if not outputs:
        device["status"] = "error"
        device["error"] = errors[0] if errors else UNKNOWN
    elif len(outputs) > 2 and not any(o["text"].strip() for o in outputs.values()):
        device["status"] = "error"
        device["error"] = "Every command came back empty - the collection did not work on this device"
    return device


UNKNOWN = "No command output could be identified"


def _header(chunk):
    first = next((l.strip() for l in chunk if l.strip()), "")
    return HEADER_RE.match(first) or SPACED_HEADER_RE.match(first)


def _device_chunks(text):
    """[(header match or None, lines)]. A line of underscores normally ends a device, but banners can contain one
    too: when more of the script's marker lines follow before the next device, it was part of the output."""
    chunks, chunk = [], []
    for line in clean_output(text).split("\n"):
        if SEPARATOR_RE.match(line):
            chunks.append(chunk)
            chunk = [line]  # kept, so a banner can be put back together
        else:
            chunk.append(line)
    chunks.append(chunk)
    parts = []
    for c in chunks:
        rest = c[1:] if c and SEPARATOR_RE.match(c[0]) else c
        parts.append((_header(rest), c, rest))
    out, i = [], 0
    while i < len(parts):
        head, _, rest = parts[i]
        j = i + 1
        if head:
            nxt = next((k for k in range(j, len(parts)) if parts[k][0]), len(parts))
            last = i
            if END_MARKER not in map(_marker, rest):
                for k in range(j, nxt):
                    found = [m for m in map(_marker, parts[k][2]) if m]
                    first = next((l.strip() for l in parts[k][2] if l.strip()), "")
                    if any(m.startswith(("! script_id:", HAS_END)) for m in found) or ANY_HEADER_RE.search(first):
                        break  # another device's script starts here, its header was not recognised
                    if found:
                        last = k
            rest = rest + [l for k in range(j, last + 1) for l in parts[k][1]]
            j = last + 1
        out.append((head, _trim(list(rest))))
        i = j
    return out


def parse_output(text, expected_commands=None):
    """Split a SolarWinds output file into devices.

    Returns {"devices": [device], "warnings": [str], "job_lines": [str]}
    device = {"host", "ip", "status": "ok"|"error", "error", "script_id",
              "outputs": {command: {"status": "ok"|"invalid"|"empty"|"error"|"incomplete", "text",
                                    "problem": why it cannot be used}}, "warnings"}
    """
    devices, warnings, job_lines, seen = [], [], [], {}
    for m, lines in _device_chunks(text):
        if not lines:
            continue
        if not m:
            job_lines += [l for l in lines if l.strip()]
            if any(_marker(l).startswith("! CMD:") for l in lines):
                warnings.append("Command output with no 'HOSTNAME (IP):' line above it was left out. It starts: "
                                + lines[0].strip()[:60])
            elif devices and devices[-1]["_ended"] is None and devices[-1]["_last"] and (
                    CONFIG_LINE_RE.search("\n".join(lines))):
                # A line of underscores inside the output (a banner) looked like the end of the device
                before = devices[-1]
                last = before["outputs"][before["_last"]]
                if last["status"] == "ok":
                    last.update(status="incomplete", problem="the output goes on after a line of underscores (a "
                                "banner?): collect it again with a newly generated script")
            continue
        device = _parse_device(m.groupdict(), lines[1:], expected_commands)
        key = device["host"].lower()
        if key in seen:
            before = devices[seen[key]]
            if before["status"] == "ok" and (device["status"] != "ok"
                                             or (before["_ended"] and device["_ended"] is False)):
                warnings.append(f"{device['host']} appears more than once; the copy that failed was ignored")
                continue
            if device["ip"] != before["ip"]:
                warnings.append(f"{device['host']} appears with two addresses ({before['ip']} and {device['ip']}). If "
                                "these are two devices, only the last one is assessed: give them different names.")
            warnings.append(f"{device['host']} appears more than once; last copy used")
            devices[seen[key]] = device
        else:
            seen[key] = len(devices)
            devices.append(device)

    if any(d["_ended"] is None and d["outputs"] for d in devices):
        warnings.append("This file came from an older script. The results can be used, but the tool cannot tell if a "
                        "device was cut off at the end. Next time, click 'Copy collection script' again first.")
    for d in devices:
        ended, last = d.pop("_ended"), d.pop("_last")
        if ended is False and last:
            d["outputs"][last] = _evidence(last, d["outputs"][last]["text"], cut_off=True)
        bad = [f"{c} ({o['problem']})" for c, o in d["outputs"].items() if o["status"] not in ("ok", "invalid")]
        if bad and d["status"] == "ok":
            warnings.append(f"{d['host']}: not usable - " + "; ".join(bad))
    if not devices:
        warnings.append("No device sections found. Is this a SolarWinds 'Execute Command Script' output file?")
    return {"devices": devices, "warnings": warnings, "job_lines": job_lines}


def decode_text(raw):
    """The text of a file whose encoding is not guaranteed. UTF-16 (Notepad's 'Unicode', PowerShell's '>') comes first:
    read as anything else it does not fail, but the first device is lost and every line is followed by a blank one."""
    zeros = raw[:4000].count(b"\0"), raw[:4000][1::2].count(b"\0")  # (all of them, those behind a letter)
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if zeros[0] > len(raw[:4000]) // 4:  # the same without its mark
        return raw.decode("utf-16-le" if zeros[1] * 2 > zeros[0] else "utf-16-be", errors="replace")
    for enc in ("utf-8-sig", "cp1252"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def wrong_file(path):
    """Why this can not be SolarWinds output, in plain words, or ''."""
    with open(path, "rb") as f:
        start = f.read(20000)
    if not start.strip():
        return "this file is empty."
    if start[:4] == b"PK\x03\x04" or start[:4] == b"\xd0\xcf\x11\xe0":
        return "this is a Word, Excel or zip file. Save the output as plain text (.txt)."
    if start[:4] == b"%PDF":
        return "this is a PDF file. Save the output as plain text (.txt)."
    text = (decode_text(start) if b"\0" in start else start.decode("utf-8", "ignore")).lstrip("\ufeff \r\n")
    if text.startswith("!") and "! script_id:" in text and not re.search(r"^\S+ \(\d+\.\d+\.\d+\.\d+\)", text, re.M):
        return "this is the collection script itself, not its output. Run it in SolarWinds first, then save the results."
    return ""
