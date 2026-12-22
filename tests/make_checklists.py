"""Blank checklists for the tests, made up here so nothing from DISA has to be in the repository.

The layout is that of the real files (STIG Viewer 2.10 .ckl, STIG Viewer 3 .cklb); the wording is invented.
"""
import json
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

RELEASE = "Release: 6 Benchmark Date: 01 Apr 2026"
SEVERITY = ["high", "medium", "medium", "low"]


def controls(first, count, prefix, device):
    out = []
    for i in range(count):
        n = first + i
        out.append({"vuln": f"V-{n}", "ver": f"CISC-{prefix}-{(i + 1) * 10:06d}", "rule_id": f"SV-{n}r{n + 400000}_rule",
                    "severity": SEVERITY[i % 4],
                    "title": f"The Cisco {device} must meet made-up {prefix} requirement {i + 1}.",
                    "check": f"Review the Cisco {device} configuration for {prefix} requirement {i + 1}.\n\n"
                             f"example line {i + 1}\n\nIf it is not configured, this is a finding.",
                    "fix": f"Configure the {device} for requirement {i + 1}.\n\nSW1(config)#example line {i + 1}"})
    return out


NDM_CONTROLS = controls(220518, 42, "ND", "switch")
RTR_CONTROLS = controls(220986, 30, "RT", "switch")


def write_cklb(path, stig_id="Cisco_IOS_XE_Switch_NDM_STIG", name="Cisco IOS XE Switch NDM", items=None,
               release=RELEASE):
    rules = [{"uuid": f"u-{c['vuln']}", "stig_uuid": "s-1", "group_id": c["vuln"], "group_id_src": c["vuln"],
              "rule_id": c["rule_id"], "rule_version": c["ver"], "severity": c["severity"], "rule_title": c["title"],
              "check_content": c["check"], "fix_text": c["fix"], "status": "not_reviewed", "finding_details": "",
              "comments": "", "ccis": ["CCI-000001"], "overrides": {}} for c in items or NDM_CONTROLS]
    data = {"title": "blank", "id": "00000000-0000-0000-0000-000000000000", "active": False, "mode": 1,
            "has_path": True, "cklb_version": "1.0",
            "target_data": {"target_type": "Computing", "host_name": "", "ip_address": ""},
            "stigs": [{"stig_name": f"{name} Security Technical Implementation Guide", "display_name": name,
                       "stig_id": stig_id, "release_info": release, "version": "3", "uuid": "s-1",
                       "reference_identifier": "0000", "size": len(rules), "rules": rules}]}
    Path(path).write_text(json.dumps(data), encoding="utf-8")
    return Path(path)


def write_ckl(path, stig_id="Cisco_IOS_XE_Switch_RTR_STIG", name="Cisco IOS XE Switch RTR", items=None,
              release=RELEASE):
    def pair(tag, a, b, x, y):
        return f"<{tag}>\n<{a}>{escape(x)}</{a}>\n<{b}>{escape(y)}</{b}>\n</{tag}>"

    out = ['<?xml version="1.0" encoding="UTF-8"?>', "<!--DISA STIG Viewer :: 2.10-->", "<CHECKLIST>",
           "<ASSET>", "<ROLE>None</ROLE>", "<HOST_NAME></HOST_NAME>", "</ASSET>", "<STIGS>", "<iSTIG>", "<STIG_INFO>"]
    for k, v in (("version", "3"), ("stigid", stig_id), ("releaseinfo", release),
                 ("title", f"{name} Security Technical Implementation Guide")):
        out.append(pair("SI_DATA", "SID_NAME", "SID_DATA", k, v))
    out.append("</STIG_INFO>")
    for c in items or RTR_CONTROLS:
        out.append("<VULN>")
        for k, v in (("Vuln_Num", c["vuln"]), ("Severity", c["severity"]), ("Rule_ID", c["rule_id"]),
                     ("Rule_Ver", c["ver"]), ("Rule_Title", c["title"]), ("Check_Content", c["check"]),
                     ("Fix_Text", c["fix"])):
            out.append(pair("STIG_DATA", "VULN_ATTRIBUTE", "ATTRIBUTE_DATA", k, v))
        out += ["<STATUS>Not_Reviewed</STATUS>", "<FINDING_DETAILS></FINDING_DETAILS>", "<COMMENTS></COMMENTS>",
                "<SEVERITY_OVERRIDE></SEVERITY_OVERRIDE>", "<SEVERITY_JUSTIFICATION></SEVERITY_JUSTIFICATION>",
                "</VULN>"]
    out += ["</iSTIG>", "</STIGS>", "</CHECKLIST>"]
    Path(path).write_bytes(("\n".join(out)).encode("utf-8"))
    return Path(path)


_folder = tempfile.TemporaryDirectory(prefix="stigtool-tests-")
CKLB = write_cklb(Path(_folder.name) / "ios-xe-switch-ndm.cklb")
CKL = write_ckl(Path(_folder.name) / "ios-xe-switch-rtr.ckl")
