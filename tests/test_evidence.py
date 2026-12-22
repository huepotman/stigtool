"""Collection output that went wrong must never count as evidence, and the exact-match drift check."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import collect  # noqa: E402
import rules  # noqa: E402

SEP = "_" * 60
RUN = "show running-config"
CONFIG = """Building configuration...

Current configuration : 900 bytes
!
version 17.9
hostname SW1
!
interface GigabitEthernet1/0/1
 description ACCESS
 switchport mode access
!
interface GigabitEthernet1/0/2
 shutdown
!
line vty 0 4
 transport input ssh
!
end"""


def sw_file(devices, end=True):
    """devices: {header: {command: output}} as SolarWinds would return the generated script."""
    out = []
    for head, outputs in devices.items():
        script, _ = collect.build_script({c: {"NDM V-1"} for c in outputs}, ["G"])
        for cmd, text in outputs.items():
            script = script.replace(f"\n{cmd}\n\n", f"\n{cmd}\n{text}\n\n", 1)
        if not end:
            script = script.replace(collect.END_MARKER, "")
        out += [SEP, f"{head}:", "", script, SEP]
    return "\n".join(out)


def parse(text):
    parsed = collect.parse_output(text)
    return {d["host"]: d for d in parsed["devices"]}, parsed


class CollectionFailureTests(unittest.TestCase):
    def status(self, cmd, text):
        return collect.check_output(cmd, text)[0]

    def test_refusals_errors_and_empty_output_are_not_evidence(self):
        for text in ("Command authorization failed.", "% Authorization failed.", "% Permission denied for the role",
                     "% Unrecognized command", "ERROR: Timeout expired", "Connection closed by remote host",
                     "hostname SW1\ninterface Gi1\n ip address\nERROR: Connection lost"):
            self.assertNotEqual(self.status("show ip http", text), "ok", text)
        self.assertEqual(self.status(RUN, ""), "empty")
        self.assertEqual(self.status("show clock", "\n"), "empty")
        # properly empty: a filter that found nothing, or a list with nothing configured
        self.assertEqual(self.status(RUN + " | include telnet", ""), "ok")
        self.assertEqual(self.status("show access-lists", ""), "ok")

    def test_config_text_that_only_mentions_errors_is_fine(self):
        self.assertEqual(self.status(RUN, CONFIG.replace("ACCESS", "ERROR: old port")), "ok")

    def test_running_config_must_be_complete(self):
        self.assertEqual(self.status(RUN, CONFIG), "ok")
        self.assertEqual(self.status(RUN, CONFIG[:CONFIG.index("line vty")]), "incomplete")
        self.assertEqual(self.status(RUN, "Welcome to the jump host"), "invalid")
        flat = "\n".join(l.strip() for l in CONFIG.split("\n"))
        self.assertEqual(self.status(RUN, flat), "invalid")

    def test_must_not_have_rule_is_not_reviewed_when_collection_failed(self):
        rule = {"commands": [RUN], "pass_logic": {"mode": "ALL", "conditions": [
            {**rules.NEW_CONDITION, "command": RUN, "check": "lacks", "text": "telnet"}]}}
        for text in ("", "Command authorization failed.", CONFIG[:-30]):
            devs, _ = parse(sw_file({"SW1 (192.0.2.1)": {RUN: text, "show version": "Cisco IOS XE"}}))
            res = rules.evaluate(rule, devs["SW1"]["outputs"])
            self.assertEqual(res["status"], "not_reviewed", repr(text[:30]))

    def test_session_cut_off_in_the_last_command(self):
        cmds = {"show aaa servers": "aaa ok", "show version": "Cisco IOS XE"}
        text = sw_file({"SW1 (192.0.2.1)": cmds}) + "\n" + sw_file({"SW2 (192.0.2.2)": cmds}, end=False)
        devs, parsed = parse(text)
        self.assertEqual(devs["SW1"]["outputs"]["show version"]["status"], "ok")
        self.assertEqual(devs["SW2"]["outputs"]["show version"]["status"], "incomplete")
        self.assertEqual(devs["SW2"]["outputs"]["show aaa servers"]["status"], "ok")
        self.assertTrue(any("SW2: not usable" in w for w in parsed["warnings"]))
        # a job setup that never returns the last line: say so, but do not reject every device
        devs, parsed = parse(sw_file({"SW1 (192.0.2.1)": cmds}, end=False))
        self.assertEqual(devs["SW1"]["outputs"]["show version"]["status"], "ok")
        self.assertTrue(any("last line" in w for w in parsed["warnings"]))

    def test_every_command_empty_is_a_failed_device(self):
        devs, _ = parse(sw_file({"SW1 (192.0.2.1)": {f"show thing {n}": "" for n in range(4)}}))
        self.assertEqual(devs["SW1"]["status"], "error")


class CleaningTests(unittest.TestCase):
    def test_paging_line_endings_and_colours_leave_sections_intact(self):
        want = [l.rstrip() for l in CONFIG.split("\n")]
        wipe = "\x08" * 9 + " " * 8 + "\x08" * 9
        ways = {
            "crcrlf": CONFIG.replace("\n", "\r\r\n"),
            "ios paging": CONFIG.replace(" switchport", f" --More-- {wipe} switchport"),
            "paging, backspaces lost": CONFIG.replace(" switchport", f" --More-- {' ' * 8} switchport"),
            "paging, header next": CONFIG.replace("interface GigabitEthernet1/0/2",
                                                  f" --More-- {' ' * 8}interface GigabitEthernet1/0/2"),
            "nx-os paging": CONFIG.replace(" switchport", "\x1b[7m--More--\x1b[27m\r\x1b[K switchport"),
            "carriage return wipe": CONFIG.replace(" switchport", " --More-- \r         \r switchport"),
        }
        for name, text in ways.items():
            self.assertEqual([l.rstrip() for l in collect.clean_output(text).split("\n")], want, name)

    def test_echo_and_prompt_variants(self):
        cmd = "show running-config | include ^login block-for"
        for echo in (cmd, f"SW1#{cmd}", f"SW1#  {cmd}  ", "SW1#$onfig | include ^login block-for"):
            devs, _ = parse(sw_file({"SW1.example.test (192.0.2.1)": {cmd: "login block-for 900\nSW1#"}})
                            .replace(f"\n{cmd}\n", f"\n{echo}\n"))
            self.assertEqual(devs["SW1.example.test"]["outputs"][cmd]["text"], "login block-for 900", echo)

    def test_markers_echoed_after_the_prompt(self):
        text = sw_file({"SW1 (192.0.2.1)": {"show clock": "12:00"}}).replace("\n! ", "\nSW1#! ")
        devs, _ = parse(text)
        self.assertEqual(devs["SW1"]["outputs"], {"show clock": {"status": "ok", "text": "12:00"}})


class DeviceSplitTests(unittest.TestCase):
    def test_hostname_with_spaces(self):
        devs, parsed = parse(sw_file({"Building 5 Core (192.0.2.9)": {"show clock": "12:00"}}))
        self.assertEqual(list(devs), ["Building 5 Core"])
        self.assertEqual(parsed["warnings"], [])

    def test_output_without_a_device_line_is_reported(self):
        text = sw_file({"SW1 (192.0.2.1)": {"show clock": "12:00"}}) + "\n" + \
            sw_file({"no address here": {"show clock": "12:01"}})
        _, parsed = parse(text)
        self.assertTrue(any("left out" in w for w in parsed["warnings"]))

    def test_underscores_in_a_banner_do_not_end_the_device(self):
        banner = f"banner login\n{SEP}\nAUTHORISED USE ONLY\n{SEP}\nend of banner"
        devs, _ = parse(sw_file({"SW1 (192.0.2.1)": {"show banner login": banner, "show clock": "12:00"},
                                 "SW2 (192.0.2.2)": {"show clock": "12:01"}}))
        self.assertEqual(devs["SW1"]["outputs"]["show banner login"]["text"], banner)
        self.assertEqual(devs["SW1"]["outputs"]["show clock"]["text"], "12:00")
        self.assertEqual(devs["SW2"]["outputs"]["show clock"]["text"], "12:01")

    def test_failed_repeat_does_not_replace_a_good_copy(self):
        good = sw_file({"SW1 (192.0.2.1)": {"show clock": "12:00"}})
        devs, _ = parse(f"{good}\n{SEP}\nSW1 (192.0.2.1):\nERROR: Connection Refused\n{SEP}")
        self.assertEqual(devs["SW1"]["status"], "ok")


class ExactTests(unittest.TestCase):
    PORT = "switchport mode access\nre:^description \\S+\nspanning-tree portfast"
    CFG = ("interface Gi1/0/1\n description A\n switchport mode access\n spanning-tree portfast\n!\n"
           "interface Gi1/0/2\n description B\n switchport mode access\n ip dhcp snooping trust\n!\n")

    def run_one(self, cfg, **kw):
        c = {**rules.NEW_CONDITION, "command": "c", "check": "exact", **kw}
        self.assertEqual(rules.condition_problems(c, ["c"]), [])
        return rules.eval_condition(c, {"c": {"status": "ok", "text": cfg}})

    def test_every_section_lists_missing_and_extra(self):
        r = self.run_one(self.CFG, scope="every", section="interface", text=self.PORT)
        self.assertFalse(r["ok"])
        self.assertIn("interface Gi1/0/2 - 1 line(s) missing: 'spanning-tree portfast'; "
                      "1 line(s) extra: 'ip dhcp snooping trust'", r["note"])
        self.assertEqual(r["failed_sections"], ["interface Gi1/0/2"])
        self.assertIn((8, "problem"), r["marks"]["c"])
        good = self.run_one(self.CFG, scope="every", section="interface Gi1/0/1", text=self.PORT)
        self.assertTrue(good["ok"])

    def test_header_may_be_pasted_and_order_is_optional(self):
        block = "interface Gi1/0/1\n spanning-tree portfast\n switchport mode access\n description A"
        kw = dict(scope="every", section="interface Gi1/0/1", text=block)
        self.assertTrue(self.run_one(self.CFG, **kw)["ok"])
        r = self.run_one(self.CFG, order="same", **kw)
        self.assertFalse(r["ok"])
        self.assertIn("out of order", r["note"])

    def test_nested_lines_are_compared_under_their_parent(self):
        a = "router bgp 65001\n address-family ipv4\n  neighbor 192.0.2.1 activate\n address-family ipv6\n"
        b = "router bgp 65001\n address-family ipv4\n address-family ipv6\n  neighbor 192.0.2.1 activate\n"
        self.assertTrue(self.run_one(a, text=a)["ok"])
        r = self.run_one(b, text=a)
        self.assertIn("missing: 'router bgp 65001 > address-family ipv4 > neighbor 192.0.2.1 activate'", r["note"])

    def test_lines_the_device_rewrites_are_ignored(self):
        self.assertTrue(self.run_one(CONFIG, text=CONFIG.replace("900 bytes", "912 bytes"))["ok"])

    def test_bad_baselines(self):
        for text in ("!\n!", "re:("):
            c = {**rules.NEW_CONDITION, "command": "c", "check": "exact", "text": text}
            self.assertTrue(rules.condition_problems(c, ["c"]), text)
        self.assertIn("exactly the 2 baseline line(s)", rules.describe(
            {**rules.NEW_CONDITION, "command": "c", "check": "exact", "text": "a\nb"}))


if __name__ == "__main__":
    unittest.main()
