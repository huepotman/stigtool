"""One test for each bug found while reviewing the tool, so that none comes back."""
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_reliability  # noqa: E402  (also puts src on the path)
from test_reliability import NDM, PORTS, RUN, device  # noqa: E402

import assess  # noqa: E402
import collect  # noqa: E402
import harden  # noqa: E402
import llm_handoff  # noqa: E402
import redact  # noqa: E402
import rules  # noqa: E402
import store  # noqa: E402

OK, OPEN = "not_a_finding", "open"


def check(text, *conds, cmd=RUN):
    r = {"commands": [cmd], "pass_logic": {"mode": "ALL", "conditions": [
        {**rules.NEW_CONDITION, "command": cmd, **c} for c in conds]}}
    return rules.evaluate(r, {cmd: {"status": "ok", "text": text}})["status"]


class Baselines(unittest.TestCase):
    ONE = {"check": "exact", "scope": "every", "section": "line vty", "section_how": "starts with"}

    def test_a_pattern_line_is_one_whole_line(self):
        c = {**self.ONE, "text": "exec-timeout 5 0\nre:description .*"}
        good = "line vty 0 4\n exec-timeout 5 0\n description x\n"
        self.assertEqual(check(good, c), OK)
        self.assertEqual(check(good + " description y\n", c), OPEN)
        self.assertEqual(check("line vty 0 4\n exec-timeout 5 0\n", c), OPEN)
        self.assertEqual(check(good + " no description x\n", c), OPEN)

    def test_a_starred_pattern_is_any_number_of_lines(self):
        c = {**self.ONE, "text": "exec-timeout 5 0\nre*:description .*"}
        for extra in ("", " description x\n", " description x\n description y\n"):
            self.assertEqual(check("line vty 0 4\n exec-timeout 5 0\n" + extra, c), OK, extra)
        self.assertEqual(check("line vty 0 4\n exec-timeout 5 0\n shutdown\n", c), OPEN)


class Collecting(unittest.TestCase):
    @staticmethod
    def file(host, *lines, ip="192.0.2.1", end=True):
        return "\n".join([f"{host} ({ip}):", "", f"{host}#{collect.HAS_END}", f"{host}#! CMD: {RUN}", f"{host}#{RUN}", *lines]
                         + ([f"{host}#{collect.END_MARKER}"] if end else [])) + "\n" + "_" * 60 + "\n"

    def test_pager_lines_disappear_whole(self):
        text = self.file("SW1", "hostname SW1", " --More-- ", "ntp server 192.0.2.9")
        got = collect.parse_output(text, {RUN})["devices"][0]["outputs"][RUN]["text"]
        self.assertEqual([l for l in got.split("\n") if "More" in l or not l.strip()], [])

    def test_a_cut_off_duplicate_does_not_replace_a_complete_device(self):
        body = ["Building configuration...", "version 17.9", "hostname SW1", "ntp server 192.0.2.9", "end"]
        text = self.file("SW1", *body) + self.file("SW1", *body[:3], end=False)
        devices = collect.parse_output(text, {RUN})["devices"]
        self.assertEqual(len(devices), 1)
        self.assertIn("ntp server", devices[0]["outputs"][RUN]["text"])


class Masking(unittest.TestCase):
    def test_a_secret_is_found_behind_a_comment_or_quote_mark(self):
        for lead in ("  !! ", "'", '"', "> ", "# ", "| "):
            self.assertNotIn("hunter2", redact.redact(f"{lead}snmp-server community hunter2 RO"), lead)

    def test_a_rules_regex_keeps_its_pattern_but_not_a_real_value(self):
        self.assertEqual(redact.redact_regex(r"^snmp-server community \S+ RO"), r"^snmp-server community \S+ RO")
        self.assertNotIn("hunter2", redact.redact_regex(r"^snmp-server community hunter2 RO$"))


class SharedFiles(test_reliability.RunCase):
    KEY = f"{NDM}|V-220518"

    def test_a_reset_gives_the_result_of_the_new_evaluation(self):
        r = self.rule("V-220518", [{"text": "ntp server"}])
        run = self.run_of(device("SW1", PORTS))
        store.save_run(run)
        _, saved = store.save_decisions(run["id"], "G", {self.KEY: assess.no_decision(self.control(run, "V-220518"))},
                                        {self.KEY: None})
        self.assertEqual(saved[self.KEY]["final"], "open")
        r["pass_logic"]["conditions"][0]["text"] = "hostname"
        store.save_rule({**r, "version": 2}, check=False)
        self.evaluate(run)
        store._apply_decisions(run, {"decisions": {"G": {self.KEY: {**saved[self.KEY], "token": "other"}}}})
        self.assertEqual(self.control(run, "V-220518")["final"], OK)

    def test_another_failing_device_needs_a_new_look(self):
        self.rule("V-220518", [{"text": "ntp server"}])
        run = self.run_of(device("SW1", PORTS))
        c = self.control(run, "V-220518")
        c.update(assess.decision(c, "open", "known on SW1"))
        self.evaluate(run)
        self.assertFalse(assess.needs_decision(self.control(run, "V-220518")))
        more = assess.new_run({"devices": [device("SW2", PORTS)], "warnings": []}, self.tmp / "b.txt", self.groups)
        assess.add_to_run(run, more)
        self.evaluate(run)
        self.assertTrue(self.control(run, "V-220518")["recheck"])

    def test_damaged_decisions_stop_the_package(self):
        self.rule("V-220518", [{"text": "ntp server"}])
        run = self.run_of(device("SW1", PORTS))
        store.save_run(run)
        for bad in ("{", '{"decisions": []}', "[1]"):
            store.decisions_path(run["id"]).parent.mkdir(parents=True, exist_ok=True)
            store.decisions_path(run["id"]).write_text(bad)
            loaded = store.load_run(store.run_path(run["id"]))
            with self.assertRaisesRegex(ValueError, "decisions"):
                assess.write_package(loaded, "G", "T", self.groups, store.load_rules(), "cklb")
            with self.assertRaises(store.StoreError):
                store.save_decisions(run["id"], "G", {self.KEY: assess.decision(
                    self.control(run, "V-220518"), "open", "x")}, {self.KEY: None})

    def test_a_stig_added_after_the_run_is_named(self):
        self.rule("V-220518", [{"text": "hostname"}])
        run = self.run_of(device("SW1", PORTS))
        self.groups["groups"][0]["stigs"] = [NDM, "Cisco_IOS_XE_Switch_RTR_STIG"]
        folder, _, messages = assess.write_package(run, "G", "T", self.groups, store.load_rules(), "cklb")
        self.assertIn("NOT ASSESSED", "\n".join(messages))
        self.assertTrue(folder.name.endswith("_REVIEW_REQUIRED"))

    def test_an_override_to_a_deleted_group_does_not_hide_the_device(self):
        self.groups["device_overrides"] = {"SW1": "GONE"}
        self.assertEqual(assess.assign_group("SW1", self.groups)[0], "G")

    def test_an_unreachable_file_is_not_called_damaged(self):
        r = self.rule("V-220518", [{"text": "x"}])
        path = store.rule_path(r["id"])
        with mock.patch.object(store, "load_json", side_effect=PermissionError("busy")):
            with self.assertRaises(store.StoreError):
                store.save_rule({**r, "name": "mine"}, check=False)
        self.assertEqual(json.loads(path.read_text())["name"], "n")
        self.assertEqual(list(path.parent.glob("*.damaged*")), [])

    def test_hand_edited_files(self):
        self.rule("V-220518", [{"text": "x"}])
        (store.paths.rules / "R-bad.json").write_text('{"name": "no id"}')
        self.assertEqual(len(store.load_rules()["rules"]), 1)
        self.assertTrue(any("R-bad" in p for p, _ in store.unreadable()))
        store.paths.settings_file.write_text('\ufeff{"device_overrides": null, "port_roles": []}', encoding="utf-8")
        self.assertEqual(store.load_settings()["device_overrides"], {})

    def test_runs_of_the_same_second_have_their_own_ids(self):
        self.assertEqual(len({store.new_run_id() for _ in range(20)}), 20)

    def test_a_comment_on_a_manual_check_reaches_the_checklist(self):
        run = self.run_of(device("SW1", PORTS))
        c = self.control(run, "V-220518")
        c.update(assess.decision(c, None, "see binder 4"))
        text = assess.checklist_text(c, None, "Final determination by T")
        self.assertEqual((text["status"], text["comments"]), (None, "Reviewer: see binder 4"))


class Hardening(test_reliability.RunCase):
    scripts = test_reliability.HardeningTests.scripts
    live = staticmethod(test_reliability.HardeningTests.live)

    def test_snooping_from_separate_rules_trusts_before_it_switches_on(self):
        self.rule("V-220518", [{"text": "ip dhcp snooping"}], {"low": "ip dhcp snooping\nip dhcp snooping vlan 10"})
        self.rule("V-220519", [{"text": "ip arp inspection vlan"}], {"high": "ip arp inspection vlan 10"})
        text, left_out, _ = self.scripts(self.run_of(device("SW1", PORTS)))
        self.assertEqual(self.live(text), [])
        self.assertEqual(len(left_out), 2)
        self.rule("V-220520", [{"text": "ip arp inspection trust", "scope": "every", "section": "interface Gi1/0/1"}],
                  {"high": "interface Gi1/0/1\n ip dhcp snooping trust\n ip arp inspection trust"})
        live = self.live(self.scripts(self.run_of(device("SW1", PORTS)))[0])
        order = [live.index(x) for x in (" ip dhcp snooping trust", "ip dhcp snooping vlan 10",
                                         "ip arp inspection vlan 10")]
        self.assertEqual(order, sorted(order))

    def test_login_lines_come_in_a_working_order(self):
        self.rule("V-220518", [{"text": "line vty 0 15"}], {"high": "line vty 0 15\n login authentication X"})
        self.rule("V-220519", [{"text": "aaa authentication"}],
                  {"high": "aaa new-model\naaa authentication login X group TAC local"})
        self.rule("V-220520", [{"text": "tacacs server"}], {"high": "tacacs server T1\n address ipv4 192.0.2.7"})
        live = self.live(self.scripts(self.run_of(device("SW1", PORTS)))[0])
        order = [live.index(x) for x in ("aaa new-model", "tacacs server T1",
                                         "aaa authentication login X group TAC local", "line vty 0 15")]
        self.assertEqual(order, sorted(order))

    def test_an_unreviewed_login_fix_holds_back_the_others(self):
        r = self.rule("V-220518", [{"text": "username"}], {"high": "username admin secret x"})
        store.modify_rule(r["id"], lambda x: x.pop("fix_review"))
        self.rule("V-220519", [{"text": "login local"}], {"high": "line vty 0 15\n login local"})
        text, left_out, _ = self.scripts(self.run_of(device("SW1", PORTS)))
        self.assertEqual(self.live(text), [])
        self.assertIn("lock you out", " ".join(x["reason"] for x in left_out))

    def test_a_missing_access_list_is_not_applied(self):
        self.rule("V-220518", [{"text": "ip access-list standard MGMT"}],
                  {"high": "ip access-list standard MGMT\n permit <MGMT_NET>"})
        self.rule("V-220519", [{"text": "snmp-server community"}], {"high": "snmp-server group G v3 priv access MGMT"})
        text, left_out, _ = self.scripts(self.run_of(device("SW1", PORTS)))
        self.assertEqual(self.live(text), [])
        self.assertIn("access list MGMT", " ".join(x["reason"] for x in left_out))

    def test_text_somebody_still_has_to_replace(self):
        for fix, bad in (("ntp server <your server>", True), ("ntp server {NTP}", True), ("ntp server <ntp_1>", True),
                         ("! <a note>\nntp server 192.0.2.1", False), ("logging host 192.0.2.1 <189>", False)):
            self.rule("V-220518", [{"text": "nothing like this"}], {"low": fix})
            text, _, _ = self.scripts(self.run_of(device("SW1", PORTS)))
            self.assertEqual(not text, bad, fix)

    def test_values_inside_a_value_and_inside_a_command(self):
        self.rule("V-220518", [{"text": "nothing"}], {"low": "ntp server <A>"})
        for value in ("<B>", "192.0.2.1\n192.0.2.2"):
            text, left_out, _ = self.scripts(self.run_of(device("SW1", PORTS)), {"A": value})
            self.assertEqual((text, len(left_out)), ("", 1), value)

    def test_banners(self):
        good = "banner login ^C\nno <access>\n^C\nntp server 192.0.2.1"
        for fix, bad in ((good, False), ("banner login ^C\nhello\nntp server 192.0.2.1", True), ("banner motd #hi#", False),
                         ("banner login #\n<TXT>\n#", True)):
            self.rule("V-220518", [{"text": "nothing"}], {"low": fix})
            text, _, _ = self.scripts(self.run_of(device("SW1", PORTS)), {"TXT": "call # 1"})
            self.assertEqual(not text, bad, fix)

    def test_wrong_section_lines_are_named(self):
        r = {"pass_logic": {"conditions": [{}]}}
        for low, n in (("{each failing port}\n shutdown", 1), ("{each failing section}\nshutdown", 1),
                       ("{each failing section of condition 2}\n shutdown", 1),
                       ("{each failing section of condition 1}\n shutdown", 0)):
            self.assertEqual(len(harden.fix_problems(r, {"low": low})), n, low)

    def test_each_fix_starts_in_global_mode(self):
        self.rule("V-220518", [{"text": "nothing"}], {"low": "interface Gi1/0/1\n shutdown"})
        self.rule("V-220519", [{"text": "nothing"}], {"low": "ntp server 192.0.2.1"})
        live = self.live(self.scripts(self.run_of(device("SW1", PORTS)))[0])
        i = live.index(" shutdown")
        self.assertEqual(live[:1] + live[i + 1:i + 4], ["configure terminal", "end", "configure terminal",
                                                        "ntp server 192.0.2.1"])

    def test_retired_and_deleted_rules_are_left_out(self):
        r = self.rule("V-220518", [{"text": "nothing"}], {"low": "ntp server 192.0.2.1"})
        run = self.run_of(device("SW1", PORTS))
        store.modify_rule(r["id"], lambda x: x.update(state="retired"))
        self.assertIn("retired", self.scripts(run)[1][0]["reason"])
        store.rule_path(r["id"]).unlink()
        self.assertIn("deleted", self.scripts(run)[1][0]["reason"])

    def test_a_teammates_change_is_not_marked_reviewed(self):
        r = self.rule("V-220518", [{"text": "nothing"}], {"low": "ntp server 192.0.2.1"})
        seen = harden.fix_hash(r)
        harden.save_fix(r["id"], {"low": "ntp server 192.0.2.2", "high": ""}, False)
        with self.assertRaises(harden.FixChanged):
            harden.save_fix(r["id"], r["fix"], True, seen=seen)
        self.assertEqual(store.load_rules()["rules"][0]["fix"]["low"], "ntp server 192.0.2.2")


class AiAnswers(unittest.TestCase):
    def test_a_baseline_as_a_list_and_one_command_as_text(self):
        answer = {"format": llm_handoff.FORMAT, "commands": RUN, "pass_mode": "ALL", "pass_conditions": [
            {"command": RUN, "scope": "every", "section": "line vty", "check": "exact",
             "text": ["exec-timeout 5 0", "transport input ssh"]}], "na_conditions": [], "tests": []}
        got = llm_handoff.parse_answer(json.dumps(answer))
        got = got[0] if isinstance(got, tuple) else got
        self.assertEqual(got["commands"], [RUN])
        self.assertIn("exec-timeout 5 0\\ntransport input ssh", json.dumps(got))


if __name__ == "__main__":
    unittest.main()
