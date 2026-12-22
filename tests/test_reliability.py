"""Shared data, reviewer decisions, hardening scripts and secrets: what must not go wrong."""
import json
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

import assess  # noqa: E402
import checklist  # noqa: E402
import harden  # noqa: E402
import redact  # noqa: E402
import rules  # noqa: E402
import store  # noqa: E402
from make_checklists import CKLB, NDM_CONTROLS, write_cklb  # noqa: E402

NDM = "Cisco_IOS_XE_Switch_NDM_STIG"
RUN = "show running-config"


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.old = store.paths
        store._unreadable.clear()
        store.use_root(self.tmp)

    def tearDown(self):
        store.paths = self.old
        shutil.rmtree(self.tmp, ignore_errors=True)


class SharedDataTests(Case):
    def test_unreadable_settings_are_never_reset(self):
        store.set_override("SW1", "G1")
        good = store.paths.settings_file.read_bytes()
        store.load_settings()
        store.paths.settings_file.write_bytes(good[:40])
        self.assertEqual(store.load_settings()["device_overrides"], {"SW1": "G1"})  # last good copy
        with self.assertRaises(store.StoreError):
            store.set_override("SW2", "G2")
        self.assertEqual(store.paths.settings_file.read_bytes(), good[:40])
        self.assertIn(str(store.paths.settings_file), [p for p, _ in store.unreadable()])
        store._file_cache.clear()  # the tool is restarted: the backup is used
        store.paths.settings_file.write_bytes(good)
        store.set_override("SW3", "G3")
        store.paths.settings_file.unlink()
        store._file_cache.clear()
        self.assertEqual(store.load_settings()["device_overrides"], {"SW1": "G1"})

    def test_a_failed_read_is_tried_again(self):
        store.save_rule({"id": "R-1", "stig_id": "X", "vuln_id": "V-1", "name": "a"}, check=False)
        with mock.patch.object(store, "load_json", side_effect=PermissionError("busy")):
            self.assertEqual(store.load_rules()["rules"], [])
        self.assertEqual(len(store.load_rules()["rules"]), 1)

    def test_two_writers_do_not_undo_each_other(self):
        def add(n):
            for i in range(5):
                with store.write_lock(f"other{n}"):  # _held is per process: exercise the file lock itself
                    pass
            store.set_override(f"SW{n}", "G")
        # Separate processes share nothing but the folder
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import store; store.use_root(sys.argv[2])\n"
                "for i in range(10): store.set_override(f'SW{sys.argv[3]}-{i}', 'G')")
        import subprocess
        procs = [subprocess.Popen([sys.executable, "-c", code, str(HERE.parent / "src"), str(self.tmp), str(n)])
                 for n in range(4)]
        self.assertEqual([p.wait() for p in procs], [0] * 4)
        self.assertEqual(len(store.load_settings()["device_overrides"]), 40)
        self.assertEqual(list(store.paths.locks.glob("*.lck")), [])

    def test_a_lock_left_by_a_crash_is_taken_over(self):
        (store.paths.locks / "write_settings.lck").write_text("dead")
        with mock.patch.object(store, "LOCK_WAIT", 0.2):
            store.set_override("SW1", "G")
        self.assertEqual(store.load_settings()["device_overrides"], {"SW1": "G"})

    def test_damaged_files_are_named_not_fatal(self):
        store.import_template(CKLB)
        (store.paths.templates / "bad.json").write_text("{", encoding="utf-8")
        (store.paths.rules / "R-9.json").write_bytes(b"\0" * 10)
        (store.paths.runs / "20260101-000000.json").write_text("[]", encoding="utf-8")
        (store.paths.locks / "rule_R-1.lock").write_text("", encoding="utf-8")
        self.assertEqual(len(store.list_catalogs()), 1)
        self.assertEqual(store.load_rules()["rules"], [])
        self.assertIsNone(store.lock_holder("rule", "R-1"))
        self.assertIsNone(store.acquire_lock("rule", "R-1"))
        self.assertEqual({Path(p).name for p, _ in store.unreadable()}, {"bad.json", "R-9.json"})
        with self.assertRaises(store.StoreError):
            store.load_run(store.list_runs()[0])
        self.assertIn("error", store.list_run_summaries()[0][1])

    def test_shared_folder_pointer(self):
        shared = self.tmp / "team share"
        shared.mkdir()
        pointer = self.tmp / "shared_data_path.txt"
        for raw in (f'"{shared}"\r\n'.encode("utf-8-sig"), f"{shared}\r\n".encode("utf-16"), f"\n{shared}".encode()):
            pointer.write_bytes(raw)
            self.assertEqual(store.Paths(self.tmp).workspace, shared, raw)
            self.assertEqual(store.Paths(self.tmp).problem, "")
        for bad, says in (("relative/folder", "full path"), (str(self.tmp / "gone"), "cannot be reached")):
            pointer.write_text(bad, encoding="utf-8")
            with self.assertRaises(store.StoreError) as e:
                store.use_root(self.tmp)
            self.assertIn(says, str(e.exception))
        self.assertFalse((self.tmp / "gone").exists())

    def test_rule_import_rejects_ids_that_are_paths_and_can_import_as_drafts(self):
        path = self.tmp / "x.json"
        rule = {"id": "../../evil", "stig_id": "S", "vuln_id": "V-1", "state": "active", "fix_review": {"hash": "x"}}
        path.write_text(json.dumps({"format": store.RULES_EXPORT_FORMAT, "rules": [rule]}), encoding="utf-8")
        with self.assertRaises(ValueError):
            store.import_rules(path)
        rule["id"] = "R-ABC123"
        path.write_text(json.dumps({"format": store.RULES_EXPORT_FORMAT, "rules": [rule]}), encoding="utf-8")
        store.import_rules(path, as_drafts=True)
        got = store.load_rules()["rules"][0]
        self.assertEqual((got["state"], "fix_review" in got), ("draft", False))


SECRETS = """enable secret 9 $9$SECRET1
username admin privilege 15 secret 9 $9$SECRET2
username admin privilege 15 password 0 SECRET3
snmp-server community SECRET4 RO
snmp-server host 192.0.2.5 version 2c SECRET5
snmp-server host 192.0.2.5 traps SECRET6
snmp-server user u g v3 auth sha SECRET7 priv aes 256 SECRET8
snmp-server user u network-admin auth sha 0xSECRET9 priv 0xSECRETA localizedkey
tacacs-server host 192.0.2.6 key 7 SECRETB
 key 7 SECRETC
 key-string 7 SECRETD
 server-private 192.0.2.7 key 7 SECRETE
 ip ospf message-digest-key 1 md5 7 SECRETF
 ip ospf authentication-key 7 SECRETG
 standby 1 authentication md5 key-string 7 SECRETH
 standby 1 authentication SECRETI
 vrrp 1 authentication text SECRETJ
 ip nhrp authentication SECRETK
ip msdp password peer 192.0.2.8 0 SECRETL
ntp authentication-key 1 md5 SECRETM 7
crypto isakmp key SECRETN address 192.0.2.9
 neighbor 192.0.2.10 password 7 SECRETO
VTP Password: SECRETP
Community name: SECRETQ
 pre-shared-key address 192.0.2.1 key SECRETR
 snmp-server host 192.0.2.5 vrf mgmt version 2c SECRETS1"""
HARMLESS = """service password-encryption
no password strength-check
security passwords min-length 15
key chain OSPF_KEY
 key 1
 standby 1 priority 110
ntp authenticate
ntp trusted-key 1
snmp-server host 192.0.2.5 version 3 priv SNMPUSER
aaa authentication login default group tacacs+ local
 ip ospf authentication message-digest
password encryption aes"""


class SecretTests(Case):
    def test_every_known_form_is_masked_and_config_is_kept(self):
        for line in SECRETS.split("\n"):
            self.assertNotIn("SECRET", redact.redact(line).replace("secret", ""), line)
        self.assertEqual(redact.redact(redact.redact(SECRETS)), redact.redact(SECRETS))
        for line in HARMLESS.split("\n"):
            if "SNMPUSER" not in line:
                self.assertEqual(redact.redact(line), line)
        self.assertEqual(redact.redact_prose("The password must be hashed, the secret is type 9."),
                         "The password must be hashed, the secret is type 9.")

    def test_exported_samples_are_masked(self):
        rule = {"id": "R-1", "stig_id": "S", "vuln_id": "V-1", "commands": ["c"], "pass_logic": {
            "mode": "ALL", "conditions": [{**rules.NEW_CONDITION, "command": "c", "text": "enable secret 9"}]},
            "tests": [{"name": "a", "expected": "not_a_finding", "outputs": {"c": "enable secret 9 $9$HUSH"}}]}
        store.save_rule(rule, check=False)
        rep = {}
        store.export_rules(self.tmp / "e.json", report=rep)
        self.assertNotIn("HUSH", (self.tmp / "e.json").read_text(encoding="utf-8"))
        self.assertEqual(rep, {"samples_left_out": 0, "secret_conditions": []})
        self.assertIn("HUSH", store.load_rules()["rules"][0]["tests"][0]["outputs"]["c"])  # ours keeps the original


def device(host, text, cmd=RUN, status="ok"):
    return {"host": host, "ip": "192.0.2.1", "status": status, "error": "" if status == "ok" else "refused",
            "script_id": "", "warnings": [], "outputs": {cmd: {"status": "ok", "text": text}} if status == "ok" else {}}


PORTS = ("hostname SW1\ninterface Gi1/0/1\n description UPLINK to core\n switchport mode trunk\n!\n"
         "interface Gi1/0/2\n description ACCESS\n switchport mode access\n!\nenable secret 9 $9$HUSH\n")


class RunCase(Case):
    def setUp(self):
        super().setUp()
        store.import_template(CKLB)
        self.groups = {"groups": [{"id": "G", "patterns": ["SW*"], "stigs": [NDM], "rule_choices": {}}],
                       "device_overrides": {}, "known_devices": {}}
        self.index = store.control_index()

    def rule(self, vuln, conds, fix=None, rid=None, **kw):
        r = {"id": rid or f"R-{vuln[2:]}", "stig_id": NDM, "vuln_id": vuln, "name": "n", "state": "active",
             "is_default": True, "version": 1, "commands": [RUN],
             "check_hash": self.index[NDM]["controls"][vuln]["check_hash"],
             "pass_logic": {"mode": "ALL", "conditions": [{**rules.NEW_CONDITION, "command": RUN, **c} for c in conds]},
             "fix": {"low": "", "high": "", **(fix or {})}, **kw}
        r["fix_review"] = {"hash": harden.fix_hash(r)}
        store.save_rule(r, check=False)
        return r

    def run_of(self, *devices):
        run = assess.new_run({"devices": list(devices), "warnings": []}, self.tmp / "sw.txt", self.groups)
        return self.evaluate(run)

    def evaluate(self, run):
        return assess.evaluate_run(run, self.groups, store.load_rules(), store.control_index())

    def control(self, run, vuln):
        return run["results"]["G"]["controls"][f"{NDM}|{vuln}"]


class DecisionTests(RunCase):
    KEY = f"{NDM}|V-220518"

    def decide(self, run, comment, known=None, final="open", force=False):
        c = self.control(run, "V-220518")
        d = assess.decision(c, final, comment)
        conflicts, saved = store.save_decisions(run["id"], "G", {self.KEY: d},
                                                {self.KEY: c.get("token") if known is None else known}, force)
        if saved:
            c.update(saved[self.KEY])
        return conflicts

    def test_stig_change_is_flagged_until_someone_confirms(self):
        self.rule("V-220518", [{"text": "hostname"}])
        run = self.run_of(device("SW1", PORTS))
        self.assertFalse(assess.needs_decision(self.control(run, "V-220518")))
        changed = [dict(c, check=c["check"] + " NEW.") if c["vuln"] == "V-220518" else c for c in NDM_CONTROLS]
        store.import_template(write_cklb(self.tmp / "r7.cklb", items=changed,
                                         release="Release: 7 Benchmark Date: 01 Jul 2026"))
        self.assertEqual(assess.out_of_date(run, self.groups, store.load_rules(), store.control_index())["checks"], 1)
        c = self.control(self.evaluate(run), "V-220518")
        self.assertEqual(c["final"], "not_a_finding")
        self.assertTrue(assess.needs_decision(c))
        folder, _, msgs = assess.write_package(run, "G", "t", self.groups, store.load_rules(), "cklb")
        self.assertIn("REVIEW_REQUIRED", folder.name)
        self.assertIn("CONFIRM AGAIN: DISA changed", (folder / "exceptions_and_review_required.txt").read_text("utf-8"))
        self.decide(run, "", final="not_a_finding")
        self.assertFalse(assess.needs_decision(self.control(run, "V-220518")))
        self.assertFalse(assess.needs_decision(self.control(self.evaluate(run), "V-220518")))

    def test_decision_comes_back_for_review_when_the_result_changed(self):
        self.rule("V-220518", [{"text": "banner"}])
        run = self.run_of(device("SW1", PORTS))
        self.decide(run, "risk accepted")
        self.evaluate(run)
        self.assertFalse(assess.needs_decision(self.control(run, "V-220518")))
        run["devices"][0]["outputs"][RUN]["text"] += "banner login x\n"
        self.evaluate(run)
        c = self.control(run, "V-220518")
        self.assertEqual((c["final"], c["reviewer_comment"], c["recheck"]), ("not_a_finding", "risk accepted", True))
        self.assertTrue(assess.needs_decision(c))

    def test_decisions_survive_a_group_losing_and_regaining_its_devices(self):
        self.rule("V-220518", [{"text": "banner"}])
        run = self.run_of(device("SW1", PORTS))
        self.decide(run, "risk accepted")
        run["membership"]["SW1"]["group"] = ""
        self.evaluate(run)
        self.assertEqual(run["results"], {})
        run["membership"]["SW1"]["group"] = "G"
        self.evaluate(run)
        self.assertEqual(self.control(run, "V-220518")["reviewer_comment"], "risk accepted")

    def test_two_reviewers_only_clash_on_the_same_check(self):
        self.rule("V-220518", [{"text": "banner"}])
        self.rule("V-220519", [{"text": "banner"}])
        run = self.run_of(device("SW1", PORTS))
        store.save_run(run)
        mine, theirs = (store.load_run(store.run_path(run["id"])) for _ in range(2))
        self.assertEqual(self.decide(theirs, "theirs"), {})
        conflicts = self.decide(mine, "mine")
        self.assertEqual(conflicts[self.KEY]["reviewer_comment"], "theirs")
        other = f"{NDM}|V-220519"
        c = mine["results"]["G"]["controls"][other]
        conflicts, _ = store.save_decisions(run["id"], "G", {other: assess.decision(c, "open", "ok")}, {other: None})
        self.assertEqual(conflicts, {})
        self.assertEqual(sorted(k for _, k in store.merge_decisions(mine)), [self.KEY, other])
        store.save_run(run)  # someone re-runs it from an older copy: nobody's decision is lost
        fresh = store.load_run(store.run_path(run["id"]))
        self.assertEqual([fresh["results"]["G"]["controls"][k]["reviewer_comment"] for k in (self.KEY, other)],
                         ["theirs", "ok"])

    def test_retried_device_joins_the_run_and_keeps_decisions(self):
        self.rule("V-220518", [{"text": "banner"}])
        self.rule("V-220519", [{"text": "hostname"}])
        run = self.run_of(device("SW1", PORTS), device("SW2", "", status="error"))
        self.assertEqual(self.control(run, "V-220519")["final"], "not_reviewed")
        self.decide(run, "waiting", final="not_reviewed")
        retry = self.run_of(device("SW2", PORTS), device("SW1", "", status="error"), device("SW3", PORTS))
        rep = assess.add_to_run(run, retry)
        self.evaluate(run)
        self.assertEqual(rep, {"added": ["SW3"], "replaced": ["SW2"], "kept": ["SW1"]})
        self.assertEqual(self.control(run, "V-220519")["final"], "not_a_finding")
        self.assertEqual(self.control(run, "V-220518")["reviewer_comment"], "waiting")

    def test_comments_carry_into_the_next_run_for_confirmation(self):
        self.rule("V-220518", [{"text": "banner"}])
        old = self.run_of(device("SW1", PORTS))
        self.decide(old, "risk accepted", final="not_applicable")
        new = self.run_of(device("SW1", PORTS))
        self.assertEqual(assess.carry_decisions(old, new), 1)
        c = self.control(new, "V-220518")
        self.assertEqual((c["final"], c["reviewer_comment"]), ("not_applicable", "risk accepted"))
        self.assertTrue(assess.needs_decision(c))

    def test_missing_known_devices_and_old_runs(self):
        self.groups["known_devices"] = {"SW1": "", "SW2": "", "RTR9": ""}
        self.rule("V-220518", [{"check": "lacks", "text": "telnet"}])
        run = self.run_of(device("SW1", "Command authorization failed."))  # stored as ok by an older version
        self.assertEqual(self.control(run, "V-220518")["final"], "not_reviewed")
        self.assertEqual(assess.missing_devices(run, self.groups), {"G": ["SW2"]})

    def test_package_holds_only_this_groups_masked_output(self):
        self.rule("V-220518", [{"text": "enable secret"}])
        run = self.run_of(device("SW1", PORTS), device("RTR9", "hostname RTR9"))
        folder, _, _ = assess.write_package(run, "G", "t", self.groups, store.load_rules(), "cklb")
        everything = "\n".join(p.read_text("utf-8") for p in folder.rglob("*") if p.is_file())
        self.assertNotIn("HUSH", everything)
        self.assertIn("enable secret 9 <MASKED>", everything)
        self.assertNotIn("RTR9", everything)
        with self.assertRaises(ValueError):
            assess.write_package(run, "G", "t", {"groups": []}, store.load_rules(), "cklb")

    def test_control_characters_do_not_break_a_ckl(self):
        self.assertEqual(checklist._clean("a\x00b\x0cc\td\ne"), "abc\td\ne")


SNOOP = [{"text": "ip dhcp snooping vlan"},
         {"scope": "every", "section": "interface", "only": "role:uplink", "check": "has",
          "text": "ip dhcp snooping trust"}]
SNOOP_FIX = {"high": "ip dhcp snooping vlan <USER_VLANS>\nip dhcp snooping\n"
                     "{each failing section of condition 2}\n ip dhcp snooping trust"}


class HardeningTests(RunCase):
    def scripts(self, run, values=None):
        folder, written, left_out = harden.generate_from_run(run, "G", store.load_rules(), values)
        return "\n".join(p.read_text("utf-8") for p, _ in written), left_out, folder

    @staticmethod
    def live(text):
        return [l for l in text.split("\n") if l.strip() and not l.lstrip().startswith("!")]

    def test_unset_value_keeps_the_fix_out(self):
        self.rule("V-220518", [{"text": "ntp server"}], {"low": "ntp server <NTP_1>"})
        self.rule("V-220519", [{"text": "logging host"}], {"low": "logging host 192.0.2.4"})
        run = self.run_of(device("SW1", PORTS))
        text, left_out, folder = self.scripts(run)
        self.assertNotIn("<", "\n".join(self.live(text)))
        self.assertIn("logging host 192.0.2.4", text)
        self.assertEqual([(x["values"], x["devices"]) for x in left_out], [(["NTP_1"], ["SW1"])])
        self.assertEqual(self.live((folder / "SW1_NOT_INCLUDED.txt").read_text("utf-8")), [])
        text, left_out, _ = self.scripts(run, {"NTP_1": "192.0.2.5"})
        self.assertIn("ntp server 192.0.2.5", self.live(text))
        self.assertEqual(left_out, [])

    def test_login_fixes_go_in_together_or_not_at_all(self):
        self.rule("V-220518", [{"text": "tacacs server"}], {"high": "tacacs server T1\n address ipv4 <AAA_IP_1>"})
        self.rule("V-220519", [{"text": "aaa authentication login"}],
                  {"high": "aaa authentication login default group TAC"})
        self.rule("V-220520", [{"text": "logging host"}], {"high": "logging host 192.0.2.4"})
        text, left_out, _ = self.scripts(self.run_of(device("SW1", PORTS)))
        self.assertNotIn("aaa authentication", "\n".join(self.live(text)))
        self.assertIn("logging host 192.0.2.4", text)
        self.assertEqual(len(left_out), 2)

    def test_snooping_needs_a_labelled_uplink_and_trusts_it_first(self):
        self.rule("V-220518", SNOOP, SNOOP_FIX)
        live = self.live(self.scripts(self.run_of(device("SW1", PORTS)), {"USER_VLANS": "10"})[0])
        self.assertLess(live.index(" ip dhcp snooping trust"), live.index("ip dhcp snooping vlan 10"))
        self.assertIn("interface Gi1/0/1", live)
        for if_none in ("fail", "pass"):
            self.rule("V-220518", [SNOOP[0], {**SNOOP[1], "if_none": if_none}], SNOOP_FIX)
            text, left_out, _ = self.scripts(self.run_of(device("SW1", PORTS.replace("UPLINK", "TO"))),
                                             {"USER_VLANS": "10"})
            self.assertEqual(text, "", if_none)
            self.assertIn("port with the role uplink", left_out[0]["reason"])

    def test_rule_changed_since_the_run(self):
        self.rule("V-220518", [{"text": "logging host"}], {"low": "logging host 192.0.2.4"})
        run = self.run_of(device("SW1", PORTS))
        store.modify_rule("R-220518", lambda r: r.update(version=2))
        text, left_out, _ = self.scripts(run)
        self.assertEqual(text, "")
        self.assertIn("Re-run now", left_out[0]["reason"])

    def test_header_gives_the_age_of_the_output_and_file_names_are_safe(self):
        self.rule("V-220518", [{"text": "logging host"}], {"low": "logging host 192.0.2.4"})
        run = self.run_of(device("SW1/A:B", PORTS))
        run["devices"][0]["imported"] = "2026-01-02T03:04:05"
        folder, written, _ = harden.generate_from_run(run, "G", store.load_rules())
        self.assertEqual(written[0][0].name, "SW1_A_B_LOW_IMPACT.txt")
        self.assertRegex(written[0][0].read_text("utf-8"), r"from 2026-01-02 03:04 \(\d+ days old")

    def test_baseline_leaves_per_port_fixes_out(self):
        self.rule("V-220518", SNOOP, SNOOP_FIX)
        _, written, left_out = harden.generate_baseline(self.groups["groups"][0], store.load_rules(), self.index,
                                                        values={"USER_VLANS": "10"})
        self.assertEqual(written, [])
        self.assertIn("per port", left_out[0]["reason"])


if __name__ == "__main__":
    unittest.main()
