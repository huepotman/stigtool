"""Two people on one data folder, and what is saved compared with what is on the screen, on the set-up pages."""
import copy
import json
import unittest
from tkinter import filedialog
from unittest import mock

import test_gui as base
import gui
import store

NDM, RTR = base.NDM, base.RTR
GOOD, BAD_ = "ntp server 192.0.2.1", "hostname X"


def tests():
    return [{"name": n, "expected": e, "outputs": {"show running-config": t}}
            for n, e, t in (("good", "not_a_finding", GOOD), ("bad", "open", BAD_))]


class Team(base.GuiCase):
    def setUp(self):
        super().setUp()
        self.rid = self.ids[0]
        store.modify_rule(self.rid, lambda r: r.update(tests=tests()))
        self.start()
        self.app.go_to(self.app.queue)
        self.app.update()

    def editor(self, rid=None, on_saved=None):
        rule = store.load_json(store.rule_path(rid or self.rid), None)
        self.app.reload()
        ed = gui.RuleEditor.open(self.app, rule["stig_id"], self.app.index[rule["stig_id"]]["controls"][rule["vuln_id"]],
                                 rule, on_saved or self.app.queue.after_save)
        self.app.update()
        self.addCleanup(lambda: ed.winfo_exists() and ed.close())
        return ed

    def disk(self, rid=None):
        return store.load_json(store.rule_path(rid or self.rid), None)

    # -- rules
    def test_mark_reviewed_does_not_hide_a_teammates_change(self):
        store.modify_rule(self.rid, lambda r: r.update(check_hash="older"))
        ed = self.editor()
        store.modify_rule(self.rid, lambda r: r.update(notes="THEIRS"))
        ed._mark_reviewed()
        self.assertEqual(self.disk()["notes"], "THEIRS")
        ed.name_var.set("mine")
        self.choose("Cancel")
        ed.save()
        self.assertEqual(self.disk()["notes"], "THEIRS")

    def test_mark_reviewed_then_save_is_no_conflict_with_oneself(self):
        store.modify_rule(self.rid, lambda r: r.update(check_hash="older"))
        ed = self.editor()
        ed.name_var.set("mine")
        ed._mark_reviewed()
        self.assertTrue(ed.changed())
        self.patch(gui, "ask_choice", lambda *a, **k: self.fail("asked"))
        ed.save()
        self.assertEqual(self.disk()["name"], "mine")
        self.assertEqual(len(self.disk()["review_log"]), 1)

    def test_a_draft_a_teammate_activated_is_not_deleted(self):
        store.modify_rule(self.rid, lambda r: r.update(state="draft"))
        self.app.reload()
        tab = self.app.queue
        self.patch(tab, "selected_rule", lambda: self.app.rule_by_id(self.rid))
        store.modify_rule(self.rid, lambda r: r.update(state="active", history=[{"x": 1}]))
        tab.delete_rule()
        self.assertTrue(store.rule_path(self.rid).exists())

    def test_only_what_was_tried_is_activated(self):
        store.modify_rule(self.rid, lambda r: r.update(state="draft"))
        self.app.reload()
        win = gui.TryRulesWindow(self.app)
        self.addCleanup(win.destroy)
        self.patch(win, "selected_rules", lambda: [self.app.rule_by_id(self.rid)])
        store.modify_rule(self.rid, lambda r: r["pass_logic"]["conditions"][0].update(text="typo in progress"))
        win.activate()
        self.assertEqual(self.disk()["state"], "draft")

    def test_share_twice_keeps_not_manual_any_more(self):
        c = self.app.index[RTR]["controls"]
        first, second = list(c)[:2]
        store.set_manual(f"{RTR}|{first}", True)
        ed = self.editor()

        def tick(*vulns):
            def act(d):
                for v in vulns:
                    d.ticked ^= {(RTR, v)}
                d.share()
            self.on_dialog = act
            ed.share()
        tick(first)
        tick(second)
        ed.save()
        self.assertEqual(len(self.disk()["links"]), 2)
        self.assertNotIn(f"{RTR}|{first}", store.load_settings()["manual_controls"])

    def test_sharing_keeps_a_check_of_a_stig_not_imported_here(self):
        gone = {"stig_id": "Other_STIG", "vuln_id": "V-1", "check_hash": "h"}
        store.modify_rule(self.rid, lambda r: r.update(links=[gone]))
        ed = self.editor()
        v = next(iter(self.app.index[RTR]["controls"]))

        def act(d):
            d.ticked.add((RTR, v))
            d.share()
        self.on_dialog = act
        ed.share()
        ed.save()
        self.assertIn(gone, self.disk()["links"])
        self.assertEqual(len(self.disk()["links"]), 2)

    def test_the_bottom_line_follows_a_no_to_activate(self):
        store.modify_rule(self.rid, lambda r: r.update(state="draft", tests=[]))
        ed = self.editor()
        ed.state_var.set("active")
        ed.show_readiness()
        self.answers["Cannot activate yet"] = False
        ed.save()
        self.assertEqual(ed.state_var.get(), "draft")
        self.assertNotIn("Active", ed.ready_label.cget("text"))

    def test_a_group_keeps_its_choice_until_the_version_is_active(self):
        key = f"{NDM}|{self.disk()['vuln_id']}"
        store.modify_group("LAB", lambda g: g.update(rule_choices={key: self.rid}))
        dup = {**self.disk(), "id": "R-DUP", "groups": ["LAB"], "is_default": False, "state": "draft"}
        store.save_rule(dup, check=False)
        ed = self.editor("R-DUP")
        ed.name_var.set("x")
        ed.save()
        self.assertEqual(store.load_groups()["groups"][0]["rule_choices"], {key: self.rid})
        ed = self.editor("R-DUP")
        ed.activate()
        self.assertEqual(self.disk("R-DUP")["state"], "active")
        self.assertEqual(store.load_groups()["groups"][0]["rule_choices"], {})

    def test_a_renamed_command_goes_along_with_a_quick_save(self):
        ed = self.editor()
        ed.cmds_before = ed.commands()
        gui.text_set(ed.cmd_text, "show running-config all")
        ed.commands_changed()
        ed.save()
        r = self.disk()
        self.assertEqual((r["state"], r["pass_logic"]["conditions"][0]["command"]), ("active", "show running-config all"))

    def test_a_rule_can_be_looked_at_without_write_access(self):
        self.patch(store, "acquire_lock", mock.Mock(side_effect=PermissionError(13, "denied")))
        ed = self.editor()
        self.assertTrue(ed.readonly)
        ed.save()
        self.assertEqual(self.said[-1][1], "Read-only")

    def test_an_example_brings_its_own_order(self):
        example = next(e for _, e in gui.CONDITION_EXAMPLES if e["check"] == "exact")

        def act(d):
            d.same_order.set(True)
            d.use_example(example)
            d.ok()
            self.assertEqual(d.result["order"], "any")
        self.on_dialog = act
        gui.ConditionDialog(self.app, ["show running-config"], None)

    def test_the_share_button_works_after_a_search(self):
        ed = self.editor()

        def act(d):
            d.only.set(False)
            row = d.tree.get_children()[0]
            d.tree.selection_set(row)
            d.update()
            d.search.set(row.split("|")[1])
            d.update()
            d.tick_btn.invoke()
            self.assertEqual(len(d.ticked), 1)
            d.search.set("no such check")
            d.ticked.clear()
            d.refresh()
            self.assertTrue(d.tick_btn.instate(["disabled"]))
        self.on_dialog = act
        ed.share()

    # -- groups and team settings
    def test_a_device_a_teammate_moved_stays_there(self):
        store.save_group({"id": "B", "description": "", "patterns": [], "stigs": [NDM], "rule_choices": {}})
        store.add_known_devices({"X1": ""})
        store.set_override("X1", "LAB")
        self.app.reload()

        def act(d):
            d.preview.selection_set("X1")
            d.remove_by_hand()
            store.set_override("X1", "B")
            d.save()
        self.on_dialog = act
        gui.GroupDialog(self.app, self.app.groups_db["groups"][1])
        self.assertEqual(store.load_settings()["device_overrides"], {"X1": "B"})

    def test_a_port_role_a_teammate_added_stays(self):
        def act(d):
            store.update_settings(lambda s: s["port_roles"].update(camera="CAMERA", trusted="TRUSTED, SAFE"))
            d.vars["uplink"].set("UPLINK, TRUNK")
            d.save()
        self.on_dialog = act
        gui.PortRolesDialog(self.app)
        roles = store.load_settings()["port_roles"]
        self.assertEqual((roles.get("camera"), roles["trusted"], roles["uplink"]), ("CAMERA", "TRUSTED, SAFE", "UPLINK, TRUNK"))

    def test_a_placement_a_teammate_changed_stays(self):
        def act(d):
            store.update_settings(lambda s: s["text_placement"].update(open="comments"))
            d.vars["not_reviewed"].set(gui.assess.FIELD_LABELS["finding_details"])
            d.save()
        self.on_dialog = act
        gui.PlacementDialog(self.app)
        p = store.load_settings()["text_placement"]
        self.assertEqual((p["open"], p["not_reviewed"]), ("comments", "finding_details"))

    def test_a_site_value_a_teammate_set_is_asked_about(self):
        store.set_site_value("NTP_1", "192.0.2.1")
        d = gui.SiteValuesDialog(self.app, pick="NTP_1")
        self.addCleanup(d.destroy)
        self.app.update()
        gui.text_set(d.text, "192.0.2.3")
        store.set_site_value("NTP_1", "192.0.2.2")
        self.answers["Changed by someone else"] = False
        d.save()
        self.assertEqual(store.load_settings()["site_values"]["NTP_1"], "192.0.2.2")

    def test_a_new_site_value_does_not_empty_a_teammates(self):
        d = gui.SiteValuesDialog(self.app)
        self.addCleanup(d.destroy)
        store.set_site_value("SYSLOG", "192.0.2.9")
        self.patch(gui, "ask_text", lambda *a: "syslog")
        d.new()
        self.assertEqual(store.load_settings()["site_values"]["SYSLOG"], "192.0.2.9")

    def test_typed_site_value_is_asked_about_on_closing_the_tool(self):
        d = gui.SiteValuesDialog(self.app, pick="DOD_BANNER")
        self.app.update()
        gui.text_set(d.text, "typed")
        self.answers = {"Close the tool?": False}
        self.assertFalse(self.app.quit_app())

    # -- import
    def test_a_rule_with_a_bad_link_on_disk_stops_nobody(self):
        store.save_rule({**self.disk(), "id": "R-BAD", "links": [{"stig_id": RTR}]}, check=False)
        self.app.load_data()
        self.app.refresh_all()
        self.assertIn("R-BAD.json", self.app.status.cget("text"))
        self.assertIsNotNone(self.app.rule_by_id(self.rid))

    def test_the_shipped_rules_can_be_imported(self):
        path = base.ROOT / "rules" / "stigtool_rules.json"
        self.assertGreater(store.import_rules(path)["added"], 100)

    def test_odd_rules_in_a_file_do_not_break_the_tool(self):
        good = {k: v for k, v in self.disk().items() if k not in ("id", "_rev")}
        cond = good["pass_logic"]["conditions"][0]
        odd = {"links": [[{"stig_id": RTR}], "x", [None], {"a": 1}], "tests": [None, "x", [None], [{}], [{"name": "a", "outputs": []}], [{"name": 1, "expected": "zz", "outputs": {"a": None}}]],
               "commands": [None, "show x", [None], [1]], "name": [None, 5], "groups": ["LAB", [None], None, {}],
               "pass_logic": [None, [], {}, {"conditions": None}, {"conditions": [None]}, {"conditions": [{}]},
                              {"mode": "x", "conditions": [{**cond, "check": "zz"}]}, {"conditions": [{**cond, "scope": "zz"}]},
                              {"conditions": [{**cond, "text": None}]}, {"conditions": [{**cond, "how": "zz"}]},
                              {"conditions": [{**cond, "op": "zz", "check": "number"}]}, {"conditions": [{**cond, "only": 3}]},
                              {"conditions": [{**cond, "exclude": None}]}],
               "na_logic": [None, [], {}, {"conditions": None}], "state": [None, "Active", "zz"], "outcome_text": ["x", {"open": None}, []],
               "notes": [None, 3], "fix": ["x", {"low": None}, []], "fix_review": ["x", 3], "history": [None, 3], "review_log": [3],
               "stig_id": [5], "vuln_id": [5], "version": ["x", None], "is_default": ["x"]}
        bad = []
        n = 0
        for as_drafts in (False, True):
            for field, values in odd.items():
                for value in values:
                    n += 1
                    rid = f"R-ODD{n}"
                    path = self.folder / "in.json"
                    path.write_text(json.dumps({"format": store.RULES_EXPORT_FORMAT, "rules": [
                        {**copy.deepcopy(good), "id": rid, "groups": [], "stig_id": NDM, field: value}]}))
                    what = f"{field}={value!r} drafts={as_drafts}"
                    self.choose("Import them" if as_drafts else "Keep them")
                    step = "import"
                    try:
                        with mock.patch.object(filedialog, "askopenfilename", lambda **k: str(path)):
                            self.app.queue.import_rules()
                        step = "pages"
                        self.app.load_data()
                        self.app.refresh_all()
                        self.app.queue.tree.selection_set(f"{NDM}|{good['vuln_id']}")
                        self.app.update()
                        step = "export"
                        store.export_rules(self.folder / "o.json")
                        if store.rule_path(rid).exists():
                            step = "editor"
                            r = self.disk(rid)
                            c = self.app.index[NDM]["controls"][good["vuln_id"]]
                            gui.RuleEditor.open(self.app, NDM, c, r, lambda: None).close()
                    except Exception as e:
                        bad.append(f"{what}: {step}: {type(e).__name__} {e}; saved={store.rule_path(rid).exists()}")
                    for e in list(self.app.open_editors):
                        e.close()
                    if self.errors:
                        bad.append(f"{what}: callback {self.errors[0].splitlines()[-1]}")
                        self.errors.clear()
                    if store.rule_path(rid).exists():
                        store.rule_path(rid).unlink()
        self.assertEqual(bad, [], "\n" + "\n".join(bad))


if __name__ == "__main__":
    unittest.main()
