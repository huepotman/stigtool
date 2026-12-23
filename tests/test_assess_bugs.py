"""The Assessment page: combinations of typed text, undo, runs brought over twice, short screens and old runs."""
import copy
import unittest
from unittest import mock

import test_gui as base
from make_checklists import write_ckl
from test_gui import NDM, NDM_CONTROLS, RTR, RTR_CONTROLS, assess, gui, output, store

ALL_FAIL = "hostname {h}\nend"
FIXED = "hostname {h}\nntp server 192.0.2.10\nbanner login x\nip cef\nend"


class Combined(base.GuiCase):
    def setUp(self):
        super().setUp()
        self.x, self.y = (assess.key_of(NDM, c["vuln"]) for c in NDM_CONTROLS[:2])
        self.z = assess.key_of(RTR, RTR_CONTROLS[0]["vuln"])

    def begin(self, hosts=("LAB-1", "LAB-2"), config=ALL_FAIL):
        self.start()
        self.tab = self.app.assess
        self.feed(output(hosts, config))

    def two_groups(self):
        store.save_group({"id": "NET", "description": "", "patterns": ["NET-*"], "stigs": [NDM, RTR], "rule_choices": {}})
        self.begin(("LAB-1", "NET-1"))

    def c(self, key, gid="LAB"):
        return self.app.run["results"][gid]["controls"][key]

    def pick(self, *keys):
        self.tab.res_tree.selection_set(keys)
        self.app.update()

    def type(self, text):
        gui.text_set(self.tab.comment, text)

    def typed(self):
        return gui.text_get(self.tab.comment).strip()

    def apply(self, text=None):
        self.tab.last_saved = -9
        if text is not None:
            self.type(text)
        self.tab.apply()
        self.app.update()

    def show(self, group=None, filter=None):
        if group:
            self.tab.group_var.set(group)
        if filter:
            self.tab.filter_var.set(filter)
        self.tab.show_results()
        self.app.update()

    # -- comments brought over
    def test_a_comment_nobody_confirmed_keeps_its_result_when_brought_over(self):
        self.begin()
        self.pick(self.y)
        self.apply("Fix planned for March")
        self.feed_choice("Add to", output(["LAB-1", "LAB-2"], FIXED), "retry.txt")
        self.assertEqual(self.tab.res_tree.set(self.y, "dec"), "Was Open")
        self.feed_choice("Start a new run and bring", output(["LAB-1", "LAB-2"], FIXED), "next.txt")
        self.assertEqual(assess.comment_misfit(self.c(self.y)), "open")
        self.assertIn("where the result was Open", " ".join(assess.review_reasons(self.c(self.y))))

    def test_a_device_nobody_confirmed_is_new_when_brought_over(self):
        self.begin(("LAB-1",))
        self.pick(self.y)
        self.apply("Only LAB-1, ticket 12")
        self.feed_choice("Add to", output(["LAB-2"], ALL_FAIL), "more.txt")
        self.assertTrue(self.c(self.y)["recheck"])
        self.feed_choice("Start a new run and bring", output(["LAB-1", "LAB-2"], ALL_FAIL), "next.txt")
        self.assertIn("New: LAB-2", " ".join(assess.review_reasons(self.c(self.y))))

    def feed_choice(self, choice, text, name):
        self.choose(choice)
        self.feed(text, name)

    def test_the_earlier_result_picked_again_fits_its_comment(self):
        self.begin()
        self.pick(self.y)
        self.apply("Fix planned for March")
        self.feed_choice("Start a new run and bring", output(["LAB-1", "LAB-2"], FIXED), "next.txt")
        self.pick(self.y)
        self.said.clear()
        self.tab.final_var.set("Open")
        self.apply()
        self.assertNotIn("Does the comment still fit?", [s[1] for s in self.said])
        self.assertEqual(self.c(self.y)["final"], "open")

    def test_a_run_of_an_older_version_notices_a_new_failure(self):
        self.begin(("LAB-1",))
        self.pick(self.y)
        self.apply("Only LAB-1, ticket 12")
        store.decisions_path(self.app.run["id"]).unlink()
        for f in ("decided", "token", "recheck"):
            self.c(self.y).pop(f, None)
        self.feed_choice("Add to", output(["LAB-2"], ALL_FAIL), "more.txt")
        self.assertTrue(assess.needs_decision(self.c(self.y)))
        self.feed_choice("Add to", output(["LAB-1", "LAB-2"], FIXED), "more.txt")
        self.assertEqual(assess.comment_misfit(self.c(self.y)), "open")

    def test_a_decision_made_during_a_rerun_does_not_bring_the_old_result(self):
        self.begin()
        self.feed_choice("Add to", output(["LAB-1", "LAB-2"], ALL_FAIL), "a.txt")
        run = self.app.run
        old = copy.deepcopy(self.c(self.y))
        evaluate = assess.evaluate_run

        def slow(*a, **k):
            evaluate(*a, **k)
            store.save_decisions(run["id"], "LAB", {self.y: assess.decision(old, "open", "By a teammate")}, {self.y: None})
        with mock.patch.object(assess, "evaluate_run", slow):
            self.feed(output(["LAB-1", "LAB-2"], FIXED), "b.txt")
        c = self.c(self.y)
        self.assertEqual((c["recommended"], c["final"], c["recheck"]), ("not_a_finding", "not_a_finding", True))
        self.assertEqual(assess.comment_misfit(c), "open")

    def test_undo_does_not_bring_a_teammates_result_of_an_older_check(self):
        self.begin(config=FIXED)
        self.show(filter="Everything")
        self.pick(self.y)
        self.type("My own words")
        run = self.app.run
        store.save_decisions(run["id"], "LAB", {self.y: assess.decision(self.c(self.y), "not_a_finding", "Fine")}, {self.y: None})
        self.feed_choice("Add to", output(["LAB-1", "LAB-2"], ALL_FAIL), "worse.txt")
        self.pick(self.y)
        self.apply()  # ("Replace their decision with yours?" - Yes)
        self.assertEqual(self.c(self.y)["reviewer_comment"], "My own words")
        self.tab.undo()
        self.app.update()
        c = self.c(self.y)
        self.assertEqual((c["reviewer_comment"], c["final"], c["recheck"]), ("Fine", "open", True))

    # -- typed text
    def test_undo_from_another_group_keeps_what_was_typed_for_several(self):
        self.two_groups()
        self.pick(self.z)
        self.apply("Router text")
        self.pick(self.x, self.y)
        self.type("Typed for two")
        self.show("NET")
        self.tab.undo()
        self.app.update()
        self.assertEqual(self.tab.unapplied_count() and [v[1] for v in self.tab.several.values()], ["Typed for two"])

    def test_text_for_two_is_there_for_the_one_that_is_left(self):
        self.begin()
        self.pick(self.x, self.y)
        self.type("Typed for two")
        self.pick(self.y)
        self.apply("Only this one")
        self.pick(self.x)
        self.assertEqual(self.typed(), "Typed for two")
        self.apply()
        self.assertEqual(self.c(self.x)["reviewer_comment"], "Typed for two")
        self.assertEqual(self.tab.unapplied_count(), 0)

    def test_text_for_one_and_for_two_are_both_kept(self):
        self.begin()
        self.pick(self.x)
        self.type("For this one")
        self.pick(self.x, self.y)
        self.type("Typed for two")
        self.pick(self.y)
        self.apply("Only this one")
        self.pick(self.x)
        self.assertEqual(self.typed(), "For this one\nTyped for two")

    def test_a_larger_selection_keeps_its_own_text(self):
        self.begin()
        self.pick(self.x, self.y, self.z)
        self.type("For three")
        self.pick(self.x)
        self.pick(self.x, self.y)
        self.type("For two")
        self.pick(self.x, self.y, self.z)
        self.assertEqual(self.typed(), "For three")
        self.pick(self.x, self.y)
        self.assertEqual(self.typed(), "For two")

    def test_a_picked_result_is_not_dropped_by_an_apply_to_several(self):
        self.begin()
        self.pick(self.x)
        self.tab.final_var.set("Not Applicable")
        self.pick(self.x, self.y)
        self.said.clear()
        self.answers["Several results at once"] = False
        self.apply("Same text for both")
        self.assertIn("Several results at once", [s[1] for s in self.said])
        self.assertEqual(self.c(self.x)["reviewer_comment"], "")

    def test_text_typed_for_others_too_is_asked_about(self):
        self.begin()
        self.pick(self.x, self.y)
        self.type("Typed for two")
        self.pick(self.y)
        self.pick(self.y, self.z)
        self.said.clear()
        self.answers["Several results at once"] = False
        self.apply("Another text")
        self.assertIn("Several results at once", [s[1] for s in self.said])

    def test_typing_goes_on_after_a_run_that_can_not_be_opened(self):
        self.begin()
        self.pick(self.x)
        self.type("Half a sentence")
        self.choose("2")
        with mock.patch.object(store, "load_run", side_effect=store.StoreError("gone")):
            self.tab.open_run()
        self.app.update()
        self.pick(self.y)
        self.pick(self.x)
        self.assertEqual(self.typed(), "Half a sentence")

    def test_typing_goes_on_after_an_undo_that_failed(self):
        self.begin()
        self.pick(self.y)
        self.apply("First")
        self.pick(self.x)
        with mock.patch.object(store, "save_decisions", side_effect=store.StoreError("share away")):
            try:
                self.tab.undo()
            except store.StoreError:
                pass
        self.app.update()
        self.type("Typed after it")
        self.pick(self.z)
        self.pick(self.x)
        self.assertEqual(self.typed(), "Typed after it")

    def test_the_number_of_results_not_applied(self):
        self.begin()
        self.pick(self.x, self.y)
        self.type("Typed for two")
        self.assertEqual(self.tab.unapplied_count(), 2)

    # -- what the screen says
    def test_find_a_device_whose_name_starts_like_another(self):
        self.start()
        self.tab = self.app.assess
        self.feed(output(["LAB-1"], FIXED) + output(["LAB-10"], ALL_FAIL))
        self.tab.results_of("LAB-1")
        self.app.update()
        self.assertEqual(self.tab.res_tree.get_children(), ())
        self.tab.results_of("LAB-10")
        self.assertEqual(len(self.tab.res_tree.get_children()), 3)

    def test_confirming_after_writing_asks_to_write_again(self):
        self.begin()
        for k in (self.x, self.y, self.z):
            self.pick(k)
            self.apply("Planned, ticket 5")
        self.feed_choice("Start a new run and bring", output(["LAB-1", "LAB-2"], ALL_FAIL), "next.txt")
        self.tab.reviewer.set("Test Reviewer")
        with mock.patch.object(gui, "open_folder"):
            self.tab.write(False)
        self.assertTrue(self.tab.is_written())
        for k in (self.x, self.y, self.z):
            self.pick(k)
            self.apply()
        self.assertFalse(self.tab.is_written())
        self.assertIn("write it again", self.tab.written_label.cget("text"))

    def test_a_missing_checklist_is_not_called_written(self):
        self.begin(config=FIXED)  # (one of the two STIGs has no blank file in this format)
        self.tab.reviewer.set("Test Reviewer")
        with mock.patch.object(gui, "open_folder"):
            self.tab.write(False)
        self.show(filter="Needs your decision")
        self.assertIn("NOT written", self.tab.written_label.cget("text"))
        self.assertNotIn("The checklist is written", self.tab.res_tree.hint.cget("text"))

    def test_out_of_date_results_are_not_sent_to_the_write_button(self):
        self.begin(config=FIXED)
        store.modify_rule(self.ids[1], lambda r: r.update(version=2))
        self.app.reload()
        self.app.update()
        self.assertTrue(self.tab.stale_bar.winfo_manager())
        self.assertNotIn("Next: step 4", self.tab.res_tree.hint.cget("text"))
        self.assertNotIn("Accent", str(self.tab.write_btn.cget("style")))

    def test_the_devices_come_into_view_when_none_has_a_group(self):
        self.begin()
        self.assertTrue(self.tab.short)
        self.assertNotIn(str(self.tab.dev_pane), self.tab.run_paned.panes())
        self.choose("Start a new run")
        self.feed(output(["OTHER-1", "OTHER-2"]), "other.txt")
        self.assertIn("In the list above", self.tab.res_tree.hint.cget("text"))
        self.assertIn(str(self.tab.dev_pane), self.tab.run_paned.panes())
        self.choose("LAB")
        self.tab.dev_tree.selection_set("OTHER-1", "OTHER-2")
        self.tab.change_group()
        self.app.update()
        self.assertNotIn(str(self.tab.dev_pane), self.tab.run_paned.panes())

    def test_all_groups_written_names_the_one_that_is_not_finished(self):
        store.import_template(write_ckl(self.folder / "ndm.ckl", NDM, "Cisco IOS XE Switch NDM", NDM_CONTROLS))
        self.two_groups()
        self.tab.reviewer.set("Test Reviewer")
        real = assess.write_package

        def write(run, gid, *a):
            folder, ok, msgs = real(run, gid, *a)
            if gid == "LAB":  # as if every check of it had an answer
                folder = folder.rename(folder.with_name(folder.name.replace("_REVIEW_REQUIRED", "")))
            return folder, ok, msgs
        with mock.patch.object(assess, "write_package", write), mock.patch.object(gui, "open_folder"):
            self.tab.write(True)
        self.show("LAB")
        self.assertEqual(self.tab.where[self.app.run["id"], "LAB"][2], "good")
        self.show("NET")
        self.assertIn("not finished", self.tab.written_label.cget("text"))


if __name__ == "__main__":
    unittest.main()
