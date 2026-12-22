"""Found while playing a week of reviewing: comments of last quarter, the keyboard, Find."""
import time
import unittest
from unittest import mock

import test_gui as base
from test_gui import NDM, NDM_CONTROLS, assess, gui, output


class Daily(base.GuiCase):
    def setUp(self):
        super().setUp()
        self.start()
        self.tab, self.key = self.app.assess, assess.key_of(NDM, NDM_CONTROLS[1]["vuln"])
        self.feed(output(["LAB-1", "LAB-2"]))

    def c(self):
        return self.app.run["results"]["LAB"]["controls"][self.key]

    def apply(self, comment=None):
        self.tab.last_saved = -9
        if comment is not None:
            gui.text_set(self.tab.comment, comment)
        self.tab.apply()
        self.app.update()

    def decide_open_then_fix(self):
        self.tab.res_tree.selection_set(self.key)
        self.app.update()
        self.apply("Fix planned for March")
        self.choose("Start a new run and bring")
        self.feed(output(["LAB-1", "LAB-2"], "hostname {h}\nntp server 192.0.2.10\nbanner login x\nend"), "next.txt")

    def test_a_comment_for_another_result_is_not_confirmed_in_passing(self):
        self.decide_open_then_fix()
        self.assertEqual(self.c()["final"], "not_a_finding")
        self.assertEqual(self.tab.res_tree.set(self.key, "dec"), "Was Open")
        self.tab.res_tree.selection_set(self.key)
        self.app.update()
        self.assertIn("finds Not a Finding now", gui.text_get(self.tab.detail))
        self.answers["Does the comment still fit?"] = False
        self.apply()
        self.assertTrue(self.c()["recheck"])
        self.tab.reevaluate()
        self.assertEqual(self.tab.res_tree.set(self.key, "dec"), "Was Open")
        self.apply("Fixed in December")  # another comment: no question
        self.assertFalse(self.c()["recheck"])

    def test_a_held_ctrl_enter_decides_one_result(self):
        with mock.patch.object(self.tab, "apply", wraps=self.tab.apply) as apply:
            self.tab.last_saved = time.monotonic()
            for _ in range(12):
                time.sleep(.06)
                self.tab.comment.event_generate("<Control-Return>")
                self.app.update()
            apply.assert_not_called()
        self.assertIn("NOT applied", self.tab.unapplied.cget("text"))

    def test_ctrl_enter_does_not_press_the_write_button(self):
        self.said.clear()
        self.tab.reviewer.set("Test Reviewer")
        self.tab.write_btn.focus_set()
        self.app.update()
        self.tab.write_btn.event_generate("<Control-Return>")
        self.app.update()
        self.assertEqual(self.said, [])

    def test_find_lists_the_results_of_a_device(self):
        self.tab.results_of("LAB-2")
        self.app.update()
        self.assertEqual(len(self.tab.res_tree.get_children()), 2)
        self.tab.res_search.set("no such thing")
        self.tab.show_results()
        self.assertEqual(self.tab.res_tree.get_children(), ())
        self.assertFalse(self.tab.next_btn.winfo_manager())

    def test_shift_and_arrows_select(self):
        self.tab.res_tree.focus_set()
        self.app.update()
        self.tab.res_tree.event_generate("<Shift-Down>")
        self.assertEqual(len(self.tab.res_tree.selection()), 2)
        self.tab.res_tree.event_generate("<Shift-Up>")
        self.assertEqual(len(self.tab.res_tree.selection()), 1)


if __name__ == "__main__":
    unittest.main()
