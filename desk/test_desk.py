"""Tests for rootgate-desk. They use no display: only the pure logic is exercised."""
import importlib.machinery
import importlib.util
import json
import os
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def load_desk():
    path = os.path.join(HERE, "rootgate-desk")
    loader = importlib.machinery.SourceFileLoader("rootgate_desk", path)
    spec = importlib.util.spec_from_loader("rootgate_desk", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


desk = load_desk()


def prompt(tier, always="", argv=("dnf", "install", "ripgrep")):
    return {"type": "prompt", "id": 42, "tier": tier, "argv": list(argv),
            "cwd": "/home/owner/Documents/projects/myproject", "asker": "myproject / claude",
            "always_pattern": always}


class ModelTests(unittest.TestCase):
    def test_model_tier2_has_always(self):
        m = desk.build_model(prompt(2, "dnf install <pkg>..."))
        self.assertEqual(m["tier_label"], "Ask")
        self.assertIn("always", m["buttons"])
        self.assertEqual(m["always_text"], "Allow always adds: dnf install <pkg>...")
        self.assertIsNone(m["warning"])
        self.assertEqual(m["buttons"], ["once", "always", "deny"])

    def test_model_tier3_no_always_and_warning(self):
        m = desk.build_model(prompt(3, "", argv=("rm", "-rf", "/tmp/x")))
        self.assertEqual(m["buttons"], ["once", "always", "deny"])
        self.assertFalse(m["always_enabled"])
        self.assertIsNone(m["always_text"])
        self.assertTrue(m["warning"].startswith("⚠"))
        self.assertIn("Always asks", m["tier_label"])

    def test_model_tier2_without_pattern_has_insensitive_always(self):
        # no pattern: the Allow always button is there but insensitive, with the reason shown
        m = desk.build_model(prompt(2, ""))
        self.assertIn("always", m["buttons"])
        self.assertFalse(m["always_enabled"])
        self.assertIsNone(m["always_text"])
        self.assertTrue(m["always_reason"])

    def test_model_shows_command_cwd_and_asker(self):
        m = desk.build_model(prompt(2, "dnf install <pkg>..."))
        self.assertEqual(m["command"], "dnf install ripgrep")
        self.assertEqual(m["cwd"], "/home/owner/Documents/projects/myproject")
        self.assertEqual(m["asker"], "myproject / claude")
        self.assertEqual(m["id"], 42)

    def test_quote_argv(self):
        self.assertEqual(desk.shell_quote(["echo", "a b"]), "echo 'a b'")
        self.assertEqual(desk.shell_quote(["ls"]), "ls")
        self.assertEqual(desk.shell_quote(["echo", "it's"]), "echo 'it'\"'\"'s'")


class HonestDisplayTests(unittest.TestCase):
    def test_visible_escapes_rlo(self):
        out = desk.visible("a\u202eb")
        self.assertNotIn("\u202e", out)
        self.assertIn("\\u202e", out)

    def test_zero_width_space_escaped(self):
        out = desk.visible("a\u200bb")
        self.assertNotIn("\u200b", out)
        self.assertIn("\\u200b", out)

    def test_newline_and_control_escaped(self):
        out = desk.visible("ls\nrm -rf /\x07")
        self.assertNotIn("\n", out)
        self.assertNotIn("\x07", out)

    def test_plain_text_unchanged(self):
        self.assertEqual(desk.visible("dnf install ripgrep"), "dnf install ripgrep")

    def test_backslash_escaped_so_escapes_are_unambiguous(self):
        self.assertEqual(desk.visible("a\\u202eb"), "a\\\\u202eb")

    def test_model_escapes_every_field(self):
        m = desk.build_model({"type": "prompt", "id": 1, "tier": 2,
                              "argv": ["echo", "x\u202e"], "cwd": "/tmp/\u200b",
                              "asker": "a\nb", "always_pattern": "echo x\u202e"})
        for field in (m["command"], m["cwd"], m["asker"], m["always_text"]):
            self.assertNotIn("\u202e", field)
            self.assertNotIn("\u200b", field)
            self.assertNotIn("\n", field)

    def test_long_arg_truncated_with_marker(self):
        m = desk.build_model(prompt(2, "", argv=("echo", "a" * 10000)))
        self.assertTrue(m["truncated"])
        self.assertLessEqual(len(m["command"]), 2100)
        self.assertIn("TRUNCATED", m["truncated_marker"])
        self.assertIn("deny unless sure", m["truncated_marker"])

    def test_short_command_not_truncated(self):
        m = desk.build_model(prompt(2, "dnf install <pkg>..."))
        self.assertFalse(m["truncated"])
        self.assertIsNone(m["truncated_marker"])

    def test_one_line_per_argument_when_an_argument_is_long(self):
        m = desk.build_model(prompt(2, "", argv=("echo", "b" * 100)))
        self.assertEqual(len(m["command_lines"]), 2)
        self.assertEqual(m["command_lines"][0], "echo")

    def test_one_line_when_short(self):
        m = desk.build_model(prompt(2, "", argv=("echo", "hi")))
        self.assertEqual(m["command_lines"], ["echo hi"])


class StdinDisplayTests(unittest.TestCase):
    def test_model_shows_stdin_payload(self):
        m = desk.build_model({"type": "prompt", "id": 1, "tier": 3, "argv": ["cat"], "cwd": "/tmp",
                              "asker": "x", "always_pattern": "", "stdin_present": True,
                              "stdin_size": 3, "stdin_sha256": "abc123", "stdin_text": "rm\u202e"})
        self.assertIn("3 bytes", m["stdin_header"])
        self.assertIn("abc123", m["stdin_header"])
        self.assertIn("\\u202e", m["stdin_view"])
        self.assertNotIn("\u202e", m["stdin_view"])

    def test_no_stdin_no_stdin_text(self):
        self.assertIsNone(desk.build_model(prompt(2, "dnf install <pkg>..."))["stdin_view"])

    def test_full_stdin_is_shown_with_real_newlines(self):
        m = desk.build_model({"type": "prompt", "id": 1, "tier": 3, "argv": ["cat"], "cwd": "/tmp",
                              "asker": "x", "always_pattern": "", "stdin_present": True,
                              "stdin_size": 11, "stdin_sha256": "ab", "stdin_text": "line1\nline2"})
        self.assertIn("line1\nline2", m["stdin_view"])
        self.assertIsNone(m["stdin_not_shown"])

    def test_hidden_chars_in_stdin_escaped(self):
        m = desk.build_model({"type": "prompt", "id": 1, "tier": 3, "argv": ["cat"], "cwd": "/tmp",
                              "asker": "x", "always_pattern": "", "stdin_present": True,
                              "stdin_size": 5, "stdin_sha256": "ab", "stdin_text": "a\u202eb"})
        self.assertNotIn("\u202e", m["stdin_view"])
        self.assertIn("\\u202e", m["stdin_view"])

    def test_stdin_over_display_cap_says_not_fully_shown(self):
        text = "a" * 70000
        m = desk.build_model({"type": "prompt", "id": 1, "tier": 3, "argv": ["cat"], "cwd": "/tmp",
                              "asker": "x", "always_pattern": "", "stdin_present": True,
                              "stdin_size": 70000, "stdin_sha256": "ab", "stdin_text": text})
        self.assertEqual(m["stdin_not_shown"], "STDIN NOT FULLY SHOWN: 65536 of 70000 bytes")

    def test_missing_stdin_text_says_not_fully_shown(self):
        m = desk.build_model({"type": "prompt", "id": 1, "tier": 3, "argv": ["cat"], "cwd": "/tmp",
                              "asker": "x", "always_pattern": "", "stdin_present": True,
                              "stdin_size": 9, "stdin_sha256": "ab"})
        self.assertEqual(m["stdin_not_shown"], "STDIN NOT FULLY SHOWN: 0 of 9 bytes")


class TruncatedDisplayTests(unittest.TestCase):
    def test_truncated_offers_only_deny(self):
        m = desk.build_model(prompt(2, "dnf install <pkg>...", argv=("echo", "a" * 10000)))
        self.assertTrue(m["truncated"])
        self.assertEqual(m["buttons"], ["deny"])
        self.assertIsNone(m["always_text"])

    def test_not_truncated_keeps_buttons(self):
        m = desk.build_model(prompt(2, "dnf install <pkg>..."))
        self.assertIn("always", m["buttons"])

class ScriptDisplayTests(unittest.TestCase):
    def test_script_text_shown_with_newlines_and_hash(self):
        m = desk.build_model({"type": "prompt", "id": 1, "tier": 3, "argv": ["sh", "/tmp/s.sh"],
                              "cwd": "/tmp", "asker": "x", "always_pattern": "",
                              "scripts": [{"path": "/tmp/s.sh", "size": 11, "sha256": "abc",
                                           "text": "echo one\necho two"}]})
        self.assertEqual(len(m["scripts"]), 1)
        sc = m["scripts"][0]
        self.assertIn("abc", sc["header"])
        self.assertIn("/tmp/s.sh", sc["header"])
        self.assertIn("echo one\necho two", sc["view"])

    def test_script_hidden_chars_escaped(self):
        m = desk.build_model({"type": "prompt", "id": 1, "tier": 3, "argv": ["sh", "/tmp/s.sh"],
                              "cwd": "/tmp", "asker": "x", "always_pattern": "",
                              "scripts": [{"path": "/tmp/s.sh", "size": 5, "sha256": "ab",
                                           "text": "a\u202eb"}]})
        view = m["scripts"][0]["view"]
        self.assertNotIn("\u202e", view)
        self.assertIn("\\u202e", view)

    def test_no_scripts_no_list(self):
        self.assertEqual(desk.build_model(prompt(2, "dnf install <pkg>..."))["scripts"], [])


class LockTests(unittest.TestCase):
    def test_locked_detects_i3lock(self):
        self.assertTrue(desk.is_locked(["bash", "i3lock", "x"]))
        self.assertTrue(desk.is_locked(["xsecurelock"]))
        self.assertTrue(desk.is_locked(["xscreensaver-lock"]))

    def test_unlocked_without_lock_process(self):
        self.assertFalse(desk.is_locked(["bash", "claude", "i3"]))
        self.assertFalse(desk.is_locked([]))


class FramingTests(unittest.TestCase):
    def test_encode_is_one_json_line(self):
        b = desk.encode({"type": "presence", "idle_s": 12, "locked": False})
        self.assertTrue(b.endswith(b"\n"))
        self.assertEqual(b.count(b"\n"), 1)
        self.assertEqual(json.loads(b), {"type": "presence", "idle_s": 12, "locked": False})

    def test_split_lines_keeps_partial_tail(self):
        buf = b'{"type":"prompt","id":1}\n{"type":"wit'
        msgs, rest = desk.split_lines(buf)
        self.assertEqual(msgs, [{"type": "prompt", "id": 1}])
        self.assertEqual(rest, b'{"type":"wit')

    def test_presence_message(self):
        self.assertEqual(desk.presence_msg(7, True), {"type": "presence", "idle_s": 7, "locked": True})


if __name__ == "__main__":
    unittest.main()


class AlwaysButtonTests(unittest.TestCase):
    def test_enabled_with_pattern(self):
        m = desk.build_model(prompt(2, "dnf install <pkg>..."))
        self.assertTrue(m["always_enabled"])
        self.assertIsNone(m["always_reason"])

    def test_reason_from_daemon_is_shown(self):
        msg = prompt(2, "")
        msg["always_refused_reason"] = "repolist is not a known dnf subcommand"
        m = desk.build_model(msg)
        self.assertFalse(m["always_enabled"])
        self.assertEqual(m["always_reason"], "repolist is not a known dnf subcommand")

    def test_tier3_reason(self):
        m = desk.build_model(prompt(3, "", argv=("rm", "-rf", "/tmp/x")))
        self.assertFalse(m["always_enabled"])
        self.assertEqual(m["always_reason"], "this kind of command always asks")


class ClickGuardTests(unittest.TestCase):
    def test_clicks_ignored_for_one_second(self):
        self.assertFalse(desk.guard_open(10.0, 10.5))
        self.assertFalse(desk.guard_open(10.0, 10.99))

    def test_clicks_accepted_after_one_second(self):
        self.assertTrue(desk.guard_open(10.0, 11.0))
        self.assertTrue(desk.guard_open(10.0, 12.5))


class RestackGuardTests(unittest.TestCase):
    """A window that moves under the pointer must not take a click meant for what was there before."""

    def test_moved_windows_are_the_ones_whose_corner_changed(self):
        self.assertEqual(desk.moved_ids({1: (0, 0), 2: (5, 5)}, {1: (0, 0), 2: (5, 9)}), [2])

    def test_a_new_window_counts_as_moved(self):
        self.assertEqual(desk.moved_ids({}, {7: (3, 4)}), [7])

    def test_unchanged_layout_moves_nothing(self):
        self.assertEqual(desk.moved_ids({1: (0, 0)}, {1: (0, 0)}), [])

    def test_moved_window_guard_is_rearmed(self):
        guards = {1: desk.ClickGuard(10.0), 2: desk.ClickGuard(10.0)}
        desk.rearm_moved(guards, [1], 20.0)
        self.assertFalse(guards[1].open(20.5))
        self.assertTrue(guards[1].open(21.0))
        # a window that did not move keeps its original guard
        self.assertTrue(guards[2].open(20.5))

    def test_click_guard_checks_the_current_timestamp(self):
        g = desk.ClickGuard(10.0)
        self.assertTrue(g.open(11.0))
        g.rearm(20.0)
        self.assertFalse(g.open(20.5))
        self.assertTrue(g.open(21.0))

    def test_pointer_inside_a_rect(self):
        self.assertTrue(desk.pointer_in_rects((50, 50), [(0, 0, 100, 100)]))
        self.assertTrue(desk.pointer_in_rects((0, 0), [(0, 0, 100, 100)]))

    def test_pointer_outside_or_unknown(self):
        self.assertFalse(desk.pointer_in_rects((100, 50), [(0, 0, 100, 100)]))  # right edge is outside
        self.assertFalse(desk.pointer_in_rects((50, 50), []))
        self.assertFalse(desk.pointer_in_rects(None, [(0, 0, 100, 100)]))

    def test_restack_waits_while_pointer_is_inside_a_moving_window(self):
        self.assertTrue(desk.should_defer_restack(True, 0.0))
        self.assertTrue(desk.should_defer_restack(True, 0.5))

    def test_restack_does_not_wait_once_pointer_leaves_or_time_is_up(self):
        self.assertFalse(desk.should_defer_restack(False, 0.1))
        self.assertFalse(desk.should_defer_restack(True, desk.RESTACK_DEFER_S))


class FakeFrameWindow:
    """Stands in for Gtk.Window: client size, position and an optional GdkWindow with frame extents."""
    def __init__(self, client, pos=(0, 0), frame=None):
        self.client, self.pos, self.frame = client, pos, frame

    def get_size(self):
        return self.client

    def get_position(self):
        return self.pos

    def get_window(self):
        return None if self.frame is None else self._gdk()

    def _gdk(self):
        frame = self.frame

        class Gdk:
            def get_frame_extents(self):
                return type("R", (), dict(zip(("x", "y", "width", "height"), frame)))
        return Gdk()


class FrameSizeTests(unittest.TestCase):
    def test_frame_extents_bigger_than_client_are_used(self):
        win = FakeFrameWindow((480, 200), pos=(1400, 900), frame=(1400, 880, 480, 230))
        self.assertEqual(desk.frame_size(win), (480, 230))
        self.assertEqual(desk.frame_rect(win), (1400, 880, 480, 230))

    def test_without_gdkwindow_client_size_is_used(self):
        win = FakeFrameWindow((480, 200), pos=(1400, 900))
        self.assertEqual(desk.frame_size(win), (480, 200))
        self.assertEqual(desk.frame_rect(win), (1400, 900, 480, 200))

    def test_extents_smaller_than_client_fall_back(self):
        win = FakeFrameWindow((480, 200), pos=(1400, 900), frame=(0, 0, 10, 10))
        self.assertEqual(desk.frame_size(win), (480, 200))


class I3WorkareaTests(unittest.TestCase):
    MON = (0, 0, 2560, 1440)

    def ws(self, rect, visible=True):
        return {"visible": visible, "rect": dict(zip(("x", "y", "width", "height"), rect))}

    def test_visible_workspace_on_monitor_gives_its_rect(self):
        wss = [self.ws((0, 0, 2560, 1418))]
        self.assertEqual(desk.i3_workarea(wss, self.MON), (0, 0, 2560, 1418))

    def test_invisible_workspace_is_ignored(self):
        wss = [self.ws((0, 0, 2560, 1418), visible=False), self.ws((0, 0, 2560, 1400))]
        self.assertEqual(desk.i3_workarea(wss, self.MON), (0, 0, 2560, 1400))

    def test_workspace_on_another_monitor_is_ignored(self):
        wss = [self.ws((2560, 0, 1280, 1024))]
        self.assertIsNone(desk.i3_workarea(wss, self.MON))

    def test_empty_list_gives_none(self):
        self.assertIsNone(desk.i3_workarea([], self.MON))


class PlacementTests(unittest.TestCase):
    """Bottom-right stacking on the primary monitor's workarea; positions are top-left points, since
    i3 ignores south-east gravity. Windows are 480 px wide unless a test says otherwise."""
    WA = (0, 0, 1920, 1080)
    # x of a 480 px wide window: 1920 - 16 margin - 480
    X = 1424

    def test_single_window_bottom_right_with_margin(self):
        # top-left y = 1080 - 16 - 100
        self.assertEqual(desk.stack_positions(self.WA, [(480, 100)]), [(self.X, 964)])

    def test_newest_at_bottom_older_above_with_gap(self):
        # sizes oldest first: the last one is the newest and sits at the bottom
        self.assertEqual(desk.stack_positions(self.WA, [(480, 100), (480, 50)]),
                         [(self.X, 906), (self.X, 1014)])

    def test_three_stack(self):
        # newest (30 tall) at y 1034; 50 tall sits 8 px above it at 976; 100 tall at 868
        self.assertEqual(desk.stack_positions(self.WA, [(480, 100), (480, 50), (480, 30)]),
                         [(self.X, 868), (self.X, 976), (self.X, 1034)])

    def test_different_widths_stay_right_aligned(self):
        # each window's right edge sits 16 px from the workarea edge, whatever its width
        self.assertEqual(desk.stack_positions(self.WA, [(300, 100), (480, 50)]),
                         [(1604, 906), (self.X, 1014)])

    def test_restack_after_one_closes(self):
        self.assertEqual(desk.stack_positions(self.WA, [(480, 50)]), [(self.X, 1014)])

    def test_workarea_offset_keeps_above_i3bar(self):
        # i3bar takes 30 px at the bottom: the workarea ends above it
        self.assertEqual(desk.stack_positions((0, 0, 1920, 1050), [(480, 100)]), [(self.X, 934)])

    def test_secondary_monitor_offset(self):
        # workarea (1920, 0, 1280, 1024): right edge 3184 - 480 = 2704; bottom 1024 - 16 - 100 = 908
        self.assertEqual(desk.stack_positions((1920, 0, 1280, 1024), [(480, 100)]), [(2704, 908)])

    def test_empty(self):
        self.assertEqual(desk.stack_positions(self.WA, []), [])

    def test_stack_never_goes_above_workarea_top(self):
        # three 500 px windows in 1080 px: the unclamped oldest would sit at y -456
        points = desk.stack_positions(self.WA, [(480, 500)] * 3)
        self.assertEqual(len(points), 3)
        for x, y in points:
            self.assertGreaterEqual(y, self.WA[1])
        # the newest keeps its bottom-right place
        self.assertEqual(points[2], (self.X, 1080 - 16 - 500))

    def test_clamp_respects_workarea_offset(self):
        wa = (1920, 30, 1280, 1000)
        points = desk.stack_positions(wa, [(480, 500)] * 3)
        for x, y in points:
            self.assertGreaterEqual(y, 30)

    def test_every_window_fits_inside_workarea(self):
        workareas = [self.WA, (0, 0, 1920, 1050), (1920, 0, 1280, 1024)]
        stacks = [[(480, 100)], [(480, 100), (300, 50), (480, 30)], [(640, 400)] * 2]
        for wa in workareas:
            wx, wy, ww, wh = wa
            for sizes in stacks:
                points = desk.stack_positions(wa, sizes)
                self.assertEqual(len(points), len(sizes))
                for (x, y), (w, h) in zip(points, sizes):
                    self.assertGreaterEqual(x, wx)
                    self.assertGreaterEqual(y, wy)
                    self.assertLessEqual(x + w, wx + ww)
                    self.assertLessEqual(y + h, wy + wh)


class WorkareaCacheTests(unittest.TestCase):
    """primary_workarea caches the i3 answer for WORKAREA_CACHE_S; GTK and subprocess are faked."""

    def setUp(self):
        desk._workarea_cache = None
        self.runs = 0
        self.i3_out = b'[{"visible": true, "rect": {"x": 0, "y": 0, "width": 2560, "height": 1418}}]'

        def fake_run(*args, **kwargs):
            self.runs += 1
            return types.SimpleNamespace(stdout=self.i3_out)

        gi = mock.MagicMock()
        geom = types.SimpleNamespace(x=0, y=0, width=2560, height=1440)
        gi.repository.Gdk.Display.get_default.return_value.get_primary_monitor.return_value.get_geometry.return_value = geom
        gi.repository.Gdk.Display.get_default.return_value.get_primary_monitor.return_value.get_workarea.return_value = \
            types.SimpleNamespace(x=0, y=0, width=2560, height=1400)
        patches = [
            mock.patch.dict(sys.modules, {"gi": gi, "gi.repository": gi.repository}),
            mock.patch.object(desk.subprocess, "run", side_effect=fake_run),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(setattr, desk, "_workarea_cache", None)

    def test_two_calls_within_one_second_run_i3_once(self):
        self.assertEqual(desk.primary_workarea(), (0, 0, 2560, 1418))
        self.assertEqual(desk.primary_workarea(), (0, 0, 2560, 1418))
        self.assertEqual(self.runs, 1)

    def test_cache_expires_after_one_second(self):
        desk.primary_workarea()
        stamp, rect = desk._workarea_cache
        desk._workarea_cache = (stamp - desk.WORKAREA_CACHE_S - 0.01, rect)
        desk.primary_workarea()
        self.assertEqual(self.runs, 2)

    def test_non_dict_json_falls_back_to_gdk_workarea(self):
        self.i3_out = b"[1, 2]"
        self.assertEqual(desk.primary_workarea(), (0, 0, 2560, 1400))
        self.assertEqual(self.runs, 1)


class UserPathsDisplayTests(unittest.TestCase):
    """Paths a session can change are listed under a red warning, escaped like everything else."""
    WARNING = ("\u26a0 paths in folders the session controls: it could redirect these while the command "
               "runs \u2014 this is root on anything")

    def test_user_paths_listed_with_red_warning(self):
        msg = prompt(2, "", argv=("cp", "-r", "tree", "out"))
        msg["user_paths"] = ["/home/x/tree", "/home/x/out"]
        m = desk.build_model(msg)
        self.assertEqual(m["user_paths"], ["/home/x/tree", "/home/x/out"])
        self.assertEqual(m["user_paths_warning"], self.WARNING)

    def test_no_user_paths_no_warning(self):
        m = desk.build_model(prompt(2, "", argv=("echo", "hi")))
        self.assertEqual(m["user_paths"], [])
        self.assertIsNone(m["user_paths_warning"])

    def test_user_paths_escaped(self):
        msg = prompt(2, "", argv=("cp", "a", "b"))
        msg["user_paths"] = ["/home/x/a\u202eb"]
        m = desk.build_model(msg)
        self.assertNotIn("\u202e", m["user_paths"][0])
        self.assertIn("\\u202e", m["user_paths"][0])


class HiddenMarkTests(unittest.TestCase):
    def test_combining_and_enclosing_marks_escaped(self):
        for ch in ("\u0301", "\u20dd"):
            out = desk.visible("e" + ch)
            self.assertNotIn(ch, out)
            self.assertIn("\\u%04x" % ord(ch), out)

    def test_tier3_warning_label_is_escaped(self):
        m = desk.build_model(prompt(3, "", argv=("rm\u202e", "x")))
        self.assertNotIn("\u202e", m["warning"])
        self.assertIn("\\u202e", m["warning"])


class TitleTests(unittest.TestCase):
    def test_title_starts_with_rootgate(self):
        self.assertTrue(desk.window_title({"id": 7}).startswith("rootgate"))
