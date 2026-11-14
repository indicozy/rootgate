"""Tests for rootgate-desk. They use no display: only the pure logic is exercised."""
import importlib.machinery
import importlib.util
import json
import os
import unittest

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
            "cwd": "/home/user/Documents/projects/myproject", "asker": "myproject / claude",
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
        self.assertEqual(m["cwd"], "/home/user/Documents/projects/myproject")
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


class PlacementTests(unittest.TestCase):
    """Bottom-right stacking on the primary monitor's workarea; positions are SE-gravity corners."""
    WA = (0, 0, 1920, 1080)

    def test_single_window_bottom_right_with_margin(self):
        self.assertEqual(desk.stack_positions(self.WA, [100]), [(1904, 1064)])

    def test_newest_at_bottom_older_above_with_gap(self):
        # heights oldest first: the last one is the newest and sits at the bottom
        self.assertEqual(desk.stack_positions(self.WA, [100, 50]), [(1904, 1006), (1904, 1064)])

    def test_three_stack(self):
        # newest (30) at 1064; 50 sits 30 + gap above it at 1026; 100 at 968
        self.assertEqual(desk.stack_positions(self.WA, [100, 50, 30]),
                         [(1904, 968), (1904, 1026), (1904, 1064)])

    def test_restack_after_one_closes(self):
        self.assertEqual(desk.stack_positions(self.WA, [50]), [(1904, 1064)])

    def test_workarea_offset_keeps_above_i3bar(self):
        # i3bar takes 30 px at the bottom: the workarea ends above it
        self.assertEqual(desk.stack_positions((0, 0, 1920, 1050), [100]), [(1904, 1034)])

    def test_secondary_monitor_offset(self):
        self.assertEqual(desk.stack_positions((1920, 0, 1280, 1024), [100]), [(3184, 1008)])

    def test_empty(self):
        self.assertEqual(desk.stack_positions(self.WA, []), [])


class TitleTests(unittest.TestCase):
    def test_title_starts_with_rootgate(self):
        self.assertTrue(desk.window_title({"id": 7}).startswith("rootgate"))
