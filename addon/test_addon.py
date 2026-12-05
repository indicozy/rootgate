"""Tests for the rootgate stolik add-on: rendering, buttons, token handling, and one end-to-end run.

Run: cd /home/owner/Documents/projects/rootgate && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s addon
"""
import contextlib
import io
import json
import os
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

import main
import render

ADDON_DIR = os.path.dirname(os.path.abspath(__file__))


def prompt(tier, always="", argv=("dnf", "install", "ripgrep"), rid=42, **extra):
    msg = {
        "type": "prompt", "id": rid, "tier": tier, "argv": list(argv),
        "cwd": "/home/owner/Documents/projects/myproject", "asker": "myproject / claude",
        "always_pattern": always, "always_refused_reason": "", "stdin_present": False,
        "scripts": [], "user_paths": [],
    }
    msg.update(extra)
    return msg


class Recorder:
    """Stands in for the stolik host and for rootgated. Answers acks through `ack_with`."""

    def __init__(self, ack_with=None):
        self.chats = []
        self.approver = []
        self.relay = None         # set by relay_with()
        self.ack_with = ack_with  # callable(relay, msg) run inside send_approver; None means no ack
        self.refuse_with = None   # when set, send_chat reports this error back, as stolik does for a refused send

    def send_chat(self, text, rows, on_refused=None):
        self.chats.append((text, rows))
        if self.refuse_with is not None and on_refused is not None:
            on_refused(self.refuse_with)

    def send_approver(self, msg):
        self.approver.append(msg)
        if self.ack_with is not None:
            self.ack_with(self.relay, msg)
        return True


def ack_ok(relay, msg):
    relay.on_ack({"type": "ack", "id": msg["id"], "ok": True, "error": None})


def relay_with(recorder):
    recorder.relay = main.Relay(recorder.send_chat, recorder.send_approver)
    return recorder.relay


def button_data(rows):
    return [[b["data"] for b in row] for row in rows]


class RenderTests(unittest.TestCase):
    def test_plain_command_and_fields(self):
        text, answers = render.render_prompt(prompt(2, "dnf install <pkg>..."))
        self.assertEqual(text.split("\n")[0], "Ask")
        self.assertIn("rootgate request 42", text)
        self.assertIn("command: dnf install ripgrep", text)
        self.assertIn("cwd: /home/owner/Documents/projects/myproject", text)
        self.assertIn("asker: myproject / claude", text)
        self.assertIn("Allow always adds: dnf install <pkg>...", text)
        self.assertEqual(answers, ["once", "always", "deny"])

    def test_tier2_without_pattern_says_always_not_offered(self):
        text, answers = render.render_prompt(prompt(2, ""))
        self.assertIn("Allow always: not offered", text)
        self.assertEqual(answers, ["once", "deny"])

    def test_tier3_warns_and_never_offers_always(self):
        text, answers = render.render_prompt(prompt(3, "", argv=("/usr/bin/rm", "-rf", "/tmp/x")))
        self.assertEqual(text.split("\n")[0], "⚠ Always asks")
        self.assertIn("⚠ rm can do lasting damage", text)
        self.assertEqual(answers, ["once", "deny"])

    def test_secret_like_text_is_deny_only_with_the_line(self):
        cases = {
            "private key header without END": ("tee", "/x", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA"),
            "sk- key": ("curl", "-H", "sk-" + "a" * 24),
            "ghp_ token": ("echo", "ghp_" + "a1" * 18),
            "JWT": ("echo", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
            "AWS access key": ("echo", "AKIA" + "ABCDEFGHIJKLMNOP"),
            "slack token": ("echo", "xoxb-" + "1" * 12),
            "telegram bot token": ("echo", "123456789:" + "A" * 35),
        }
        for name, argv in cases.items():
            with self.subTest(name):
                text, answers = render.render_prompt(prompt(2, "dnf install <pkg>...", argv=argv))
                self.assertEqual(answers, ["deny"])
                self.assertIn(render.SECRET_LINE, text)
                self.assertTrue(render.secret_like(text))

    def test_normal_command_is_not_secret_like(self):
        text, answers = render.render_prompt(prompt(2, "dnf install <pkg>...", argv=("echo", "sk-short")))
        self.assertFalse(render.secret_like(text))
        self.assertNotIn(render.SECRET_LINE, text)
        self.assertEqual(answers, ["once", "always", "deny"])

    def test_escapes_hidden_characters_and_backslash(self):
        self.assertEqual(render.visible("a‮b"), "a\\u202eb")
        self.assertEqual(render.visible("a​b"), "a\\u200bb")
        self.assertEqual(render.visible("a\\u202eb"), "a\\\\u202eb")
        self.assertEqual(render.visible("dnf install ripgrep"), "dnf install ripgrep")
        out = render.visible("ls\nrm -rf /\x07")
        self.assertNotIn("\n", out)
        self.assertNotIn("\x07", out)

    def test_visible_text_keeps_line_breaks(self):
        self.assertEqual(render.visible_text("a\nb\x07"), "a\nb\\u0007")

    def test_every_field_is_escaped(self):
        msg = prompt(2, "echo x‮", argv=("echo", "x‮"), cwd="/tmp/​", asker="a\nb")
        text, _ = render.render_prompt(msg)
        self.assertNotIn("‮", text)
        self.assertNotIn("​", text)
        self.assertNotIn("a\nb", text)

    def test_shell_quote_matches_desk(self):
        self.assertEqual(render.shell_quote(["echo", "a b"]), "echo 'a b'")
        self.assertEqual(render.shell_quote(["ls"]), "ls")
        self.assertEqual(render.shell_quote(["echo", "it's"]), "echo 'it'\"'\"'s'")

    def test_long_argument_puts_one_argument_per_line(self):
        view = render.prompt_view(prompt(2, "", argv=("echo", "b" * 100)))
        self.assertEqual(len(view["command_lines"]), 2)
        self.assertEqual(view["command_lines"][0], "echo")

    def test_short_command_is_one_line(self):
        view = render.prompt_view(prompt(2, "", argv=("echo", "hi")))
        self.assertEqual(view["command_lines"], ["echo hi"])

    def test_truncated_command_says_so_and_offers_deny_only(self):
        # 2500 characters: over the 2000 the desk shows, so the approver cannot see all of it
        text, answers = render.render_prompt(prompt(2, "", argv=("echo", "a" * 2500)))
        self.assertLessEqual(len(text), render.MESSAGE_MAX)
        self.assertIn("TRUNCATED — deny unless sure", text)
        self.assertEqual(answers, ["deny"])

    def test_stdin_is_shown_with_newlines(self):
        text, _ = render.render_prompt(prompt(2, "", stdin_present=True, stdin_size=6,
                                              stdin_sha256="abc", stdin_text="a\nb​"))
        self.assertIn("stdin: 6 bytes, sha256 abc", text)
        self.assertIn("a\nb\\u200b", text)
        self.assertNotIn("STDIN NOT FULLY SHOWN", text)

    def test_stdin_larger_than_shown_is_flagged(self):
        text, _ = render.render_prompt(prompt(2, "", stdin_present=True, stdin_size=10,
                                              stdin_sha256="abc", stdin_text="abc"))
        self.assertIn("STDIN NOT FULLY SHOWN: 3 of 10 bytes", text)

    def test_user_paths_warned_and_escaped(self):
        text, _ = render.render_prompt(prompt(2, "", user_paths=["/home/u/‮"]))
        self.assertIn("paths in folders the session controls", text)
        self.assertIn("/home/u/\\u202e", text)

    def test_scripts_listed(self):
        text, _ = render.render_prompt(prompt(2, "", scripts=[{"path": "/x/run.sh", "size": 5,
                                                                 "sha256": "ff", "text": "a\nb"}]))
        self.assertIn("script /x/run.sh: 5 bytes, sha256 ff", text)
        self.assertIn("a\nb", text)

    def test_too_long_text_is_cut_and_denies_only(self):
        text, answers = render.render_prompt(prompt(2, "", stdin_present=True, stdin_size=4000,
                                                    stdin_sha256="abc", stdin_text="x" * 4000))
        self.assertLessEqual(len(text), render.MESSAGE_MAX)
        self.assertIn(render.TOO_LONG, text)
        self.assertIn("[shown ", text)
        self.assertEqual(answers, ["deny"])


class ButtonSetTests(unittest.TestCase):
    def send_rows(self, msg):
        rec = Recorder(ack_with=ack_ok)
        relay = relay_with(rec)
        relay.on_prompt(msg)
        (text, rows), = rec.chats
        return rows

    def labels(self, rows):
        return [[b["text"] for b in row] for row in rows]

    def test_tier2_with_pattern_has_once_always_deny(self):
        rows = self.send_rows(prompt(2, "dnf install <pkg>..."))
        self.assertEqual(self.labels(rows), [["Allow once", "Allow always", "Deny"]])

    def test_tier2_without_pattern_has_once_and_deny(self):
        rows = self.send_rows(prompt(2, ""))
        self.assertEqual(self.labels(rows), [["Allow once", "Deny"]])

    def test_tier3_has_once_and_deny(self):
        rows = self.send_rows(prompt(3, "", argv=("rm", "-rf", "/tmp/x")))
        self.assertEqual(self.labels(rows), [["Allow once", "Deny"]])

    def test_secret_like_has_deny_only(self):
        rows = self.send_rows(prompt(2, "dnf install <pkg>...", argv=("echo", "ghp_" + "a1" * 18)))
        self.assertEqual(self.labels(rows), [["Deny"]])

    def test_too_long_has_deny_only(self):
        rows = self.send_rows(prompt(2, "", stdin_present=True, stdin_size=4000,
                                     stdin_sha256="abc", stdin_text="x" * 4000))
        self.assertEqual(self.labels(rows), [["Deny"]])

    def test_button_data_is_token_and_answer_never_the_request_id(self):
        rec = Recorder(ack_with=ack_ok)
        relay_with(rec).on_prompt(prompt(2, "dnf install <pkg>...", rid=424242))
        rows = rec.chats[0][1]
        for row in rows:
            for b in row:
                parts = b["data"].split(":")
                self.assertEqual(len(parts), 3)
                self.assertEqual(parts[0], "rg")
                self.assertNotIn("424242", b["data"])
        self.assertEqual([b["data"].split(":")[2] for b in rows[0]], ["once", "always", "deny"])

    def test_each_prompt_gets_its_own_token(self):
        rec = Recorder(ack_with=ack_ok)
        relay = relay_with(rec)
        relay.on_prompt(prompt(2, "", rid=1))
        relay.on_prompt(prompt(2, "", rid=2))
        t1 = rec.chats[0][1][0][0]["data"].split(":")[1]
        t2 = rec.chats[1][1][0][0]["data"].split(":")[1]
        self.assertNotEqual(t1, t2)

    def test_duplicate_prompt_is_ignored(self):
        rec = Recorder(ack_with=ack_ok)
        relay = relay_with(rec)
        relay.on_prompt(prompt(2, "", rid=5))
        relay.on_prompt(prompt(2, "", rid=5))
        self.assertEqual(len(rec.chats), 1)


class RelayTests(unittest.TestCase):
    def shown(self, rec, rid=42, **kw):
        relay = relay_with(rec)
        relay.on_prompt(prompt(2, "dnf install <pkg>...", rid=rid, **kw))
        return relay, rec.chats[-1][1]

    def test_tap_sends_answer_and_toasts(self):
        rec = Recorder(ack_with=ack_ok)
        relay, rows = self.shown(rec)
        toast = relay.on_callback({"data": rows[0][0]["data"]})
        self.assertEqual(toast, "Sent: once")
        self.assertEqual(rec.approver, [{"type": "answer", "id": 42, "answer": "once"}])

    def test_always_tap_sends_always(self):
        rec = Recorder(ack_with=ack_ok)
        relay, rows = self.shown(rec)
        self.assertEqual(relay.on_callback({"data": rows[0][1]["data"]}), "Sent: always")
        self.assertEqual(rec.approver[-1]["answer"], "always")

    def test_unknown_token_is_no_longer_open(self):
        rec = Recorder(ack_with=ack_ok)
        relay, _ = self.shown(rec)
        self.assertEqual(relay.on_callback({"data": "rg:nosuchtoken:once"}),
                         "This request is no longer open")
        self.assertEqual(rec.approver, [])

    def test_malformed_data_is_no_longer_open(self):
        rec = Recorder(ack_with=ack_ok)
        relay, _ = self.shown(rec)
        for data in ("", "rg", "x:y:z", "rg:a:b:c"):
            self.assertEqual(relay.on_callback({"data": data}), "This request is no longer open")
        self.assertEqual(rec.approver, [])

    def test_answer_not_offered_is_refused_without_sending(self):
        rec = Recorder(ack_with=ack_ok)
        relay = relay_with(rec)
        relay.on_prompt(prompt(2, "", rid=42))  # no pattern: offers once and deny only
        rows = rec.chats[-1][1]
        # a forged 'always' must not reach rootgated
        token = rows[0][0]["data"].split(":")[1]
        self.assertEqual(relay.on_callback({"data": "rg:%s:always" % token}),
                         "This option is not offered for this request")
        self.assertEqual(rec.approver, [])

    def test_ack_refused_toasts_the_error(self):
        rec = Recorder(ack_with=lambda relay, msg: relay.on_ack(
            {"type": "ack", "id": msg["id"], "ok": False, "error": "no such request"}))
        relay, rows = self.shown(rec)
        self.assertEqual(relay.on_callback({"data": rows[0][0]["data"]}), "Not sent: no such request")

    def test_no_ack_in_time_toasts_and_keeps_token(self):
        rec = Recorder(ack_with=None)
        relay, rows = self.shown(rec)
        old = main.ACK_WAIT_S
        main.ACK_WAIT_S = 0.05
        try:
            toast = relay.on_callback({"data": rows[0][0]["data"]})
        finally:
            main.ACK_WAIT_S = old
        self.assertEqual(toast, "No reply from rootgate yet")

    def test_not_connected_toasts_without_waiting(self):
        rec = Recorder(ack_with=None)
        rec.send_approver = lambda msg: False
        relay = main.Relay(rec.send_chat, rec.send_approver)
        relay.on_prompt(prompt(2, "", rid=7))
        token = rec.chats[0][1][0][0]["data"].split(":")[1]
        self.assertEqual(relay.on_callback({"data": "rg:%s:once" % token}),
                         "Not sent: rootgate is not connected")

    def test_withdraw_posts_follow_up_and_drops_token(self):
        rec = Recorder(ack_with=ack_ok)
        relay, rows = self.shown(rec)
        relay.on_withdraw({"type": "withdraw", "id": 42, "outcome": "answered-elsewhere"})
        self.assertEqual(rec.chats[-1], ("rootgate request 42: answered-elsewhere", None))
        self.assertEqual(relay.on_callback({"data": rows[0][0]["data"]}), "This request is no longer open")
        self.assertEqual(relay._tokens, {})
        self.assertEqual(relay._by_req, {})

    def test_withdraw_before_ack_still_toasts_success(self):
        # rootgated's order: the answerer's withdraw is sent first, then the ack of the tap
        def daemon_order(relay, msg):
            relay.on_withdraw({"type": "withdraw", "id": msg["id"], "outcome": "answered-elsewhere"})
            relay.on_ack({"type": "ack", "id": msg["id"], "ok": True, "error": None})
        rec = Recorder(ack_with=daemon_order)
        relay, rows = self.shown(rec)
        self.assertEqual(relay.on_callback({"data": rows[0][1]["data"]}), "Sent: always")

    def test_ack_before_withdraw_still_toasts_success(self):
        def other_order(relay, msg):
            relay.on_ack({"type": "ack", "id": msg["id"], "ok": True, "error": None})
            relay.on_withdraw({"type": "withdraw", "id": msg["id"], "outcome": "answered-elsewhere"})
        rec = Recorder(ack_with=other_order)
        relay, rows = self.shown(rec)
        self.assertEqual(relay.on_callback({"data": rows[0][1]["data"]}), "Sent: always")

    def test_refused_send_drops_the_token(self):
        rec = Recorder(ack_with=ack_ok)
        rec.refuse_with = "no room"
        relay = relay_with(rec)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            relay.on_prompt(prompt(2, "", rid=43))
        rows = rec.chats[-1][1]
        self.assertEqual(relay.on_callback({"data": rows[0][0]["data"]}), "This request is no longer open")
        self.assertEqual(rec.approver, [])
        self.assertEqual(relay._tokens, {})
        self.assertEqual(relay._by_req, {})
        self.assertIn("prompt 43 not shown: no room", err.getvalue())

    def test_withdraw_of_unknown_request_posts_nothing(self):
        rec = Recorder()
        relay_with(rec).on_withdraw({"type": "withdraw", "id": 99, "outcome": "timeout"})
        self.assertEqual(rec.chats, [])

    def test_disconnect_drops_tokens_and_fails_waiting_taps(self):
        rec = Recorder(ack_with=None)
        relay, rows = self.shown(rec)
        relay.on_disconnect()
        self.assertEqual(relay.on_callback({"data": rows[0][0]["data"]}), "This request is no longer open")
        # a tap in flight when the connection drops gets the connection error, not a hang
        def drop_connection(msg):
            relay2.on_disconnect()  # the connection goes away after the answer was written
            return True

        rec2 = Recorder()
        rec2.send_approver = drop_connection
        relay2 = main.Relay(rec2.send_chat, rec2.send_approver)
        relay2.on_prompt(prompt(2, "", rid=8))
        token = rec2.chats[0][1][0][0]["data"].split(":")[1]
        self.assertEqual(relay2.on_callback({"data": "rg:%s:once" % token}),
                         "Not sent: rootgate connection lost")


class HostTests(unittest.TestCase):
    def test_error_reply_to_a_send_calls_back_and_success_does_not(self):
        out = io.StringIO()
        host = main.Host(out)
        refused, accepted = [], []
        host.send_chat("one", None, on_refused=refused.append)
        host.send_chat("two", None, on_refused=accepted.append)
        first, second = [json.loads(x)["id"] for x in out.getvalue().splitlines()]
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            host.serve(None, [json.dumps({"id": first, "error": "no room"}) + "\n",
                              json.dumps({"id": second, "result": {"messageIds": [1]}}) + "\n"])
        self.assertEqual(refused, ["no room"])
        self.assertEqual(accepted, [])
        self.assertIn("host refused a request: no room", err.getvalue())

    def test_send_line_shape(self):
        import io
        out = io.StringIO()
        host = main.Host(out)
        host.send_chat("hello", [[{"text": "Deny", "data": "rg:t:deny"}]])
        host.send_chat("plain", None)
        lines = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual(lines[0], {"id": 1, "op": "send",
                                    "payload": {"text": "hello", "rows": [[{"text": "Deny", "data": "rg:t:deny"}]]}})
        self.assertEqual(lines[1], {"id": 2, "op": "send", "payload": {"text": "plain"}})


class ApproverLinkTests(unittest.TestCase):
    def test_backoff_doubles_to_thirty_seconds(self):
        delays = []

        class Stop(Exception):
            pass

        def fake_sleep(d):
            delays.append(d)
            if len(delays) == 7:
                raise Stop

        real_sleep = main.time.sleep
        main.time.sleep = fake_sleep
        try:
            link = main.ApproverLink("/nonexistent/approver.sock")
            link.relay = main.Relay(lambda t, r: None, lambda m: False)
            link.connect_once = lambda: False
            with self.assertRaises(Stop):
                link.run()
        finally:
            main.time.sleep = real_sleep
        self.assertEqual(delays, [1, 2, 4, 8, 16, 30, 30])


class EndToEndTests(unittest.TestCase):
    """The add-on as stolik runs it: a child process, NDJSON on its stdin and stdout, and a fake rootgated."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addr = os.path.join(self.tmp.name, "approver.sock")
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.addr)
        self.server.listen(1)
        self.server.settimeout(10)
        self.proc = None

    def tearDown(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        if getattr(self, "conn", None) is not None:
            self.conn.close()
        self.server.close()
        self.tmp.cleanup()

    def start(self):
        self.err_path = os.path.join(self.tmp.name, "stderr.log")
        env = dict(os.environ, ROOTGATE_APPROVER_SOCKET=self.addr, PYTHONDONTWRITEBYTECODE="1")
        self.errf = open(self.err_path, "w")
        self.proc = subprocess.Popen([sys.executable, os.path.join(ADDON_DIR, "main.py")],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errf,
                                     env=env, cwd=ADDON_DIR)
        self.out = queue.Queue()
        self.bad_stdout = []

        def reader():
            for raw in self.proc.stdout:
                try:
                    msg = json.loads(raw)
                    if not isinstance(msg, dict):
                        raise ValueError
                except ValueError:
                    self.bad_stdout.append(raw)
                    continue
                self.out.put(msg)
        threading.Thread(target=reader, daemon=True).start()

    def host_write(self, obj):
        self.proc.stdin.write((json.dumps(obj) + "\n").encode())
        self.proc.stdin.flush()

    def next_out(self):
        return self.out.get(timeout=15)

    def daemon_accept(self):
        self.conn, _ = self.server.accept()
        self.conn.settimeout(15)
        self.rbuf = b""
        return self.daemon_read()

    def daemon_read(self):
        while b"\n" not in self.rbuf:
            data = self.conn.recv(65536)
            if not data:
                raise AssertionError("add-on closed the connection")
            self.rbuf += data
        line, self.rbuf = self.rbuf.split(b"\n", 1)
        return json.loads(line)

    def daemon_write(self, obj):
        self.conn.sendall((json.dumps(obj) + "\n").encode())

    def test_prompt_tap_withdraw_round_trip(self):
        self.start()
        hello = self.daemon_accept()
        self.assertEqual(hello, {"type": "hello", "channel": "telegram"})

        self.daemon_write(prompt(2, "dnf install <pkg>...", rid=42))
        send = self.next_out()
        self.assertEqual(send["op"], "send")
        payload = send["payload"]
        self.assertIn("rootgate request 42", payload["text"])
        self.assertEqual([b["text"] for b in payload["rows"][0]], ["Allow once", "Allow always", "Deny"])
        self.host_write({"id": send["id"], "result": {"messageIds": [7]}})

        # the owner taps "Allow always"
        always = payload["rows"][0][1]["data"]
        self.assertTrue(always.startswith("rg:"))
        self.host_write({"id": 100, "op": "callback", "payload": {"data": always, "messageId": 7}})
        answer = self.daemon_read()
        self.assertEqual(answer, {"type": "answer", "id": 42, "answer": "always"})
        # rootgated's order (broker.go, daemon.go): the withdraw goes out before the ack of the tap
        self.daemon_write({"type": "withdraw", "id": 42, "outcome": "answered-elsewhere"})
        self.daemon_write({"type": "ack", "id": 42, "ok": True, "error": None})
        follow = self.next_out()
        self.assertEqual(follow["op"], "send")
        self.assertEqual(follow["payload"], {"text": "rootgate request 42: answered-elsewhere"})
        reply = self.next_out()
        self.assertEqual(reply, {"id": 100, "result": {"toast": "Sent: always"}})
        self.host_write({"id": follow["id"], "result": {"messageIds": [8]}})

        # a second tap on the same button is stale now that the request is answered and withdrawn
        self.host_write({"id": 101, "op": "callback", "payload": {"data": always}})
        stale = self.next_out()
        self.assertEqual(stale, {"id": 101, "result": {"toast": "This request is no longer open"}})

        # stdin closes: the router is gone, the add-on exits cleanly
        self.proc.stdin.close()
        self.assertEqual(self.proc.wait(timeout=15), 0)
        self.assertEqual(self.bad_stdout, [], "stdout carried a non-protocol line")
        with open(self.err_path) as f:
            self.assertNotIn("Traceback", f.read())

    def test_malformed_prompt_does_not_stop_the_next_one(self):
        self.start()
        self.daemon_accept()
        bad_argv = prompt(2, "", rid=41)
        bad_argv["argv"] = 5           # not a list: rendering raises TypeError
        bad_id = prompt(2, "", rid=40)
        bad_id["id"] = "x"             # not an int: ignored
        self.daemon_write(bad_argv)
        self.daemon_write(bad_id)
        self.daemon_write(prompt(2, "dnf install <pkg>...", rid=42))
        send = self.next_out()
        self.assertEqual(send["op"], "send")
        self.assertIn("rootgate request 42", send["payload"]["text"])
        self.host_write({"id": send["id"], "result": {"messageIds": [9]}})
        self.proc.stdin.close()
        self.assertEqual(self.proc.wait(timeout=15), 0)
        with open(self.err_path) as f:
            err = f.read()
        self.assertIn("bad line from rootgated dropped: TypeError", err)
        self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
