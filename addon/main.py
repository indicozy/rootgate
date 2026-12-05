#!/usr/bin/env python3
"""rootgate: a stolik add-on that relays rootgate approval prompts to Telegram with buttons.

It connects to rootgated's approver socket as channel "telegram". A prompt becomes one chat message with
buttons; a tap sends the answer back to the daemon. Protocol: NDJSON on stdin/stdout (src/addons-host/protocol.ts
in stolik). Logs go to stderr only, and never contain prompt text, tokens or secrets.
"""
import json
import os
import queue
import secrets
import socket
import sys
import threading
import time

import render

SOCK_DEFAULT = "/run/rootgate/approver.sock"
BACKOFF_MIN_S = 1
BACKOFF_MAX_S = 30
ACK_WAIT_S = 5          # how long a tap waits for rootgated to accept the answer before toasting
TOAST_ERROR_MAX = 200


def log(msg):
    print("rootgate addon: " + msg, file=sys.stderr, flush=True)


class Relay:
    """Prompt, button and withdraw state. Pure bookkeeping: the two send functions are injected.

    send_chat(text, rows) posts a chat message; rows is None or [[{"text", "data"}]].
    send_approver(msg) writes one line to rootgated; it returns False when there is no connection.
    """

    def __init__(self, send_chat, send_approver):
        self._lock = threading.Lock()
        self._send_chat = send_chat
        self._send_approver = send_approver
        self._tokens = {}     # token -> (request id, answers offered)
        self._by_req = {}     # request id -> token (one per prompt)
        self._acks = {}       # request id -> [queue] waiting for rootgated's ack of an answer

    # ---- rootgated -> here -------------------------------------------------------------------

    def on_line(self, msg):
        kind = msg.get("type")
        if kind == "prompt":
            self.on_prompt(msg)
        elif kind == "withdraw":
            self.on_withdraw(msg)
        elif kind == "ack":
            self.on_ack(msg)

    def on_prompt(self, msg):
        rid = msg.get("id")
        if not isinstance(rid, int):
            return
        with self._lock:
            if rid in self._by_req:
                return
        text, answers = render.render_prompt(msg)
        # A random token per prompt. The request id never goes into button data: ids restart when the
        # daemon restarts, and buttons live for 24 hours.
        token = secrets.token_urlsafe(12)
        with self._lock:
            self._tokens[token] = (rid, tuple(answers))
            self._by_req[rid] = token
        rows = [[{"text": render.LABELS[a], "data": "rg:%s:%s" % (token, a)} for a in answers]]
        log("prompt %d shown (tier %s, %d buttons)" % (rid, msg.get("tier"), len(answers)))
        self._send_chat(text, rows, on_refused=lambda err: self._refused(rid, token, err))

    def _refused(self, rid, token, err):
        """Stolik could not post the prompt: no button can be tapped, so the token goes."""
        with self._lock:
            self._tokens.pop(token, None)
            if self._by_req.get(rid) == token:
                del self._by_req[rid]
        log("prompt %d not shown: %s" % (rid, render.visible(err)))

    def on_withdraw(self, msg):
        rid = msg.get("id")
        if not isinstance(rid, int):
            return
        # The ack slot stays: rootgated sends withdraw before the ack of a tap, and the tap still waits for it.
        with self._lock:
            token = self._by_req.pop(rid, None)
            if token is None:
                return
            self._tokens.pop(token, None)
        outcome = render.visible(msg.get("outcome") or "closed")
        log("prompt %d withdrawn: %s" % (rid, outcome))
        self._send_chat("rootgate request %d: %s" % (rid, outcome), None)

    def on_ack(self, msg):
        rid = msg.get("id")
        if not isinstance(rid, int):
            return
        with self._lock:
            waiters = self._acks.pop(rid, [])
        for q in waiters:
            q.put(msg)

    def on_disconnect(self):
        with self._lock:
            waiters = [q for qs in self._acks.values() for q in qs]
            self._tokens.clear()
            self._by_req.clear()
            self._acks.clear()
        for q in waiters:
            q.put({"ok": False, "error": "rootgate connection lost"})

    # ---- a tap from Telegram -----------------------------------------------------------------

    def on_callback(self, payload):
        """Returns the toast text for one tap."""
        data = str(payload.get("data") or "")
        parts = data.split(":")
        if len(parts) != 3 or parts[0] != "rg":
            return "This request is no longer open"
        token, answer = parts[1], parts[2]
        with self._lock:
            entry = self._tokens.get(token)
            if entry is None:
                return "This request is no longer open"
            rid, answers = entry
            if answer not in answers:
                return "This option is not offered for this request"
            q = queue.Queue(maxsize=1)
            self._acks.setdefault(rid, []).append(q)
        if not self._send_approver({"type": "answer", "id": rid, "answer": answer}):
            self._forget_ack(rid, q)
            return "Not sent: rootgate is not connected"
        try:
            ack = q.get(timeout=ACK_WAIT_S)
        except queue.Empty:
            self._forget_ack(rid, q)
            log("prompt %d: no ack for %s within %d s" % (rid, answer, ACK_WAIT_S))
            return "No reply from rootgate yet"
        if ack.get("ok", True):
            log("prompt %d answered: %s" % (rid, answer))
            return "Sent: " + answer
        err = render.visible(str(ack.get("error") or "refused"))[:TOAST_ERROR_MAX]
        log("prompt %d: answer refused: %s" % (rid, err))
        return "Not sent: " + err

    def _forget_ack(self, rid, q):
        """Drops one tap's ack slot once the tap is done with it (on_ack may already have taken it)."""
        with self._lock:
            waiters = self._acks.get(rid)
            if waiters is None:
                return
            if q in waiters:
                waiters.remove(q)
            if not waiters:
                del self._acks[rid]


class ApproverLink:
    """Keeps one connection to rootgated's approver socket, with backoff from 1 s to 30 s."""

    def __init__(self, path):
        self.path = path
        self.relay = None  # set by main() before run(): the relay needs send(), so the link is made first
        self._sock = None
        self._wlock = threading.Lock()

    def run(self):
        delay = BACKOFF_MIN_S
        while True:
            if self.connect_once():
                delay = BACKOFF_MIN_S
            time.sleep(delay)
            delay = min(delay * 2, BACKOFF_MAX_S)

    def connect_once(self):
        """One connection, until it ends. True when it got connected at all."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(self.path)
        except OSError as e:
            log("cannot reach rootgated at %s: %s" % (self.path, e.strerror or e))
            s.close()
            return False
        log("connected to rootgated")
        self._sock = s
        try:
            self.send({"type": "hello", "channel": "telegram"})
            buf = b""
            while True:
                data = s.recv(65536)
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        self._dispatch(line)
        except OSError as e:
            log("connection error: %s" % e)
        finally:
            self._sock = None
            try:
                s.close()
            except OSError:
                pass
            self.relay.on_disconnect()
            log("disconnected from rootgated")
        return True

    def _dispatch(self, line):
        try:
            msg = json.loads(line)
        except ValueError:
            return
        if not isinstance(msg, dict):
            return
        try:
            self.relay.on_line(msg)
        except Exception as e:  # one bad line must not end the link: the next prompt still gets through
            log("bad line from rootgated dropped: %s: %s" % (type(e).__name__, str(e)[:TOAST_ERROR_MAX]))

    def send(self, msg):
        """Writes one line to rootgated. False when there is no connection."""
        s = self._sock
        if s is None:
            return False
        data = (json.dumps(msg, separators=(",", ":")) + "\n").encode()
        try:
            with self._wlock:
                s.sendall(data)
            return True
        except OSError:
            return False


class Host:
    """The stolik side: one JSON line per request on stdin, one reply line per request on stdout."""

    def __init__(self, out=None):
        self._out = out or sys.stdout
        self._lock = threading.Lock()
        self._seq = 0
        self._refused = {}    # host call id -> callback(error) for a send that may be refused

    def write(self, obj):
        line = json.dumps(obj, separators=(",", ":")) + "\n"
        with self._lock:
            self._out.write(line)
            self._out.flush()

    def send_chat(self, text, rows, on_refused=None):
        with self._lock:
            self._seq += 1
            rid = self._seq
            if on_refused is not None:
                self._refused[rid] = on_refused
        payload = {"text": text}
        if rows:
            payload["rows"] = rows
        self.write({"id": rid, "op": "send", "payload": payload})

    def reply(self, rid, toast):
        self.write({"id": rid, "result": {"toast": toast}})

    def serve(self, relay, lines):
        for raw in lines:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("op") == "callback":
                rid = msg.get("id")
                payload = msg.get("payload") or {}
                threading.Thread(target=self._callback, args=(relay, rid, payload), daemon=True).start()
            elif "result" in msg or "error" in msg:
                self._reply(msg)

    def _reply(self, msg):
        """The host's answer to one of our calls. An error on a send means the prompt was not shown."""
        call = msg.get("id")
        with self._lock:
            on_refused = self._refused.pop(call, None) if isinstance(call, int) else None
        if "error" not in msg:
            return
        err = str(msg.get("error"))[:200]
        log("host refused a request: %s" % err)
        if on_refused is not None:
            on_refused(err)

    def _callback(self, relay, rid, payload):
        try:
            toast = relay.on_callback(payload)
        except Exception as e:  # never let one tap kill the add-on
            log("callback failed: %s" % type(e).__name__)
            toast = "Something went wrong"
        self.reply(rid, toast)


def main():
    path = os.environ.get("ROOTGATE_APPROVER_SOCKET") or SOCK_DEFAULT
    host = Host()
    link = ApproverLink(path)
    relay = Relay(host.send_chat, link.send)
    link.relay = relay
    threading.Thread(target=link.run, daemon=True).start()
    host.serve(relay, sys.stdin)
    # stdin closed: the router is gone, so the add-on exits with it.
    return 0


if __name__ == "__main__":
    sys.exit(main())
