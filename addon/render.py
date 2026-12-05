"""Turns a rootgate prompt into the Telegram text and its buttons. Pure logic: no I/O.

The escaping is ported from desk/rootgate-desk (visible, visible_text, build_model), so the Telegram
message shows exactly what the desk dialog shows. Plain text only: the message is sent without a parse mode.
"""
import re
import shlex
import unicodedata

HIDDEN_CATEGORIES = {"Cc", "Cf", "Zl", "Zp", "Co", "Cs", "Mn", "Me"}
ARG_WRAP = 80            # an argument longer than this puts each argument on its own line
ONE_LINE_MAX = 100       # a command longer than this is shown one argument per line
TOTAL_MAX = 2000         # the shown command never exceeds this many characters
STDIN_SHOW_MAX = 65536   # stdin characters shown; more is said to be not fully shown
TRUNCATED_MARKER = "TRUNCATED — deny unless sure"
USER_PATHS_WARNING = ("⚠ paths in folders the session controls: it could redirect these while the command "
                      "runs — this is root on anything")
MESSAGE_MAX = 3500       # Telegram takes 4096; the rest is headroom for the host's own framing
TOO_LONG = "too long for Telegram: approve at the desk"
SECRET_LINE = "contains secret-like text that Telegram would hide: approve at the desk"

LABELS = {"once": "Allow once", "always": "Allow always", "deny": "Deny"}

# Ported from stolik src/brain/common.ts:16-25 (SECRET_PATTERNS, redact()). The bridge replaces every match
# with [REDACTED] before the text reaches Telegram, so a prompt whose text matches any of these must not
# offer Allow buttons. Keep in sync. Flags: JS has no flag for ASCII \b and \d, so re.ASCII; JS `$` (no m
# flag) is end of input, which is \Z here.
SECRET_PATTERNS = [
    re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b", re.ASCII),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}", re.ASCII),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}", re.ASCII),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b", re.ASCII),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}", re.ASCII),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.ASCII),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", re.ASCII),
]


def secret_like(text):
    """True when the text would be (partly) redacted by the stolik bridge. Any PRIVATE KEY text counts, even
    a header the patterns above do not match."""
    return "PRIVATE KEY" in text or any(p.search(text) for p in SECRET_PATTERNS)


def visible(s):
    """Show s exactly as it is: hidden and format characters (bidi overrides, zero-width spaces, controls,
    newlines, private use, surrogates) and backslashes become \\uXXXX escapes."""
    out = []
    for ch in str(s):
        if ch == "\\":
            out.append("\\\\")
        elif unicodedata.category(ch) in HIDDEN_CATEGORIES:
            out.append("\\u%04x" % ord(ch) if ord(ch) <= 0xFFFF else "\\U%08x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def visible_text(s):
    """Like visible(), but keeps line breaks: a multi-line payload has to stay readable."""
    return "".join(ch if ch == "\n" else visible(ch) for ch in str(s))


def shell_quote(argv):
    return " ".join(shlex.quote(a) for a in argv)


def prompt_view(msg):
    """What the prompt shows, as a dict of already-escaped strings, plus the answers it offers.

    Tier 3 never offers Allow always. Tier 2 offers it only with a pattern. A command too long to show is
    denied only, like the desk does.
    """
    tier = msg.get("tier")
    argv = [str(a) for a in (msg.get("argv") or [])]
    always = msg.get("always_pattern") or ""
    refused = msg.get("always_refused_reason") or ""
    answers = ["once", "deny"]
    lines_extra = []
    if tier == 3:
        label = "⚠ Always asks"
        name = visible(argv[0].rsplit("/", 1)[-1]) if argv else "this command"
        lines_extra.append("⚠ %s can do lasting damage; it is never allowed as always." % name)
    else:
        label = "Ask"
        if always:
            answers = ["once", "always", "deny"]
            lines_extra.append("Allow always adds: " + visible(always))
        else:
            reason = refused or "Allow always is not offered for this command"
            lines_extra.append("Allow always: not offered (" + visible(reason) + ")")

    joined = visible(shell_quote(argv))
    truncated = len(joined) > TOTAL_MAX
    if truncated:
        joined = joined[:TOTAL_MAX]
        answers = ["deny"]
    if len(joined) > ONE_LINE_MAX or any(len(a) > ARG_WRAP for a in argv):
        command_lines = [visible(shlex.quote(argv[0]))] if argv else []
        command_lines += [visible(shlex.quote(a)) for a in argv[1:]]
    else:
        command_lines = [joined]

    stdin_lines = []
    if msg.get("stdin_present"):
        size = int(msg.get("stdin_size") or 0)
        raw = str(msg.get("stdin_text") or "")[:STDIN_SHOW_MAX]
        shown = len(raw.encode("utf-8"))
        stdin_lines.append("stdin: %d bytes, sha256 %s" % (size, visible(msg.get("stdin_sha256") or "")))
        stdin_lines.append(visible_text(raw))
        if shown < size:
            stdin_lines.append("STDIN NOT FULLY SHOWN: %d of %d bytes" % (shown, size))

    script_lines = []
    for sc in msg.get("scripts") or []:
        text = str(sc.get("text") or "")[:STDIN_SHOW_MAX]
        script_lines.append("script %s: %d bytes, sha256 %s" % (
            visible(sc.get("path") or ""), int(sc.get("size") or 0), visible(sc.get("sha256") or "")))
        script_lines.append(visible_text(text))

    user_paths = [visible(str(p)) for p in (msg.get("user_paths") or [])]
    return {
        "label": label,
        "id": msg.get("id"),
        "command_lines": command_lines,
        "truncated": truncated,
        "cwd": visible(msg.get("cwd") or ""),
        "asker": visible(msg.get("asker") or ""),
        "extra": lines_extra,
        "user_paths": user_paths,
        "stdin": stdin_lines,
        "scripts": script_lines,
        "answers": answers,
    }


def render_prompt(msg):
    """The Telegram text for a prompt, and the answers its buttons may carry (in button order)."""
    v = prompt_view(msg)
    out = [v["label"], "rootgate request %s" % v["id"]]
    if len(v["command_lines"]) == 1:
        out.append("command: " + v["command_lines"][0])
    else:
        out.append("command:")
        out += ["  " + line for line in v["command_lines"]]
    if v["truncated"]:
        out.append(TRUNCATED_MARKER)
    out.append("cwd: " + v["cwd"])
    out.append("asker: " + v["asker"])
    out += v["extra"]
    if v["user_paths"]:
        out.append(USER_PATHS_WARNING)
        out.append("user paths:")
        out += ["  " + p for p in v["user_paths"]]
    out += v["stdin"]
    out += v["scripts"]
    answers = v["answers"]
    if secret_like("\n".join(out)):
        # The bridge would show [REDACTED] in place of part of the command: no Allow button.
        out.insert(2, SECRET_LINE)
        answers = ["deny"]
    text = "\n".join(out)
    if len(text) > MESSAGE_MAX:
        return _fit(text), ["deny"]
    return text, answers


def _notice(shown, total):
    return "[shown %d of %d characters]\n%s" % (shown, total, TOO_LONG)


def _fit(text):
    """Cuts the text to what fits, and says so. The notice names both counts, so nothing is cut silently."""
    total = len(text)
    # A smaller shown count never has more digits than the total, so this always fits.
    head = text[:MESSAGE_MAX - len(_notice(total, total)) - 1]
    return head + "\n" + _notice(len(head), total)
