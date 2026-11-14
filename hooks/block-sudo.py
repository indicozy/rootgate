#!/usr/bin/env python3
"""Claude Code PreToolUse hook for Bash: block sudo-family words anywhere in a command.

Blocked words: sudo, sudoedit, doas, run0, su, pkexec, sg. A word counts wherever a shell would
run it: as a token, in $(...), in backticks and <(...), and in the string of bash -c / sh -c /
eval, checked recursively. False positives are accepted (the message says to use rootgate). A
command that does not tokenize is blocked too. The powermode exception is gone: powermode goes
through rootgate.
"""
import json
import os
import re
import shlex
import sys

BLOCKED = {"sudo", "sudoedit", "doas", "run0", "su", "pkexec", "sg"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
MAX_DEPTH = 6
REASON = ("Use `rootgate <command>` instead of sudo, su, doas or similar; rootgate asks the owner "
          "for approval. Never run a privilege escalation directly and never ask for a password.")
BACKTICK = re.compile(r"`([^`]*)`")
# quotes and backslashes: removed before the raw scan of text that does not tokenize
DEOBFUSCATE = re.compile(r"[\"'\\]")
# a heredoc operator (not <<<): <<, <<-, <<~, with an optionally quoted terminator word
HEREDOC = re.compile(r"(?<!<)<<([-~]?)[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2(?!<)")


def _split_heredocs(cmd):
    """Return (cmd with heredoc bodies removed, the bodies). A body runs from the line after the
    operator to a line equal to the terminator word (leading tabs ignored for <<-, <<~)."""
    lines = cmd.split("\n")
    out, bodies = [], []
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        for m in HEREDOC.finditer(line):
            word, strip = m.group(3), m.group(1) in ("-", "~")
            body = []
            while i < len(lines):
                cand = lines[i]
                i += 1
                if (cand.lstrip("\t") if strip else cand) == word:
                    break
                body.append(cand)
            bodies.append("\n".join(body))
    return "\n".join(out), bodies


def _tokens(cmd):
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    return list(lex)


def _substitutions(cmd):
    """Bodies of $(...), <(...), >(...) (balanced) and `...` in cmd."""
    out = []
    for m in re.finditer(r"[$<>]\(", cmd):
        depth, i = 1, m.end()
        start = i
        while i < len(cmd) and depth:
            if cmd[i] == "(":
                depth += 1
            elif cmd[i] == ")":
                depth -= 1
            i += 1
        out.append(cmd[start:i - 1])
    out.extend(BACKTICK.findall(cmd))
    return out


def _blocked(cmd, depth):
    if depth > MAX_DEPTH:
        return True
    # heredoc bodies are shell text too (bash <<EOF, cat <<EOF | sh): scan each one like a command
    cmd, bodies = _split_heredocs(cmd)
    for body in bodies:
        if _raw_blocked(body) or _blocked(body, depth + 1):
            return True
    try:
        toks = _tokens(cmd)
    except ValueError:
        # does not tokenize (a stray quote, an apostrophe outside a heredoc): scan a de-obfuscated
        # copy with the raw-text rules. Quotes and backslashes go, so s'u'do counts as sudo; a
        # path such as /usr/bin/sudo matches on its basename. Heredoc bodies were stripped above.
        return _raw_blocked(DEOBFUSCATE.sub("", cmd))
    for i, tok in enumerate(toks):
        if os.path.basename(tok) in BLOCKED:
            return True
        name = os.path.basename(tok)
        if name in SHELLS:
            # bash -c "..." / sh -lc "...": the string is more shell
            for j in range(i + 1, len(toks)):
                opt = toks[j]
                if opt.startswith("-") and not opt.startswith("--") and "c" in opt[1:]:
                    if j + 1 < len(toks) and _blocked(toks[j + 1], depth + 1):
                        return True
                    break
                if not opt.startswith("-"):
                    break
        if name == "eval" and i + 1 < len(toks):
            if _blocked(" ".join(toks[i + 1:]), depth + 1):
                return True
    return any(_blocked(sub, depth + 1) for sub in _substitutions(cmd))


# Raw-text rules, applied before tokenizing: the words anywhere (case-sensitive, whole word), a
# pipe into a shell, a here-string, and $'...' (ANSI-C quoting, which can spell any word).
RAW_WORDS = re.compile(r"\b(sudo|doas|pkexec|run0|sudoedit)\b")
PIPE_INTO_SHELL = re.compile(r"\|\s*(sh|bash|zsh|dash|ksh|fish)\b")


def _raw_blocked(command):
    return bool(RAW_WORDS.search(command) or PIPE_INTO_SHELL.search(command)
                or "<<<" in command or "$'" in command)


def blocked_reason(command):
    command = command or ""
    return REASON if _raw_blocked(command) or _blocked(command, 0) else None


def main():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    if data.get("tool_name") != "Bash":
        return 0
    reason = blocked_reason((data.get("tool_input") or {}).get("command", ""))
    if reason:
        print(json.dumps({
            "decision": "block",
            "reason": reason,
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            },
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
