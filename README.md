# rootgate

Run root commands from any Claude session on this machine without typing the sudo password into a chat.

```
rootgate dnf install ripgrep
```

Every request is classified by a policy file. A request is run at once, asked for, or always asked for:

1. **Always allowed** (tier 1): runs at once, no prompt. Seeded with a few harmless examples, such as a generic power-mode script (`powermode silent|default`).
2. **Ask, then learn** (tier 2): a prompt with *Allow once*, *Allow always*, *Deny*. "Allow always" adds the
   narrowest pattern (for example `dnf install <pkg>...`) to tier 1.
3. **Always ask** (tier 3): dangerous commands (`rm -r`, `dd`, `mkfs`, shells with `-c`, `sudo`/`su`, `chmod -R`,
   edits to `/etc/sudoers*`, `/etc/rootgate`, a power-mode script's top setting, ...). A prompt every time, never promoted.

Classification: deny list, then built-in tier 3, then `never_promote`, then `always` (only for trusted system command
paths), else tier 2. Wrappers (`env`, `nice`, `timeout`, ...) are stripped first, so `env FOO=1 rm -rf /` is tier 3. A
wrapper or option this does not understand makes the request tier 3.

## Parts

- `rootgated` (root, systemd): holds the policy and the log, asks approvers, runs approved commands.
- `rootgate` (any user): the CLI. `rootgate list`, `rootgate log [-n N]`, `rootgate remove PATTERN`,
  `rootgate reload`, `rootgate doctor`. `--cwd DIR`, `--timeout S`, `--stdin`.
- `rootgate-desk` (the owner's session): the approver. A small always-on-top dialog. No keyboard default button, and it
  never takes focus.

Exit codes: the command's own code; denied or no answer 126; daemon not running 127; usage 2.

## Policy

`/etc/rootgate/policy.toml`, root-owned. Edit with `sudoedit`, then `rootgate reload`. Patterns are argv matchers:
literal words and `<pkg>`, `<unit>`, `<mode>`, `<any>`, `<path:GLOB>`, with `...` for one or more. Promotions to tier 1
come only from an *Allow always* answer in an approver dialog. There is no command for it, and the request socket
cannot approve or promote.

## Install

```
make test
git commit -am "..."                  # install.sh installs one commit
sudo ./install.sh <commit>
```

`install.sh <commit>` builds that commit as root, nothing else. It archives the commit into a root-owned temp dir
under `/var/tmp` (mode 700), builds there with `/usr/bin/go` in a closed environment (`env -i`, `GOPROXY=off`,
`GOTOOLCHAIN=local`, `GOFLAGS=-mod=vendor`, its own cache; the dependencies are the committed `vendor/` tree), and
installs the binaries, the desk script, the unit and, if none exists, the seed policy from that build. It prints the
commit and the sha256 of each installed binary, then deletes the temp dir. Nothing from the owner's working tree is
used. The i3 line is printed for you to add by hand.

## Desk placement

Each prompt is a small window titled `rootgate: request N`, placed in the bottom-right corner of the primary monitor's
workarea, above i3bar. Open prompts stack upward, newest lowest, with an 8 px gap and a 16 px margin, and restack when
one closes. The window is a dialog, which i3 floats by default and which never takes focus. If a setup tiles it anyway,
this optional i3 rule floats it (the title always starts with `rootgate`):

```
for_window [title="^rootgate"] floating enable
```

## Owner

Only one uid is the owner. It is the constant `OwnerUID` in `cmd/rootgated/main.go` (currently 1000), not a flag or
an environment setting. Only that uid may connect to the request and approver sockets, and `~` in patterns is that
user's home, looked up from it. To use another owner, change the constant, commit it, and run `install.sh` on that
commit. The constant is compiled in, so a change needs a rebuild and reinstall.

## Limits (accepted)

- Approval is not unforgeable. On X11 any process of the owner's user can read keystrokes, synthesise clicks and attach
  to processes (`kernel.yama.ptrace_scope=0`), so a session could approve its own request. The owner accepted this to
  avoid codes and passwords. To make it visible, every approver connection is written to the request log with its pid,
  exe and cmdline, and a second desk approver logs a warning.
- No sandboxing: an approved command runs as plain root.
- Interpreter scripts: when the command is an interpreter (bash, sh, python*, perl*, ruby*, node*, php*, ...) and an
  operand is a regular file that is not root-owned, rootgated reads it at request time (UTF-8, at most 64 KiB; anything
  else is refused), shows the approver its full text and sha256, and runs the sealed copy it made. The file is never
  opened again, so a rewrite through the same inode changes nothing. A root-owned script is bound by identity instead.
- Symlinks and changing files: a path argument that is a symlink, or reached through a non-root symlink, is tier 3
  and never gets an always pattern. Right before exec, rootgated re-classifies the command and re-reads every path
  argument (file identity, size, mtime, link target); if the tier rose or anything changed since the prompt, it
  refuses with "target changed since approval". A window remains between that re-check and the exec call, which
  is microseconds; a root-owned file in root-owned directories cannot be changed by a non-root process.
- Only the desk approver exists so far. A Telegram bridge add-on is planned. Until then, requests that need another
  approver fail with "no way to ask the owner right now".

## Hook

`hooks/block-sudo.py` is a Claude Code PreToolUse hook for Bash. It blocks `sudo`, `su` and `pkexec` in any command
segment (after env assignments and wrappers) and tells Claude to use `rootgate` instead. It has no exceptions: a power-mode script also goes through `rootgate`.

Tests: `make test` (Go with `-race`, `python3 -m unittest discover -s desk`, `python3 -m unittest discover -s hooks`).

## License

MIT, see LICENSE.
