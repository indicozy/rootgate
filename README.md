# rootgate

Run root commands from any Claude session on this machine without typing the sudo password into a chat.

```
rootgate dnf install ripgrep
```

Every request is classified by a policy file. A request is run at once, asked for, or always asked for:

1. **Always allowed** (tier 1): runs at once, no prompt. Seeded with `powermode silent|default`.
2. **Ask, then learn** (tier 2): a prompt with *Allow once*, *Allow always*, *Deny*. "Allow always" adds the
   narrowest pattern (for example `dnf install <pkg>...`) to tier 1.
3. **Always ask** (tier 3): dangerous commands (`rm -r`, `dd`, `mkfs`, shells with `-c`, `sudo`/`su`, `chmod -R`,
   edits to `/etc/sudoers*`, `/etc/rootgate`, `powermode turbo`, ...). A prompt every time, never promoted.

Classification: deny list, then built-in tier 3, then `never_promote`, then `always` (only for trusted system command
paths), else tier 2. Wrappers (`env`, `nice`, `timeout`, ...) are stripped first, so `env FOO=1 rm -rf /` is tier 3. A
wrapper or option this does not understand makes the request tier 3.

## Parts

- `rootgated` (root, systemd): holds the policy and the log, asks approvers, runs approved commands.
- `rootgate` (any user): the CLI. `rootgate list`, `rootgate log [-n N]`, `rootgate remove PATTERN`,
  `rootgate reload`, `rootgate doctor`. `--cwd DIR`, `--timeout S`, `--stdin`.
- `rootgate-desk` (the owner's session): the approver. A small always-on-top dialog. No keyboard default button, and it
  never takes focus.
- `addon/` (the owner's stolik bot): the Telegram approver. It posts each prompt to Telegram with buttons.

Every prompt goes to every connected approver at once. The first answer counts, and the other approvers drop the
prompt. An approver that connects later gets every prompt that is still open.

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
one closes. Each window is placed by its top-left corner, computed from its frame size, because i3 ignores
south-east gravity. Under i3 the area comes from the visible workspace, so the bar never covers a prompt. The window is
a dialog, which i3 floats by default and which never takes focus. If a setup tiles it anyway,
this optional i3 rule floats it (the title always starts with `rootgate`):

```
for_window [title="^rootgate"] floating enable
```

## Limits (accepted, see the design spec)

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
  refuses with "target changed since approval". That is one comparison, made just before exec. It does not watch the
  command while it runs.
- Paths a session can change: a path operand whose own directory chain includes a directory a non-root user can write
  (a path that does not exist yet counts through its nearest existing ancestor) is listed in the prompt as `user_paths`,
  under a red warning, and is never offered *Allow always*. Those paths can be changed after the check by processes of
  that user: a directory swapped for a symlink, a file replaced while a copy writes it, or a path the command reads
  replaced. The command then acts on what was put there, as root. Only root-owned paths in root-owned directories
  cannot be changed by a non-root process, and rootgate cannot stop a non-root process from changing the rest.
- A Telegram tap can be forged by any process of the owner's user, the same as a desk click. Taps are accepted only
  from the bot's paired owner.

## Telegram

`addon/` is a [stolik](https://github.com/indicozy/stolik) add-on. It connects to rootgated as the approver
`telegram` and posts each prompt to the bot's chat. The buttons are the same as in the desk dialog: *Allow once*,
*Allow always* and *Deny*. Only *Deny* is offered when:

- the command is too long to show in full,
- the message does not fit in one Telegram message,
- the text looks like a secret (the bot hides secrets, so the owner would not see the whole command).

Each button carries a random token for one prompt, never the request number. A button from an old prompt does
nothing. When a prompt closes, the add-on posts a short line with the outcome.

Install it at the PC:

```
stolik addon add ./addon     # shows the access it asks for; type yes
```

Then turn it on in Telegram with `/addons`.

## Hook

`hooks/block-sudo.py` is a Claude Code PreToolUse hook for Bash. It blocks `sudo`, `su` and `pkexec` in any command
segment (after env assignments and wrappers) and tells Claude to use `rootgate` instead. Exception:
`sudo -n /usr/local/bin/powermode ...`, until powermode moves to tier 1.

Tests: `make test` (Go with `-race`, `python3 -m unittest discover -s desk`, `python3 -m unittest discover -s hooks`).

## License

MIT, see LICENSE.
