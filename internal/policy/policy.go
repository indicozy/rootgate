package policy

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
)

// Policy is the parsed policy file.
type Policy struct {
	Always       []Pattern // tier 1
	NeverPromote []Pattern // tier 3
	Deny         []Pattern // refused
}

type fileFormat struct {
	Always       []string `toml:"always"`
	NeverPromote []string `toml:"never_promote"`
	Deny         []string `toml:"deny"`
}

// Load reads and validates a policy file.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parse(string(b))
}

func parse(text string) (*Policy, error) {
	var f fileFormat
	md, err := toml.Decode(text, &f)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		return nil, fmt.Errorf("policy: unknown key %s", und[0])
	}
	p := &Policy{}
	for _, s := range []struct {
		name string
		src  []string
		dst  *[]Pattern
	}{{"always", f.Always, &p.Always}, {"never_promote", f.NeverPromote, &p.NeverPromote}, {"deny", f.Deny, &p.Deny}} {
		for _, raw := range s.src {
			pat, err := ParsePattern(raw)
			if err != nil {
				return nil, fmt.Errorf("policy: %s: %w", s.name, err)
			}
			*s.dst = append(*s.dst, pat)
		}
	}
	return p, nil
}

// Classify returns the tier of argv and the pattern that decided it (nil for tier 2 and 3 built-ins).
// Relative path arguments do not match path placeholders; use ClassifyIn with the caller's cwd.
func (p *Policy) Classify(argv []string, home string) (Tier, *Pattern) {
	return p.ClassifyIn(argv, home, "")
}

// ClassifyIn classifies argv. Order: deny, built-in tier 3, never_promote, always (only for
// trusted command paths), else tier 2. Anything unparseable is tier 3.
func (p *Policy) ClassifyIn(argv []string, home, cwd string) (Tier, *Pattern) {
	norm, ok := normalize(argv)
	if !ok || len(norm) == 0 {
		return TierAlwaysAsk, nil
	}
	// deny and never_promote fail closed on paths we cannot resolve; always does not.
	block := env{home: home, cwd: cwd, failClosed: true}
	allow := env{home: home, cwd: cwd}
	for i := range p.Deny {
		if matchWords(p.Deny[i].Words, norm, block, true) {
			return TierDeny, &p.Deny[i]
		}
	}
	if hidden(argv) || hidden([]string{cwd}) {
		return TierAlwaysAsk, nil
	}
	if touchesProtected(argv, cwd) || protectedSubstring(argv, cwd) || symlinkRefused(argv, cwd) {
		return TierAlwaysAsk, nil
	}
	// the binary that runs must be the one classified: a path must name a root-owned file in
	// directories no non-root user can write (checked for the raw and the unwrapped argv[0])
	for _, a := range []string{argv[0], norm[0]} {
		if strings.Contains(a, "/") && !RootOwnedPath(a) {
			return TierAlwaysAsk, nil
		}
		// a bare name runs the file it resolves to on the secure PATH: that file must be root-owned
		if p := ResolveBare(a); p != "" && !RootOwnedPath(p) {
			return TierAlwaysAsk, nil
		}
	}
	// a wrapped command is at best tier 2: wrappers are stripped for tier-3 detection only
	wrapped := len(norm) != len(argv)
	if dangerous(norm) || targetDangerous(norm) {
		return TierAlwaysAsk, nil
	}
	for i := range p.NeverPromote {
		if matchWords(p.NeverPromote[i].Words, norm, block, true) {
			return TierAlwaysAsk, &p.NeverPromote[i]
		}
	}
	if !wrapped && trusted(norm[0]) {
		for i := range p.Always {
			if matchWords(p.Always[i].Words, norm, allow, true) {
				return TierAlways, &p.Always[i]
			}
		}
	}
	return TierAsk, nil
}

// hidden reports control, format, private-use, surrogate, combining or enclosing mark, or line/paragraph
// separator characters in any of the strings. The dialog cannot show those honestly (a mark attaches to
// the character before it), so such a request is never tier 1 or 2.
func hidden(ss []string) bool {
	for _, s := range ss {
		for _, r := range s {
			if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs, unicode.Mn, unicode.Me) || r == 0x2028 || r == 0x2029 {
				return true
			}
		}
	}
	return false
}

// protectedPaths are paths no request may touch, whatever the command: a root-level file or a
// directory that sudo, login, PAM, polkit, systemd, cron or rootgate itself reads. Entries ending
// in * are string prefixes; the others match the path or anything below it.
var protectedPaths = []string{
	"/etc/sudoers*", "/etc/shadow*", "/etc/gshadow*", "/etc/passwd*", "/etc/group*",
	"/etc/pam.d", "/etc/security", "/etc/polkit-1", "/etc/systemd", "/etc/cron*", "/var/spool/cron",
	"/etc/ld.so.preload", "/etc/ld.so.conf*", "/etc/profile*", "/etc/environment", "/root",
	"/etc/rootgate", "/usr/local/sbin/rootgated", "/usr/local/bin/rootgate*",
	// second round
	"/etc/sudo.conf", "/etc/sudo*", "/etc/nsswitch.conf", "/etc/bashrc", "/etc/zshrc", "/etc/zprofile",
	"/etc/ssh", "/etc/udev", "/etc/modprobe.d", "/etc/modules-load.d", "/etc/selinux",
	"/etc/xdg/autostart", "/etc/X11", "/etc/fstab", "/etc/crypttab", "/etc/hosts.allow",
	"/etc/login.defs", "/usr/lib/systemd", "/lib/systemd", "/etc/tmpfiles.d", "/usr/lib/tmpfiles.d",
	"/var/log/rootgate", "/run/rootgate", "/usr/local/sbin", "/usr/local/bin/powermode",
	"/usr/share/polkit-1", "/boot", "/dev/sd*", "/dev/nvme*", "/dev/mem", "/proc/sys", "/sys",
}

func protectedPath(p string) bool {
	for _, e := range protectedPaths {
		if strings.HasSuffix(e, "*") {
			if strings.HasPrefix(p, strings.TrimSuffix(e, "*")) {
				return true
			}
		} else if p == e || strings.HasPrefix(p, e+"/") {
			return true
		}
	}
	return false
}

// protectedSubstrings is the blunt form of the floor: an argument that contains one of these
// anywhere is tier 3, so attached forms such as -t/etc/sudoers.d or -o/etc/shadow are caught.
// False positives are accepted.
var protectedSubstrings = []string{
	"/etc/sudoers", "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/group",
	"/etc/pam.d", "/etc/security", "/etc/polkit-1", "/etc/systemd", "/etc/cron", "/var/spool/cron",
	"/etc/ld.so", "/etc/profile", "/etc/environment", "/etc/rootgate",
	"/usr/local/sbin/rootgated", "/usr/local/bin/rootgate",
	// second round
	"/etc/sudo", "/etc/nsswitch.conf", "/etc/bashrc", "/etc/zshrc", "/etc/zprofile", "/etc/ssh",
	"/etc/udev", "/etc/modprobe.d", "/etc/modules-load.d", "/etc/selinux", "/etc/xdg/autostart",
	"/etc/X11", "/etc/fstab", "/etc/crypttab", "/etc/hosts.allow", "/etc/login.defs", "/usr/lib/systemd",
	"/lib/systemd", "/etc/tmpfiles.d", "/usr/lib/tmpfiles.d", "/var/log/rootgate", "/run/rootgate",
	"/usr/local/sbin", "/usr/local/bin/powermode", "/usr/share/polkit-1", "/dev/sd", "/dev/nvme",
	"/dev/mem", "/proc/sys",
}

// componentEntries match only as a whole path component: /root is not /rootgate, /sys is not /system.
var componentEntries = []string{"/root", "/sys", "/boot"}

// normalizePath collapses repeated slashes and removes /./ so the substring test sees one spelling.
func normalizePath(s string) string {
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	for strings.Contains(s, "/./") {
		s = strings.ReplaceAll(s, "/./", "/")
	}
	return s
}

// protectedSubstring: an argv element that names a protected path as a substring, as written or in
// its cwd-joined form for a relative element; or any element with .. together with /etc or /root.
func protectedSubstring(argv []string, cwd string) bool {
	for _, a := range argv {
		if strings.Contains(a, "..") && (strings.Contains(a, "/etc") || rootComponent.MatchString(a)) {
			return true
		}
		forms := []string{normalizePath(a)}
		// a path-like relative element is placed in the cwd; a bare name is not (the cwd itself
		// must not trigger the floor for every command run from it)
		if cwd != "" && !filepath.IsAbs(a) && strings.Contains(a, "/") {
			forms = append(forms, normalizePath(filepath.Join(cwd, a)))
		}
		for _, f := range forms {
			for _, c := range componentRegexps {
				if c.MatchString(f) {
					return true
				}
			}
			for _, sub := range protectedSubstrings {
				if strings.Contains(f, sub) {
					return true
				}
			}
		}
	}
	return false
}

var componentRegexps = func() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, c := range componentEntries {
		out = append(out, regexp.MustCompile(regexp.QuoteMeta(c)+`(/|$)`))
	}
	return out
}()

var rootComponent = regexp.MustCompile(`/root(/|$)`)

// inlineRunner: programs that run code, shell out, or open an editor or pager that can, whatever
// their arguments. The list is best effort; tier 2 still shows the command to the owner.
var inlineRunner = regexp.MustCompile(`^(awk|gawk|mawk|nawk|busybox|gdb|lldb|tclsh|wish|expect|pypy[0-9.]*|lua[0-9.]*|luajit|R|Rscript|irb|guile|jshell|vi|vim|nvim|ex|ed|emacs|less|more|man|git|ssh|scp|rsync)$`)

// tarDangerous: tar runs a program with --to-command, --checkpoint-action, -I/--use-compress-program,
// --info-script/--new-volume-script (-F). A short-option cluster with I or F is taken the same way.
func tarDangerous(args []string) bool {
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--to-command"), strings.HasPrefix(a, "--checkpoint-action"),
			strings.HasPrefix(a, "--use-compress-program"), strings.HasPrefix(a, "--info-script"),
			strings.HasPrefix(a, "--new-volume-script"):
			return true
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:], "IF"):
			return true
		}
	}
	return false
}

// sedDangerous: in-place editing (-i, --in-place) and a script with e, w or W (run a command, write
// a file), or a script file (-f): tier 3. The script is the first operand, or the value of -e;
// later operands are files. Blunt on purpose: any e, w or W in the script counts.
func sedDangerous(args []string) bool {
	script, haveScript := "", false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-i" || strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--in-place"):
			return true
		case a == "-f" || strings.HasPrefix(a, "--file"):
			return true
		case a == "-e" || a == "--expression":
			if i+1 < len(args) {
				script, haveScript = script+" "+args[i+1], true
				i++
			}
		case strings.HasPrefix(a, "--expression="):
			script, haveScript = script+" "+strings.TrimPrefix(a, "--expression="), true
		case strings.HasPrefix(a, "-"):
			// other options (-n, -E, -r, ...) carry no script
		case !haveScript:
			script, haveScript = a, true
		}
	}
	return strings.ContainsAny(script, "ewW")
}

// systemctlVerbs re-root, stop, mask or reconfigure the machine or units beyond rootgate's scope.
var systemctlVerbs = []string{
	"isolate", "kill", "mask", "daemon-reexec", "switch-root", "poweroff", "reboot", "halt",
	"kexec", "edit", "set-property", "revert",
}

var unitSuffixes = []string{".service", ".socket", ".target", ".timer", ".path", ".mount", ".slice", ".scope", ".device", ".swap", ".automount"}

// systemctlDangerous: rootgated (under any name, glob, alias or unit suffix) and the verbs and
// options that can stop the machine or leave the unit's own scope.
func systemctlDangerous(args []string) bool {
	for _, a := range args {
		if strings.ContainsAny(a, "*?[") || strings.HasPrefix(a, "--root") || strings.HasPrefix(a, "--runtime") || contains(systemctlVerbs, a) {
			return true
		}
		name := a
		for _, suf := range unitSuffixes {
			name = strings.TrimSuffix(name, suf)
		}
		if name == "rootgated" || strings.HasPrefix(name, "rootgated@") {
			return true
		}
		if ok, _ := path.Match(name, "rootgated"); ok {
			return true
		}
	}
	return false
}

// touchesProtected reports whether any argv element, or the value after its '=', names a protected
// path, as written or after symlinks. A relative element is placed in cwd; with no cwd, a relative
// element that climbs with .. is refused.
func touchesProtected(argv []string, cwd string) bool {
	for _, a := range argv {
		for _, c := range candidates(a) {
			abs := c
			if !filepath.IsAbs(c) {
				if cwd == "" {
					if strings.Contains(c, "..") {
						return true
					}
					continue
				}
				abs = filepath.Join(cwd, c)
			}
			if protectedPath(filepath.Clean(abs)) || protectedPath(resolve(abs)) {
				return true
			}
		}
	}
	return false
}

// trusted: a bare command name is looked up on the daemon's fixed PATH; a path must be an
// absolute system path (after symlinks). A binary in an owner-writable directory is never tier 1.
var trustedDirs = []string{"/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/bin/", "/sbin/"}

func trusted(argv0 string) bool {
	p := argv0
	if !strings.Contains(argv0, "/") {
		p = ResolveBare(argv0)
		if p == "" {
			return false
		}
	}
	if !RootOwnedPath(p) {
		return false
	}
	r := resolve(p)
	for _, d := range trustedDirs {
		if strings.HasPrefix(r, d) {
			return true
		}
	}
	return false
}

var interpreter = regexp.MustCompile(`^(python|perl|ruby|php|node|lua|bash|sh|zsh|dash|ksh|fish)[0-9.]*$`)

// launchers run another command and are not stripped, so they are always tier 3.
var launchers = []string{
	"nohup", "chroot", "xargs", "flock", "systemd-run", "script", "watch", "nsenter", "unshare",
	"setpriv", "runuser", "doas", "busybox", "strace", "ltrace", "time",
}

// multiCall are binaries that run a different program depending on the name they were started under.
var multiCall = map[string]bool{"busybox": true, "toybox": true, "coreutils": true}

// targetName is the basename of the file a command name runs, after symlinks ("" if it runs none).
func targetName(name string) string {
	p := name
	if !strings.Contains(name, "/") {
		p = ResolveBare(name)
	}
	if p == "" || !filepath.IsAbs(p) {
		return ""
	}
	return filepath.Base(resolve(p))
}

// targetDangerous classifies the file a name runs, not only the name: a link to a multi-call
// binary, to a wrapper, or to a dangerous program is dangerous as that program would be. argv
// is normalized (wrappers stripped), so argv[0] is not a wrapper by name.
func targetDangerous(argv []string) bool {
	tb := targetName(argv[0])
	if tb == "" {
		return false
	}
	if multiCall[tb] {
		return true
	}
	if _, isWrap, _ := wrapperSkip(tb, argv[1:]); isWrap {
		return true
	}
	return dangerous(append([]string{tb}, argv[1:]...))
}

// dangerous is the built-in tier 3 floor: it holds even if the policy file is edited.
func dangerous(argv []string) bool {
	base := filepath.Base(argv[0])
	args := argv[1:]
	switch {
	case base == "rm":
		return hasFlag(args, "rR", "recursive")
	case base == "chown" || base == "chmod":
		return hasFlag(args, "R", "recursive")
	case base == "find":
		for _, a := range args {
			if contains([]string{"-exec", "-execdir", "-ok", "-okdir", "-delete"}, a) {
				return true
			}
		}
		return false
	case base == "dd", strings.HasPrefix(base, "mkfs"),
		base == "sudo", base == "su", base == "pkexec", base == "passwd", base == "usermod", base == "visudo":
		return true
	case base == "powermode":
		// only the exact argv of a tier-1 mode is allowed through; everything else (turbo included,
		// extra operands, no operand) is tier 3
		return !(len(args) == 1 && (args[0] == "silent" || args[0] == "default" || args[0] == "status"))
	case base == "systemctl":
		return systemctlDangerous(args)
	case inlineRunner.MatchString(base):
		return true
	case base == "tar":
		return tarDangerous(args)
	case base == "zip":
		for _, a := range args {
			if strings.HasPrefix(a, "-T") {
				return true
			}
		}
		return false
	case base == "sed":
		return sedDangerous(args)
	case contains(launchers, base):
		return true
	case interpreter.MatchString(base):
		// Inline code (-c, -e, -r) anywhere in argv, reading stdin (-, -s), or no script at all
		// is tier 3. Only a plain script argument is left to the ask tier.
		script := false
		for _, a := range args {
			switch {
			case a == "-" || a == "-s":
				return true
			case strings.HasPrefix(a, "--") || a == "--":
			case strings.HasPrefix(a, "-"):
				if strings.ContainsAny(a[1:], "cesr") {
					return true
				}
			default:
				script = true
			}
		}
		return !script
	}
	return false
}

// hasFlag reports whether args carry any of the short option letters (combined clusters like
// -Rf included) or the long option longName, which may be abbreviated to at least three
// characters, with or without =value.
func hasFlag(args []string, letters, longName string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if strings.HasPrefix(a, "--") {
			name := strings.SplitN(a, "=", 2)[0]
			if len(name) >= 3 && strings.HasPrefix("--"+longName, name) {
				return true
			}
			continue
		}
		if strings.HasPrefix(a, "-") && strings.ContainsAny(a[1:], letters) {
			return true
		}
	}
	return false
}

// normalize strips wrapper commands (env, nice, timeout, busybox, ...) so the command that
// actually runs is classified. ok is false when a wrapper uses an option this does not know:
// the caller then treats the request as tier 3.
func normalize(argv []string) ([]string, bool) {
	a := argv
	for len(a) > 0 {
		skip, isWrap, ok := wrapperSkip(filepath.Base(a[0]), a[1:])
		if !isWrap {
			break
		}
		if !ok || 1+skip >= len(a) {
			return nil, false
		}
		a = a[1+skip:]
	}
	if len(a) > 0 && strings.HasPrefix(a[0], "-") {
		return nil, false
	}
	return a, true
}

// wrapperSkip returns how many tokens after the wrapper name belong to the wrapper, whether
// base is a wrapper at all, and whether its options were all understood.
func wrapperSkip(base string, rest []string) (int, bool, bool) {
	switch base {
	case "env":
		i := 0
		for i < len(rest) {
			t := rest[i]
			switch {
			case strings.Contains(t, "=") && !strings.HasPrefix(t, "-"):
				// an assignment changes what runs (PATH, LD_PRELOAD): not understood
				return i, true, false
			case t == "-i" || t == "-0" || t == "--ignore-environment" || t == "--null" || t == "-":
				i++
			case t == "-u":
				i += 2
			case strings.HasPrefix(t, "-"):
				return i, true, false
			default:
				return i, true, true
			}
		}
		return i, true, true
	case "nice":
		return scanWrapper(rest, []string{"-n"}, nil), true, true
	case "ionice":
		return scanWrapper(rest, []string{"-c", "-n", "-p", "-P", "-u"}, []string{"-t"}), true, true
	case "taskset":
		n, ok := scanWrapperOK(rest, []string{"-c", "--cpu-list"}, nil)
		if !ok {
			return n, true, false
		}
		if !containsAny(rest[:n], "-c", "--cpu-list") {
			n++ // the CPU mask
		}
		return n, true, true
	case "timeout":
		n, ok := scanWrapperOK(rest, []string{"-s", "-k"}, []string{"-v", "--verbose", "--preserve-status", "--foreground"})
		return n + 1, true, ok // the duration
	case "stdbuf":
		n, ok := scanWrapperOK(rest, []string{"-i", "-o", "-e"}, nil)
		return n, true, ok
	case "chrt":
		n, ok := scanWrapperOK(rest, nil, []string{"-f", "-o", "-r", "-b", "-i", "-m"})
		return n + 1, true, ok // the priority
	case "setsid":
		n, ok := scanWrapperOK(rest, nil, []string{"-c", "-f", "-w"})
		return n, true, ok
	case "command":
		n, ok := scanWrapperOK(rest, nil, []string{"-p"})
		return n, true, ok
	case "exec":
		n, ok := scanWrapperOK(rest, []string{"-a"}, []string{"-c", "-l"})
		return n, true, ok
	case "ai-run", "unbuffer":
		n, ok := scanWrapperOK(rest, nil, nil)
		return n, true, ok
	}
	return 0, false, false
}

// scanWrapper is scanWrapperOK for wrappers where unknown options are harmless to skip.
func scanWrapper(rest, valued, bools []string) int {
	n, _ := scanWrapperOK(rest, valued, bools)
	return n
}

// scanWrapperOK skips leading options: valued ones take the next token, bools stand alone.
// Any other option is not understood (ok=false). It stops at the first non-option token.
func scanWrapperOK(rest, valued, bools []string) (int, bool) {
	i := 0
	for i < len(rest) {
		t := rest[i]
		if t == "-" || !strings.HasPrefix(t, "-") {
			return i, true
		}
		switch {
		case contains(valued, t):
			if i+1 >= len(rest) {
				return len(rest), false // a valued option with no value: not understood
			}
			i += 2
		case contains(bools, t):
			i++
		default:
			return i, false
		}
	}
	return i, true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func containsAny(list []string, names ...string) bool {
	for _, n := range names {
		if contains(list, n) {
			return true
		}
	}
	return false
}

var (
	reAlwaysOpen  = regexp.MustCompile(`^\s*always\s*=\s*\[`)
	reAlwaysEmpty = regexp.MustCompile(`^\s*always\s*=\s*\[\s*\](\s*#.*)?$`)
)

// AppendAlways adds pat to the always list of the policy file, with a comment, keeping the rest
// of the file as it is. The result is parsed before anything is written. Adding an existing
// pattern is a no-op.
func AppendAlways(path string, pat Pattern, comment string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cur, err := parse(string(b))
	if err != nil {
		return fmt.Errorf("refusing to edit a policy that does not parse: %w", err)
	}
	for _, a := range cur.Always {
		if a.Raw == pat.Raw {
			return nil
		}
	}
	if err := roundTrip(pat); err != nil {
		return err
	}
	quoted, err := tomlQuote(pat.Raw)
	if err != nil {
		return err
	}
	line := quoted + ","
	if comment != "" {
		line += " # " + strings.NewReplacer("\r", " ", "\n", " ").Replace(comment)
	}
	text, err := insertAlways(string(b), line)
	if err != nil {
		return err
	}
	if _, err := parse(text); err != nil {
		return fmt.Errorf("refusing to write, result would not parse: %w", err)
	}
	return writeAtomic(path, text)
}

// tomlQuote renders s as a TOML basic string, using the TOML encoder itself.
func tomlQuote(s string) (string, error) {
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(struct {
		V string `toml:"v"`
	}{s}); err != nil {
		return "", err
	}
	return strings.TrimPrefix(strings.TrimSpace(buf.String()), "v = "), nil
}

// RemoveAlways deletes the always entry equal to raw.
func RemoveAlways(path, raw string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cur, err := parse(string(b))
	if err != nil {
		return fmt.Errorf("refusing to edit a policy that does not parse: %w", err)
	}
	found := false
	for _, a := range cur.Always {
		if a.Raw == raw {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("%q is not in the always list", raw)
	}
	lines := strings.Split(string(b), "\n")
	open := findOpen(lines)
	if open < 0 {
		return fmt.Errorf("no always list in %s", path)
	}
	if strings.Contains(lines[open], "]") {
		// one-line array: rewrite it over several lines without raw
		var repl []string
		repl = append(repl, "always = [")
		for _, a := range cur.Always {
			if a.Raw == raw {
				continue
			}
			q, err := tomlQuote(a.Raw)
			if err != nil {
				return err
			}
			repl = append(repl, "  "+q+",")
		}
		repl = append(repl, "]")
		out := append(append(append([]string{}, lines[:open]...), repl...), lines[open+1:]...)
		return writeChecked(path, strings.Join(out, "\n"))
	}
	for i := open + 1; i < len(lines); i++ {
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "]") {
			break
		}
		code := lines[i]
		if k := strings.Index(code, "#"); k >= 0 {
			code = code[:k]
		}
		code = strings.TrimSuffix(strings.TrimSpace(code), ",")
		if s, err := strconv.Unquote(strings.TrimSpace(code)); err == nil && s == raw {
			lines = append(lines[:i], lines[i+1:]...)
			break
		}
	}
	return writeChecked(path, strings.Join(lines, "\n"))
}

// writeChecked parses text before replacing the file.
func writeChecked(path, text string) error {
	if _, err := parse(text); err != nil {
		return fmt.Errorf("refusing to write, result would not parse: %w", err)
	}
	return writeAtomic(path, text)
}

func findOpen(lines []string) int {
	for i, l := range lines {
		if reAlwaysOpen.MatchString(l) {
			return i
		}
	}
	return -1
}

func insertAlways(text, line string) (string, error) {
	lines := strings.Split(text, "\n")
	open := findOpen(lines)
	if open < 0 {
		for _, l := range lines {
			if strings.HasPrefix(l, "[") {
				return "", fmt.Errorf("cannot add an always key after a table header")
			}
		}
		return strings.TrimRight(text, "\n") + "\n\nalways = [\n  " + line + "\n]\n", nil
	}
	if reAlwaysEmpty.MatchString(lines[open]) {
		repl := []string{"always = [", "  " + line, "]"}
		out := append(append(append([]string{}, lines[:open]...), repl...), lines[open+1:]...)
		return strings.Join(out, "\n"), nil
	}
	if strings.Contains(lines[open], "]") {
		return "", fmt.Errorf("always is a one-line array; rewrite it over several lines first")
	}
	close := -1
	for i := open + 1; i < len(lines); i++ {
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "]") {
			close = i
			break
		}
	}
	if close < 0 {
		return "", fmt.Errorf("always array is not closed")
	}
	if close-1 > open {
		lines[close-1] = withComma(lines[close-1])
	}
	out := append(append(append([]string{}, lines[:close]...), "  "+line), lines[close:]...)
	return strings.Join(out, "\n"), nil
}

// withComma makes sure an array element line ends with a comma before any comment.
func withComma(l string) string {
	code, com := l, ""
	if k := strings.Index(l, "#"); k >= 0 {
		code, com = l[:k], l[k:]
	}
	code = strings.TrimRight(code, " \t")
	if code == "" || strings.HasSuffix(code, ",") || strings.HasSuffix(code, "[") {
		return l
	}
	code += ","
	if com != "" {
		return code + " " + com
	}
	return code
}

func writeAtomic(path, text string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".policy-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), st.Mode().Perm()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
