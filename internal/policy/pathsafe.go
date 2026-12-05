package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// cwdCommands read the working directory (build files, manifests, lock files): the same words
// mean something else in another directory, so they are never promoted.
var cwdCommands = map[string]bool{
	"make": true, "cmake": true, "ninja": true, "meson": true, "cargo": true, "go": true,
	"npm": true, "npx": true, "pnpm": true, "yarn": true,
}

var rePyVersioned = regexp.MustCompile(`^python[0-9.]*$`)

// packageFileSuffixes are the bundle, repo and image files a package manager installs from a file.
var packageFileSuffixes = []string{".rpm", ".deb", ".whl", ".flatpak", ".flatpakref", ".flatpakrepo", ".snap", ".appimage"}

// packageFileSuffix: a package argument with one of these is a file, not a package name. The test
// ignores case, so x.AppImage and x.appimage are both files.
func packageFileSuffix(a string) bool {
	low := strings.ToLower(a)
	for _, s := range packageFileSuffixes {
		if strings.HasSuffix(low, s) {
			return true
		}
	}
	return false
}

// cwdSensitive refuses a command that reads the working directory or names a relative path.
// argv is the normalized command.
func cwdSensitive(argv []string, cwd string) error {
	base := filepath.Base(argv[0])
	args := argv[1:]
	switch {
	case cwdCommands[base]:
		return errCwd(base + " reads files in the working directory")
	case strings.HasPrefix(base, "pip"):
		return errCwd(base + " reads the working directory")
	case rePyVersioned.MatchString(base) && contains(args, "-m"):
		return errCwd(base + " -m reads the working directory")
	case base == "dnf" || base == "rpm":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if packageFileSuffix(a) {
				return errCwd(base + " " + a + " is a package file, so it names a file")
			}
			if cwd != "" && exists(filepath.Join(cwd, a)) {
				return errCwd(base + " " + a + " names a file in the working directory")
			}
		}
	}
	for _, a := range argv {
		v := a
		if i := strings.Index(a, "="); i >= 0 {
			v = a[i+1:]
		}
		if v == "." || v == ".." || (strings.Contains(v, "/") && !strings.HasPrefix(v, "/")) {
			return errCwd(a + " is a relative path, so it depends on the working directory")
		}
	}
	return nil
}

// userControlled is the one predicate for a path a non-root user controls: the name itself is owned by a
// non-root uid (lstat, so a symlink's own owner counts), or the file it resolves to is, or a directory on
// the way to it is writable by a non-root uid (writableChain). A root-owned file at mode 0644 under a
// root-owned chain is not controlled; a user-owned file is, whatever its mode.
func userControlled(abs string, writableChain func(string) bool) bool {
	if ls, err := os.Lstat(abs); err == nil && uidOf(ls) != 0 {
		return true
	}
	r := resolve(abs)
	if st, err := os.Stat(r); err == nil && uidOf(st) != 0 {
		return true
	}
	return writableChain(r)
}

// writablePaths refuses promotion when UserPaths names any path operand: a path, or a directory on
// the way to it, that a non-root user can write.
func writablePaths(argv []string, cwd string) error {
	if p := userPathOperands(argv, cwd); len(p) > 0 {
		return errCwd("a path on the way to " + p[0] + " can be written by a user, so root would run whatever that user does there")
	}
	return nil
}

// UserPaths lists, as absolute paths, the path operands of argv that a non-root user can change:
// the path itself, or a directory above it up to /, is writable by a non-root uid. A destination
// that does not exist yet counts through its nearest existing ancestor. Root-owned paths in
// root-owned directories are not listed. Options, the mode of chmod and the names of table commands
// (dnf, systemctl, flatpak) are not paths. A relative name needs a cwd to be located.
func UserPaths(argv []string, cwd string) []string {
	norm, ok := normalize(argv)
	if !ok || len(norm) == 0 {
		norm = argv
	}
	return userPathOperands(norm, cwd)
}

// userPathOperands is UserPaths for argv already normalized. A bare name that does not exist yet is
// a path (a destination such as out in cp -r tree out), except for a table command's words and
// chmod's mode.
func userPathOperands(argv []string, cwd string) []string {
	if len(argv) == 0 {
		return nil
	}
	base := filepath.Base(argv[0])
	_, table := verbTable[base]
	var out []string
	seen := map[string]bool{}
	for _, a := range argv[1:] {
		for _, c := range candidates(a) {
			if strings.HasPrefix(c, "-") && !strings.Contains(c, "/") {
				continue // an option
			}
			abs := c
			if !filepath.IsAbs(c) {
				if cwd == "" {
					continue
				}
				abs = filepath.Join(cwd, c)
			}
			if !strings.Contains(c, "/") && !exists(abs) && (table || (base == "chmod" && reMode.MatchString(c))) {
				continue // a package, unit or mode word, not a file yet
			}
			if userControlled(abs, chainWritable) && !seen[abs] {
				seen[abs] = true
				out = append(out, abs)
			}
		}
	}
	return out
}

// candidates are the argument itself and the value after '=' (--opt=value, if=/dev/x).
func candidates(a string) []string {
	out := []string{a}
	if i := strings.Index(a, "="); i >= 0 && i+1 < len(a) {
		out = append(out, a[i+1:])
	}
	return out
}

// chainWritable: the path, or its nearest existing ancestor, or any directory above it, is
// writable by a non-root uid.
func chainWritable(p string) bool {
	for !exists(p) {
		parent := filepath.Dir(p)
		if parent == p {
			return true
		}
		p = parent
	}
	for {
		st, err := os.Stat(p)
		if err != nil || writableByNonRoot(st) {
			return true
		}
		if p == "/" {
			return false
		}
		p = filepath.Dir(p)
	}
}

// writableByNonRoot: a non-root owner can always chmod its file, so any non-root owner counts;
// group write counts when the group is not root; world write always counts.
func writableByNonRoot(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	m := st.Mode().Perm()
	if sys.Uid != 0 {
		return true
	}
	if sys.Gid != 0 && m&0o020 != 0 {
		return true
	}
	return m&0o002 != 0
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

type refusal string

func (r refusal) Error() string { return string(r) }

func errCwd(why string) error { return refusal(why) }

// RootOwnedPath reports whether p is an absolute path, without .., to a root-owned file whose
// directories, up to /, a non-root user cannot write. Only such a binary may be named by its path.
func RootOwnedPath(p string) bool {
	if !filepath.IsAbs(p) || strings.Contains(p, "..") {
		return false
	}
	r := resolve(p)
	st, err := os.Stat(r)
	if err != nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != 0 {
		return false
	}
	return !chainWritable(r)
}

// symlinkRefused: an argument that is a symlink, a dangling one, or reached through a symlink a
// non-root user owns. A bare name is checked as itself in the cwd (not its parents, which are the
// cwd's own business); a path is checked component by component. A path with .. is refused.
func symlinkRefused(argv []string, cwd string) bool {
	for _, a := range argv {
		for _, c := range candidates(a) {
			abs := c
			if !filepath.IsAbs(c) {
				if cwd == "" {
					continue
				}
				abs = filepath.Join(cwd, c)
			}
			if hasSymlink(abs, strings.Contains(c, "/")) {
				return true
			}
		}
	}
	return false
}

func hasSymlink(p string, walk bool) bool {
	if strings.Contains(p, "..") {
		return true
	}
	if !walk {
		ls, err := os.Lstat(p)
		return err == nil && ls.Mode()&os.ModeSymlink != 0
	}
	names := strings.Split(strings.Trim(p, "/"), "/")
	cur := "/"
	for i, name := range names {
		if name == "" || name == "." {
			continue
		}
		cur = filepath.Join(cur, name)
		ls, err := os.Lstat(cur)
		if err != nil {
			return false // nothing below a missing component exists yet
		}
		if ls.Mode()&os.ModeSymlink != 0 {
			if i == len(names)-1 || uidOf(ls) != 0 {
				return true
			}
		}
	}
	return false
}

func uidOf(st os.FileInfo) int {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(sys.Uid)
	}
	return -1
}

// Snapshot describes what each path-like argument names right now: for the lexical path, its kind,
// identity, size and mtime (and link target), and for its resolved target the same. The daemon
// compares snapshots taken at classification and just before exec.
func Snapshot(argv []string, cwd string) []string {
	var out []string
	// the binary that runs is part of what was approved: its identity and ownership
	for _, a := range []string{argv[0], normalizedArgv0(argv)} {
		if p := ResolveBare(a); p != "" {
			out = append(out, "binary "+describe(p))
		}
	}
	for _, a := range argv {
		for _, c := range candidates(a) {
			abs := c
			if !filepath.IsAbs(c) {
				if cwd == "" {
					continue
				}
				abs = filepath.Join(cwd, c)
			}
			out = append(out, describe(abs))
		}
	}
	return out
}

func describe(p string) string {
	ls, err := os.Lstat(p)
	if err != nil {
		return p + " absent"
	}
	s := p + " " + identOf(ls)
	if ls.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(p)
		s += " -> " + target
	}
	if st, err := os.Stat(p); err == nil {
		s += " resolves " + resolve(p) + " " + identOf(st)
	} else {
		s += " resolves " + resolve(p) + " absent"
	}
	return s
}

func identOf(st os.FileInfo) string {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return st.Mode().String()
	}
	// ctime cannot be set by a writer: it moves on any write or attribute change, even when the
	// mtime is restored afterwards
	return fmt.Sprintf("%s dev=%d ino=%d uid=%d gid=%d size=%d mtime=%d ctime=%d.%09d",
		st.Mode(), sys.Dev, sys.Ino, sys.Uid, sys.Gid, st.Size(), st.ModTime().UnixNano(),
		int64(sys.Ctim.Sec), int64(sys.Ctim.Nsec))
}

// SecureDirs is the fixed PATH a bare command name is looked up on, in order. The daemon, the
// classifier and the snapshot all use this one resolver. Tests may replace it.
var SecureDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// ResolveBare returns the file a bare command name runs on SecureDirs, or "" if none.
func ResolveBare(name string) string {
	if name == "" || strings.Contains(name, "/") {
		return ""
	}
	for _, dir := range SecureDirs {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// normalizedArgv0 is argv[0] after wrappers are stripped ("" if there is none).
func normalizedArgv0(argv []string) string {
	if norm, ok := normalize(argv); ok && len(norm) > 0 {
		return norm[0]
	}
	return ""
}

// FileIdent is the identity of a file as the snapshot records it (for descriptors and paths alike).
func FileIdent(st os.FileInfo) string { return identOf(st) }

// Unwrap returns argv with its wrapper commands stripped, as classification sees it.
func Unwrap(argv []string) []string {
	norm, ok := normalize(argv)
	if !ok {
		return nil
	}
	return norm
}
