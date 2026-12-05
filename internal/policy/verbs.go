package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// verbKind says how a known subcommand's operands are kept in a promoted pattern.
type verbKind int

const (
	verbNoOperands verbKind = iota // takes no operands: literal options only
	verbPackages                   // operands are package names, kept as <pkg>...
	verbUnits                      // operands are unit names, kept literal; never the forbidden kinds
	verbCleanWords                 // operands are literal words from cleanWords
	verbRefuse                     // the verb is known, but its operands cannot be promoted
)

// cleanWords are the dnf clean targets allowed literally.
var cleanWords = []string{"all", "metadata", "packages", "dbcache", "expire-cache"}

var dnfVerbs = map[string]verbKind{
	"install": verbPackages, "remove": verbPackages, "reinstall": verbPackages, "upgrade": verbPackages,
	"update": verbPackages, "downgrade": verbPackages, "info": verbPackages, "list": verbPackages,
	"search": verbPackages, "provides": verbPackages, "repoquery": verbPackages,
	"check-update": verbNoOperands, "makecache": verbNoOperands, "repolist": verbNoOperands,
	"autoremove": verbNoOperands, "distro-sync": verbNoOperands,
	"clean":   verbCleanWords,
	"history": verbRefuse, "group": verbRefuse, "mark": verbRefuse,
}

// verbTable scopes the known subcommands to their command: a verb of one command is not exempt for
// another, and an unknown subcommand is refused by name.
var verbTable = map[string]map[string]verbKind{
	"dnf":       dnfVerbs,
	"dnf5":      dnfVerbs,
	"systemctl": {"start": verbUnits, "stop": verbUnits, "restart": verbUnits, "reload": verbUnits, "enable": verbUnits, "disable": verbUnits, "status": verbUnits, "is-active": verbUnits, "daemon-reload": verbNoOperands},
	"flatpak":   {"install": verbPackages, "update": verbPackages, "uninstall": verbPackages, "list": verbNoOperands},
}

// optionAllowlist is the only options a table command may carry into a promoted pattern. Each one is
// a plain flag; anything else (--setopt, -c, --config, --installroot, --repofrompath, --enablerepo,
// --forcearch, --user, ...) can change what the command does, so it is refused.
var optionAllowlist = map[string]map[string]bool{
	"dnf":       {"-y": true, "--assumeyes": true, "-q": true, "--quiet": true, "--refresh": true, "--best": true, "--nodocs": true, "--allowerasing": true},
	"systemctl": {"--now": true, "--no-block": true, "-q": true, "--quiet": true},
	"flatpak":   {"-y": true, "--noninteractive": true, "--system": true},
}

// checkOption refuses an option that is not on the command's allowlist, in plain words.
func checkOption(base, opt string) error {
	allowed := optionAllowlist[base]
	if base == "dnf5" {
		allowed = optionAllowlist["dnf"]
	}
	if allowed[opt] {
		return nil
	}
	shown := opt
	if i := strings.Index(opt, "="); i >= 0 {
		shown = opt[:i] + "=…"
	}
	return fmt.Errorf("option %s can change what %s does; it can't be allowed always", shown, base)
}

// pkgNameOK refuses a package operand that could mean a path rather than a package: "." and "..",
// and any entry in the request's working directory (lstat, so a symlink or a directory counts). An
// empty cwd has no entries to look at, so only the names are checked.
func pkgNameOK(a, cwd string) error {
	if a == "." || a == ".." {
		return fmt.Errorf("%q is a directory, not a package name", a)
	}
	if cwd != "" {
		if _, err := os.Lstat(filepath.Join(cwd, a)); err == nil || !os.IsNotExist(err) {
			return fmt.Errorf("%q names an entry in the working directory, so it could mean that file", a)
		}
	}
	return nil
}

// tableWords keeps the words of a table command after its name: leading options as they are, the
// subcommand, then its operands by the verb's kind. args is argv without the command name, and cwd
// is the request's working directory.
func tableWords(base string, args []string, cwd string) ([]Word, error) {
	var words []Word
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if err := checkOption(base, args[i]); err != nil {
			return nil, err
		}
		words = append(words, litWord(args[i]))
		i++
	}
	if i == len(args) {
		return words, nil // no subcommand: nothing more to keep
	}
	sub := args[i]
	kind, ok := verbTable[base][sub]
	if !ok {
		return nil, fmt.Errorf("%s is not a known %s subcommand", sub, base)
	}
	words = append(words, litWord(sub))
	prevPkg := false
	for _, a := range args[i+1:] {
		if strings.HasPrefix(a, "-") {
			if err := checkOption(base, a); err != nil {
				return nil, err
			}
			words = append(words, litWord(a))
			prevPkg = false
			continue
		}
		switch kind {
		case verbNoOperands:
			return nil, fmt.Errorf("%s %s takes no operands", base, sub)
		case verbRefuse:
			return nil, fmt.Errorf("%s %s operands cannot be allowed always", base, sub)
		case verbUnits:
			if forbiddenUnit(a) {
				return nil, fmt.Errorf("%q is a unit that is never allowed always", a)
			}
			words = append(words, litWord(a))
		case verbCleanWords:
			if !contains(cleanWords, a) {
				return nil, fmt.Errorf("%q is not a %s clean target", a, base)
			}
			words = append(words, litWord(a))
		case verbPackages:
			if !rePkg.MatchString(a) || strings.Contains(a, "/") || packageFileSuffix(a) {
				return nil, fmt.Errorf("%q is not a package name", a)
			}
			if err := pkgNameOK(a, cwd); err != nil {
				return nil, err
			}
			if !prevPkg {
				words = append(words, Word{kind: kPkg, variadic: true})
			}
			prevPkg = true
			continue
		}
		prevPkg = false
	}
	return words, nil
}
