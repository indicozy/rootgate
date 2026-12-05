package policy

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"unicode"
)

// operandsOK refuses a literal operand that is neither absolute nor a subcommand word of base, and
// the value of --opt=value when that value is not absolute. A subcommand word is exempt only for
// its own command (dnf install, systemctl restart); chmod's octal mode is exempt as a literal, so
// the promoted pattern keeps it exact. Typed placeholders are checked by type.
func operandsOK(words []Word, base string) error {
	firstOperand := true
	for i, w := range words {
		if w.kind != kLit || i == 0 {
			continue
		}
		a := w.lit
		if strings.HasPrefix(a, "-") {
			if j := strings.Index(a, "="); j >= 0 && j+1 < len(a) && !filepath.IsAbs(a[j+1:]) {
				return fmt.Errorf("%q is a relative name, so it could mean another file in another directory", a[j+1:])
			}
			continue
		}
		first := firstOperand
		firstOperand = false
		if first && base == "chmod" && reMode.MatchString(a) {
			continue
		}
		if !filepath.IsAbs(a) {
			return fmt.Errorf("%q is a relative name, so it could mean another file in another directory", a)
		}
	}
	return nil
}

// Generalize returns the narrowest pattern for an approved argv, used by "Allow always".
// It refuses (error) when a word kept literal would not survive as a literal, or when the
// rendered text does not re-parse to the same words; the caller then offers no "Allow always".
// The command name and option words stay literal. For dnf install/remove/reinstall the package
// operands become <pkg>..., and for systemctl start/stop/... the units become <unit>. Everything
// else stays literal, paths included. Wrappers are stripped first, so the pattern matches the
// command that actually runs. The result always matches the normalized argv it came from; the
// caller still has to check it with ClassifyIn, since tier 3 wins over any promoted pattern.
// GeneralizeIn returns the pattern for an approved argv made in cwd. Every operand must be
// absolute, typed (<pkg>, <unit>, <mode>), or a subcommand word, so nothing depends on the
// directory; an empty cwd is refused because nothing can then be checked.
func GeneralizeIn(argv []string, home, cwd string) (Pattern, error) {
	if cwd == "" {
		return Pattern{}, fmt.Errorf("the working directory is unknown")
	}
	norm, ok := normalize(argv)
	if !ok || len(norm) == 0 {
		return Pattern{}, fmt.Errorf("this command cannot be made a pattern")
	}
	if err := cwdSensitive(norm, cwd); err != nil {
		return Pattern{}, err
	}
	if err := writablePaths(norm, cwd); err != nil {
		return Pattern{}, err
	}
	if symlinkRefused(norm, cwd) {
		return Pattern{}, fmt.Errorf("a path is a symbolic link, and the file it leads to could change")
	}
	words := []Word{litWord(norm[0])}
	args := norm[1:]
	base := filepath.Base(norm[0])
	if _, table := verbTable[base]; table {
		// a known command: its subcommand and operands are checked by the verb table
		tw, err := tableWords(base, args, cwd)
		if err != nil {
			return Pattern{}, err
		}
		words = append(words, tw...)
	} else {
		for _, a := range args {
			words = append(words, litWord(a))
		}
		if err := operandsOK(words, base); err != nil {
			return Pattern{}, err
		}
	}
	for _, w := range words {
		if w.kind == kLit {
			if err := literalSafe(w.lit); err != nil {
				return Pattern{}, err
			}
		}
	}
	p := Pattern{Words: words, Raw: rawOf(words)}
	if err := roundTrip(p); err != nil {
		return Pattern{}, err
	}
	return p, nil
}

func litWord(a string) Word {
	return Word{kind: kLit, lit: a}
}

// literalSafe rejects a literal word that the pattern syntax would read as something else.
func literalSafe(a string) error {
	if a == "" || strings.HasSuffix(a, "...") || strings.HasPrefix(a, "=") || strings.ContainsAny(a, "<>*\"'#") {
		return fmt.Errorf("%q contains characters a pattern cannot hold", a)
	}
	for _, r := range a {
		if unicode.IsSpace(r) || !unicode.IsPrint(r) {
			return fmt.Errorf("%q contains characters a pattern cannot hold", a)
		}
	}
	return nil
}

// roundTrip checks that p.Raw parses back to exactly p.Words.
func roundTrip(p Pattern) error {
	back, err := ParsePattern(p.Raw)
	if err != nil {
		return fmt.Errorf("pattern %q does not parse: %w", p.Raw, err)
	}
	if !reflect.DeepEqual(back.Words, p.Words) {
		return fmt.Errorf("pattern %q does not round-trip", p.Raw)
	}
	return nil
}

// rawOf renders words back into pattern syntax.
func rawOf(words []Word) string {
	parts := make([]string, 0, len(words))
	for _, w := range words {
		var s string
		switch w.kind {
		case kLit:
			s = w.lit
			if w.prefix {
				s += "*"
			}
		case kPkg:
			s = "<pkg>"
		case kUnit:
			s = "<unit>"
		case kMode:
			s = "<mode>"
		case kAny:
			s = "<any>"
		case kPath:
			s = "<path:" + w.glob + ">"
		}
		if w.variadic {
			s += "..."
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

// forbiddenUnit: a unit that may never be promoted, even literally: user instances (user@...), and
// slices, scopes and targets, and any glob.
func forbiddenUnit(a string) bool {
	return strings.ContainsAny(a, "*?[") || strings.HasPrefix(a, "user@") ||
		strings.HasSuffix(a, ".target") || strings.HasSuffix(a, ".slice") || strings.HasSuffix(a, ".scope")
}

// AlwaysRefusal says, in plain words, why an "Allow always" cannot be offered for argv in cwd; ""
// means it can be.
func AlwaysRefusal(argv []string, home, cwd string) string {
	if _, err := GeneralizeIn(argv, home, cwd); err != nil {
		return err.Error()
	}
	return ""
}
