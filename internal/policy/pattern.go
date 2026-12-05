// Package policy holds rootgate's tier rules: argv patterns, the policy file and classification.
package policy

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// Tier is how a request is handled.
type Tier int

const (
	TierAlways    Tier = 1 // runs at once
	TierAsk       Tier = 2 // asks; "Allow always" can promote the pattern to tier 1
	TierAlwaysAsk Tier = 3 // asks every time, never promoted
	TierDeny      Tier = 4 // refused outright
)

func (t Tier) String() string {
	switch t {
	case TierAlways:
		return "always"
	case TierAsk:
		return "ask"
	case TierAlwaysAsk:
		return "always-ask"
	case TierDeny:
		return "deny"
	}
	return fmt.Sprintf("tier(%d)", int(t))
}

type kind int

const (
	kLit kind = iota
	kPkg
	kUnit
	kMode
	kPath
	kAny
)

// Word is one element of a pattern: a literal, or a typed placeholder.
type Word struct {
	kind     kind
	lit      string // kLit
	prefix   bool   // kLit on argv[0] written with a trailing '*': prefix match
	glob     string // kPath, may start with '~/' (home)
	variadic bool   // written as <placeholder>...: one or more arguments
}

// Pattern is an argv matcher such as "dnf install <pkg>...".
type Pattern struct {
	Words []Word
	Raw   string
}

var (
	rePkg  = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
	reUnit = regexp.MustCompile(`^[A-Za-z0-9@._:-]+$`)
	reMode = regexp.MustCompile(`^(?:[0-7]{3,4}|[ugoa]*[+-=][rwxXst]+)$`)
)

// ParsePattern parses a pattern string. Placeholders: <pkg> <unit> <mode> <any> <path:GLOB>.
// A placeholder followed by ... takes one or more arguments.
func ParsePattern(s string) (Pattern, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return Pattern{}, fmt.Errorf("empty pattern")
	}
	p := Pattern{Raw: strings.Join(fields, " ")}
	for i, f := range fields {
		if f == "..." {
			return Pattern{}, fmt.Errorf("%q: ... must follow a placeholder", s)
		}
		variadic := false
		if strings.HasSuffix(f, "...") {
			variadic = true
			f = strings.TrimSuffix(f, "...")
			if !(strings.HasPrefix(f, "<") && strings.HasSuffix(f, ">")) {
				return Pattern{}, fmt.Errorf("%q: ... must follow a placeholder", s)
			}
		}
		var w Word
		if strings.HasPrefix(f, "<") || strings.HasSuffix(f, ">") {
			if !(strings.HasPrefix(f, "<") && strings.HasSuffix(f, ">") && len(f) > 2) {
				return Pattern{}, fmt.Errorf("%q: malformed placeholder %q", s, f)
			}
			inner := f[1 : len(f)-1]
			switch {
			case inner == "pkg":
				w.kind = kPkg
			case inner == "unit":
				w.kind = kUnit
			case inner == "mode":
				w.kind = kMode
			case inner == "any":
				w.kind = kAny
			case strings.HasPrefix(inner, "path:"):
				g := strings.TrimPrefix(inner, "path:")
				if !(strings.HasPrefix(g, "/") || strings.HasPrefix(g, "~/")) {
					return Pattern{}, fmt.Errorf("%q: path glob %q must be absolute or start with ~/", s, g)
				}
				w.kind = kPath
				w.glob = g
			default:
				return Pattern{}, fmt.Errorf("%q: unknown placeholder <%s>", s, inner)
			}
		} else {
			if strings.ContainsAny(f, "<>") {
				return Pattern{}, fmt.Errorf("%q: stray angle bracket in %q", s, f)
			}
			if variadic {
				return Pattern{}, fmt.Errorf("%q: ... must follow a placeholder", s)
			}
			if n := strings.Count(f, "*"); n > 0 && (i != 0 || n > 1 || !strings.HasSuffix(f, "*")) {
				return Pattern{}, fmt.Errorf("%q: '*' is only allowed as a trailing wildcard on the command name", s)
			}
			w.kind = kLit
			w.lit = strings.TrimSuffix(f, "*")
			w.prefix = strings.HasSuffix(f, "*")
		}
		w.variadic = variadic
		p.Words = append(p.Words, w)
	}
	return p, nil
}

// env is what a match needs beyond argv: the owner's home for ~ and the cwd for relative paths.
type env struct {
	home, cwd  string
	failClosed bool // an unresolvable path counts as a match (deny and never_promote)
}

// Match reports whether argv matches the pattern. Relative path arguments never match a path placeholder.
func (p Pattern) Match(argv []string, home string) bool {
	return matchWords(p.Words, argv, env{home: home}, true)
}

// In block mode (deny, never_promote) option-looking args are skipped before every placeholder and
// at the end: a block pattern must not be dodged by an option in between. Literal words still
// match exactly. Allow mode does not skip options.
func matchWords(ws []Word, args []string, e env, first bool) bool {
	if e.failClosed {
		if len(ws) == 0 {
			return allOptions(args)
		}
		if ws[0].kind != kLit {
			args = skipOptions(args)
		}
	}
	if len(ws) == 0 {
		return len(args) == 0
	}
	w := ws[0]
	if !w.variadic {
		if len(args) == 0 || !w.one(args[0], e, first) {
			return false
		}
		return matchWords(ws[1:], args[1:], e, false)
	}
	for k := 1; k <= len(args); k++ {
		if e.failClosed && strings.HasPrefix(args[k-1], "-") {
			continue // an option inside a block pattern's variadic group
		}
		if !w.one(args[k-1], e, false) {
			return false
		}
		if matchWords(ws[1:], args[k:], e, false) {
			return true
		}
	}
	return false
}

func skipOptions(args []string) []string {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		args = args[1:]
	}
	return args
}

func allOptions(args []string) bool {
	return len(skipOptions(args)) == 0
}

func (w Word) one(a string, e env, first bool) bool {
	switch w.kind {
	case kLit:
		if first {
			cmp := a
			if !strings.Contains(w.lit, "/") {
				cmp = filepath.Base(a)
			}
			if w.prefix {
				return strings.HasPrefix(cmp, w.lit)
			}
			return cmp == w.lit
		}
		return a == w.lit
	case kPkg:
		if strings.HasPrefix(a, "-") || !rePkg.MatchString(a) || strings.Contains(a, "/") || packageFileSuffix(a) {
			return false
		}
		// a block pattern (deny, never_promote) still matches what it would block; an allow pattern
		// does not take a name that could mean a path in the cwd
		return e.failClosed || pkgNameOK(a, e.cwd) == nil
	case kUnit:
		return !strings.HasPrefix(a, "-") && reUnit.MatchString(a)
	case kMode:
		return reMode.MatchString(a)
	case kAny:
		return true
	case kPath:
		real, ok := realpath(a, e.cwd)
		if !ok {
			return e.failClosed
		}
		re := globRegexp(w.glob, e.home)
		if re == nil {
			return e.failClosed
		}
		return re.MatchString(real)
	}
	return false
}

// realpath resolves symlinks in p (relative to cwd). Paths that do not exist yet are resolved
// through their longest existing prefix.
func realpath(p, cwd string) (string, bool) {
	if !filepath.IsAbs(p) {
		if cwd == "" {
			return "", false
		}
		p = filepath.Join(cwd, p)
	}
	return resolve(p), true
}

func resolve(p string) string {
	rest := ""
	cur := p
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			if rest == "" {
				return r
			}
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// globRegexp turns a path glob into a regexp. ** matches across '/', * and ? do not.
// A glob ending in /** also matches the directory itself. A leading ~ is the owner's home.
func globRegexp(glob, home string) *regexp.Regexp {
	g := glob
	if g == "~" || strings.HasPrefix(g, "~/") {
		if home == "" {
			return nil
		}
		g = resolve(home) + g[1:]
	}
	suffix := ""
	if strings.HasSuffix(g, "/**") {
		g = strings.TrimSuffix(g, "/**")
		suffix = "(/.*)?"
	}
	var b strings.Builder
	b.WriteString("^")
	rs := []rune(g)
	for i := 0; i < len(rs); i++ {
		switch {
		case rs[i] == '*' && i+1 < len(rs) && rs[i+1] == '*':
			b.WriteString(".*")
			i++
		case rs[i] == '*':
			b.WriteString("[^/]*")
		case rs[i] == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(rs[i])))
		}
	}
	b.WriteString(suffix + "$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}
