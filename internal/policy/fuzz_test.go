package policy

import (
	"strings"
	"sync"
	"testing"
)

var (
	fuzzPolicyOnce sync.Once
	fuzzPolicy     *Policy
)

func fuzzSeed(t testing.TB) *Policy {
	t.Helper()
	fuzzPolicyOnce.Do(func() {
		p, err := Load(seedPath)
		if err != nil {
			t.Fatal(err)
		}
		fuzzPolicy = p
	})
	return fuzzPolicy
}

// Malformed wrapper use has no command after it: each must classify as tier 3 without a panic.
func TestMalformedWrappersDoNotPanic(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"taskset", "-c", "-c", "-c"},
		{"taskset", "-c"},
		{"timeout"},
		{"timeout", "-s"},
		{"timeout", "-k"},
		{"nice", "-n"},
		{"ionice", "-c"},
		{"chrt"},
		{"chrt", "-f"},
		{"stdbuf", "-o"},
		{"env", "-u"},
		{"exec", "-a"},
		{"setsid"},
		{"taskset", "-c", "0", "-c"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
}

// FuzzClassify: any argv (split on NUL) must classify and generalize without panicking.
func FuzzClassify(f *testing.F) {
	for _, s := range []string{
		"taskset\x00-c\x00-c\x00-c", "dnf\x00install\x00ripgrep", "env\x00FOO=1\x00rm\x00-rf\x00/",
		"tee\x00-a\x00/etc/sudoers.d/x", "systemctl\x00--now\x00restart\x00rootgated", "",
		"nice\x00-n\x00", "timeout\x00-k\x005\x00rm", "python3\x00-X\x00dev\x00-c\x00x",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		argv := strings.Split(s, "\x00")
		p := fuzzSeed(t)
		p.ClassifyIn(argv, "/home/test", "/")
		p.ClassifyIn(argv, "/home/test", "")
		GeneralizeIn(argv, "/home/test", "/")
	})
}
