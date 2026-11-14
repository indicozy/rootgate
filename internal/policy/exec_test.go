package policy

import "testing"

// The binary that runs must be the binary that was classified. Probes that ran user code as root
// at tier 1: a relative or user-owned argv[0], a PATH assignment or LD_PRELOAD given to env.
func TestExecProbesNotTier1(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"/home/u/bin/env", "powermode", "silent"},
		{"env", "PATH=/u", "powermode", "silent"},
		{"./env", "powermode", "silent"},
		{"env", "LD_PRELOAD=x", "powermode", "silent"},
		{"/home/u/bin/powermode", "silent"},
		{"/tmp/x/powermode", "silent"},
		{"./powermode", "silent"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got == TierAlways {
			t.Errorf("Classify(%q) = tier 1: it would run unprompted", argv)
		}
	}
}

// A wrapped command is at best tier 2, whatever it is: wrappers are stripped for tier-3 detection
// only.
func TestWrapperNeverGrantsTier1(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"nice", "powermode", "silent"},
		{"timeout", "5", "powermode", "silent"},
		{"/usr/bin/nice", "powermode", "silent"},
		{"ionice", "-c", "3", "powermode", "silent"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAsk {
			t.Errorf("Classify(%q) = %v, want 2 (a wrapper never grants tier 1)", argv, got)
		}
	}
	if got, _ := p.Classify([]string{"powermode", "silent"}, "/home/test"); got != TierAlways {
		t.Errorf("unwrapped powermode silent = %v, want 1", got)
	}
}

// Environment assignments given to a wrapper change what runs: tier 3.
func TestEnvAssignmentIsTier3(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"env", "FOO=1", "powermode", "silent"},
		{"env", "LD_PRELOAD=x", "powermode", "silent"},
		{"env", "PATH=/u", "powermode", "silent"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
}

// powermode is tier 1 only for exactly one of silent, default or status; any other argv is tier 3.
func TestPowermodeExactArgv(t *testing.T) {
	p := seed(t)
	for _, argv := range [][]string{
		{"powermode", "silent"},
		{"powermode", "default"},
		{"powermode", "status"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlways {
			t.Errorf("Classify(%q) = %v, want 1", argv, got)
		}
	}
	for _, argv := range [][]string{
		{"powermode", "silent", "extra"},
		{"powermode", "default", "/x"},
		{"powermode"},
		{"powermode", "list"},
		{"powermode", "turbo"},
		{"powermode", "silent;", "id"},
	} {
		if got, _ := p.Classify(argv, "/home/test"); got != TierAlwaysAsk {
			t.Errorf("Classify(%q) = %v, want 3", argv, got)
		}
	}
}
