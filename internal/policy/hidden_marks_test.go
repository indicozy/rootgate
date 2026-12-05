package policy

import "testing"

// Combining marks (Mn) and enclosing marks (Me) are hidden: they attach to the character before them
// and the dialog cannot show them honestly, so a request carrying one is never tier 1 or 2.
func TestCombiningAndEnclosingMarksAreHidden(t *testing.T) {
	for _, s := range []string{"é", "ä", "x⃝"} {
		if !hidden([]string{s}) {
			t.Errorf("hidden(%+q) = false, want true", s)
		}
	}
	if hidden([]string{"café", "ripgrep", "⚠"}) {
		t.Error("plain letters or a symbol were hidden")
	}
}

func TestMarkedArgvNeverTier1or2(t *testing.T) {
	p := seed(t)
	got, _ := p.Classify([]string{"powermode", "statuś"}, "/home/test")
	if got != TierAlwaysAsk {
		t.Errorf("argv with a combining mark = %v, want tier 3", got)
	}
}
