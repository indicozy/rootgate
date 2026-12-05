package policy

import "testing"

// A systemctl unit name in a promoted pattern is literal: approving a restart of one unit never
// approves another. The <unit> placeholder stays for hand-written policy.
func TestSystemctlUnitStaysLiteral(t *testing.T) {
	g, err := GeneralizeIn([]string{"systemctl", "restart", "tg-bridge.service"}, "/home/test", "/")
	if err != nil {
		t.Fatal(err)
	}
	if g.Raw != "systemctl restart tg-bridge.service" {
		t.Errorf("Raw = %q, want the unit literal", g.Raw)
	}
	if g.Match([]string{"systemctl", "restart", "other.service"}, "/home/test") {
		t.Error("a promoted restart of tg-bridge must not match another unit")
	}
}

// User instances, slices, scopes and targets are never promotable.
func TestSystemctlForbiddenUnitsNotPromotable(t *testing.T) {
	for _, unit := range []string{"user@1000.service", "user@*.service", "app.slice", "x.scope", "multi-user.target", "tg*"} {
		if _, err := GeneralizeIn([]string{"systemctl", "restart", unit}, "/home/test", "/"); err == nil {
			t.Errorf("unit %q must not be promotable", unit)
		}
	}
}
