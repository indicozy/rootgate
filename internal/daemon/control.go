package daemon

import (
	"fmt"
	"strings"
	"unicode"

	"rootgate/internal/audit"
	"rootgate/internal/policy"
	"rootgate/internal/proto"
)

// control answers the non-run requests from the CLI.
func (d *Daemon) control(m proto.Msg) proto.Msg {
	switch m.Type {
	case "list":
		return result(true, "", d.listLines())
	case "log":
		n := m.N
		if n <= 0 {
			n = 20
		}
		entries, err := d.log.Tail(n)
		if err != nil {
			return result(false, err.Error(), nil)
		}
		lines := make([]string, 0, len(entries))
		for _, e := range entries {
			lines = append(lines, formatEntry(e))
		}
		return result(true, "", lines)
	case "remove":
		if err := policy.RemoveAlways(d.cfg.PolicyPath, m.Pattern); err != nil {
			return result(false, err.Error(), nil)
		}
		if err := d.reload(); err != nil {
			return result(false, err.Error(), nil)
		}
		return result(true, "", []string{"removed: " + m.Pattern})
	case "reload":
		if err := d.reload(); err != nil {
			return result(false, err.Error(), nil)
		}
		return result(true, "", []string{"policy reloaded"})
	case "doctor":
		return d.doctor()
	}
	return result(false, "unknown request", nil)
}

func (d *Daemon) listLines() []string {
	p := d.policy()
	var lines []string
	for _, x := range p.Always {
		lines = append(lines, "tier 1  "+x.Raw)
	}
	for _, x := range p.NeverPromote {
		lines = append(lines, "tier 3  "+x.Raw)
	}
	for _, x := range p.Deny {
		lines = append(lines, "deny    "+x.Raw)
	}
	return lines
}

// doctor reports the facts a working setup needs. A line starting with FAIL means not ready.
func (d *Daemon) doctor() proto.Msg {
	p := d.policy()
	lines := []string{
		"ok rootgated is running",
		fmt.Sprintf("ok policy loaded: %d tier-1, %d tier-3, %d deny", len(p.Always), len(p.NeverPromote), len(p.Deny)),
	}
	n, active := d.brk.Status()
	switch {
	case active:
		lines = append(lines, "ok desk approver connected and active")
	case n == 0:
		lines = append(lines, "FAIL no desk approver connected (start rootgate-desk)")
	default:
		lines = append(lines, "FAIL desk approver connected but not active (screen locked or away)")
	}
	return result(true, "", lines)
}

func formatEntry(e audit.Entry) string {
	exit := "-"
	if e.Exit != nil {
		exit = fmt.Sprint(*e.Exit)
	}
	return fmt.Sprintf("%d %s tier=%d answer=%s channel=%s exit=%s reason=%s uid=%d cwd=%s argv=%s",
		e.ID, e.Time.Format("2006-01-02 15:04:05"), e.Tier, orDash(escapeLog(e.Answer)), orDash(escapeLog(e.Channel)), exit,
		orDash(escapeLog(e.Reason)), e.UID, orDash(escapeLog(e.Cwd)), escapeLog(strings.Join(e.Argv, " ")))
}

// escapeLog shows s as it is: backslashes, control, format, private-use, surrogate and line or
// paragraph separator characters become escapes, so a log line cannot hide what ran.
func escapeLog(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs) || r == 0x2028 || r == 0x2029:
			if r <= 0xFFFF {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
