package cli

import (
	"fmt"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/verify"
)

// Global options, accepted anywhere on the command line and removed before
// the subcommand sees its arguments.
const (
	// optJSON writes the JSON line even when stdout is a terminal.
	optJSON = "--json"
	// optVerbose shows the technical detail in a terminal.
	optVerbose = "--verbose"
)

// options are the global options of one run.
type options struct {
	json, verbose bool
}

// splitOptions removes the global options from args.
func splitOptions(args []string) ([]string, options) {
	var o options
	rest := make([]string, 0, len(args))
	for _, a := range args {
		switch a {
		case optJSON:
			o.json = true
		case optVerbose:
			o.verbose = true
		default:
			rest = append(rest, a)
		}
	}
	return rest, o
}

// mode says how a run is written out.
type mode struct {
	// human: stdout is a terminal and --json was not given, so a person
	// reads it.
	human bool
	// verbose: --verbose was given.
	verbose bool
}

// humanText is what a person sees in a terminal, all on stdout:
//
//	✓ <label>: <meaning>
//	<lines of the subcommand>
//	<notes>
//	<usage text>
//	Next step: <next step>
//	Detail:                       (with --verbose, or for INVALID_ARGUMENT)
//	  <detail>
//	(result code <CODE>…)
//
// All of it is in English, from the CLI text of the registry.
//
// A plain result shows only its lines and the usage text. The technical
// detail is left out unless asked for; the last line then says where it
// is, install.log or --verbose, unless the lines already say what it says.
func humanText(res Result, usageText string, verbose bool) string {
	var b strings.Builder
	line := func(s string) {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	if res.Plain {
		for _, l := range res.Lines {
			line(l)
		}
		b.WriteString(usageText)
		return b.String()
	}
	e, _ := codes.Lookup(res.Code)
	mark := "✗"
	if e.Exit == codes.ExitSuccess {
		mark = "✓"
	}
	line(fmt.Sprintf("%s %s: %s", mark, e.CLI.Label, e.CLI.Meaning))
	for _, l := range res.Lines {
		line(l)
	}
	for _, n := range res.Notes {
		line(n)
	}
	b.WriteString(usageText)
	next := e.CLI.NextStep
	if res.NextStep != "" {
		next = res.NextStep
	}
	line("Next step: " + next)
	shown := res.Detail != "" && (verbose || res.Code == codes.InvalidArgument)
	if shown {
		line("Detail:")
		for _, d := range strings.Split(res.Detail, "\n") {
			line("  " + d)
		}
	}
	switch {
	case res.Detail == "" || shown || res.DetailInLines:
		line(fmt.Sprintf("(result code %s)", res.Code))
	case res.LogPath != "":
		line(fmt.Sprintf("(result code %s; details in %s)", res.Code, res.LogPath))
	default:
		line(fmt.Sprintf("(result code %s; add %s for details)", res.Code, optVerbose))
	}
	return b.String()
}

// scriptText is stderr when stdout is not for a person: the notes and the
// detail, the usage text, and the registry's explanation and next step.
func scriptText(res Result, usageText string) string {
	var b strings.Builder
	var reason []string
	for _, l := range append(append([]string(nil), res.Notes...), res.Detail) {
		if l != "" {
			reason = append(reason, l)
		}
	}
	if len(reason) > 0 {
		fmt.Fprintf(&b, "remotecc: %s\n", strings.Join(reason, "\n"))
	}
	b.WriteString(usageText)
	b.WriteString(explanation(res.Code))
	return b.String()
}

// text returns v as a non-empty string for a terminal line.
func text(v any) (string, bool) {
	var s string
	switch v := v.(type) {
	case string:
		s = v
	case *string:
		if v != nil {
			s = *v
		}
	case codes.Code:
		s = string(v)
	case fmt.Stringer:
		s = v.String()
	}
	return s, s != ""
}

// fieldLines returns "<label>: <value>" for each field of names that fields
// holds as a non-empty string.
func fieldLines(fields map[string]any, names ...[2]string) []string {
	var out []string
	for _, n := range names {
		if s, ok := text(fields[n[0]]); ok {
			out = append(out, n[1]+": "+s)
		}
	}
	return out
}

// workspaceFields are the fields that say where the workspace is.
var workspaceFields = [][2]string{{"vm_hostname", "Workspace"}, {"desktop_url", "Remote desktop"}}

// installLines are the terminal lines of an install result.
func installLines(code codes.Code, fields map[string]any) []string {
	var out []string
	if s, ok := text(fields["command"]); ok {
		out = append(out, "Run: "+s)
	}
	if c, ok := fields["candidates"].([]string); ok && len(c) > 0 {
		out = append(out, "Device bundles found:")
		for _, n := range c {
			out = append(out, "  "+n)
		}
	}
	out = append(out, fieldLines(fields, append([][2]string{{"registered_user", "Employee"}}, workspaceFields...)...)...)
	if code == codes.InstalledVerifyFailed {
		c, _ := fields["verify"].(codes.Code)
		if e, ok := codes.Lookup(c); ok {
			out = append(out, fmt.Sprintf("Connection check: %s (%s): %s", e.CLI.Label, e.Code, e.CLI.Meaning), "What to do: "+e.CLI.NextStep)
		} else if s, ok := text(fields["verify"]); ok {
			out = append(out, "Connection check: "+s)
		}
	}
	return out
}

// checkNames are the names of the verify checks in a terminal.
var checkNames = map[verify.Check]string{
	verify.CheckDaemon:    "daemon",
	verify.CheckTunnel:    "tunnel",
	verify.CheckHandshake: "handshake",
	verify.CheckTLSPin:    "certificate",
	verify.CheckSSH:       "ssh",
	verify.CheckWorkspace: "workspace",
}

// stateMarks are the outcomes of a check in a terminal.
var stateMarks = map[verify.State]string{
	verify.StateOK:      "✓",
	verify.StateFailed:  "✗",
	verify.StateSkipped: "–",
}

// verifyLines are the terminal lines of a verify result: one line with every
// check, then where the workspace is.
func verifyLines(results []verify.Result, fields map[string]any) []string {
	var out []string
	if len(results) > 0 {
		parts := make([]string, 0, len(results))
		for _, r := range results {
			name, ok := checkNames[r.Check]
			if !ok {
				name = string(r.Check)
			}
			mark, ok := stateMarks[r.State]
			if !ok {
				mark = string(r.State)
			}
			parts = append(parts, name+" "+mark)
		}
		out = append(out, "Checks: "+strings.Join(parts, " · "))
	}
	return append(out, fieldLines(fields, workspaceFields...)...)
}

// tunnelNames are the tunnel states in a terminal.
var tunnelNames = map[control.TunnelState]string{
	control.TunnelStateUp:         "up",
	control.TunnelStateConnecting: "connecting",
	control.TunnelStateDown:       "down",
}

// routeText is the selected route, with the one that carries the traffic
// while that is another.
func routeText(s control.StatusData) string {
	selected, _ := text(s.Route)
	active, _ := text(s.RouteActive)
	switch {
	case selected == "":
		return "none"
	case active == "" || active == selected:
		return selected
	}
	return fmt.Sprintf("%s (active: %s)", selected, active)
}

// statusLines are the terminal lines of a status result.
func statusLines(version string, s control.StatusData) []string {
	orNone := func(p *string) string {
		if p == nil || *p == "" {
			return "none"
		}
		return *p
	}
	tunnel, ok := tunnelNames[s.Tunnel]
	if !ok {
		tunnel = string(s.Tunnel)
	}
	auto := "off"
	if s.AutoCheck {
		auto = "on"
	}
	lines := []string{
		"Tunnel: " + tunnel,
		"Last handshake: " + orNone(s.LastHandshake),
		"Route: " + routeText(s),
		"Auto check: " + auto,
	}
	if p := verify.UpdateProblem(s); p != "" {
		e, _ := codes.Lookup(p)
		lines = append(lines, fmt.Sprintf("Last update: %s (%s)", e.CLI.Label, p))
	}
	return append(lines,
		"Workspace: "+orNone(s.VMHostname),
		"Remote desktop: "+orNone(s.DesktopURL),
		"Device: "+orNone(s.DeviceID),
		fmt.Sprintf("Version: client %s, daemon %s", version, s.Version),
	)
}

// logLines are the lines of the log as they are shown, never nil. What was
// cut says so.
func logLines(lines []control.LogLine) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if l.Truncated {
			l.Text += "… [truncated]"
		}
		out = append(out, l.Text)
	}
	return out
}

// What status --logs says when it did not get all of the log.
const (
	noteLogsCut = "The log is not complete: the daemon stopped sending it after the lines shown."
	nextLogsCut = "Run remotecc status --logs again."
	noteNoLogs  = "The daemon did not send its log. A daemon older than this program may not have the command for it."
	nextNoLogs  = "Run remotecc status --logs again; if the versions of client and daemon differ, run sudo remotecc install first."
)

// What check-update and apply-update say. %s is the version of the update.
const (
	linePending    = "Update ready to install: v%s (with remotecc apply-update)"
	lineNoPending  = "No update is waiting to be installed."
	nextApply      = "Run remotecc apply-update to install the update; the connection is interrupted, usually for a few seconds and for about 4 minutes at most."
	noteNoPending  = "Whether an update is waiting to be installed could not be read. Run remotecc check-update again."
	noteRestarting = "Switched to v%s; the daemon is restarting."
	nextRestarting = "Run remotecc status after about two minutes to see the final result."
	noteNoAnswer   = "The daemon took the command but its answer did not arrive; the update may still be in progress. See remotecc status."
)

// Terminal lines for results whose detail a person must act on.
const (
	lineDaemonByHand = "The daemon is run by the system service, not by hand. To install or repair it: sudo remotecc install"
	lineNotRoot      = "Do not use sudo: run it as the registered employee."
	lineNotInstalled = "remotecc is not installed on this computer yet: run sudo remotecc install first."
)

// What entering the workspace shows when there is no mosh. The prompt has no
// line end: the answer follows it.
const (
	textNoMosh = "mosh is not installed. To install it with Homebrew: brew install mosh\n"
	promptSSH  = "Press Enter to enter the workspace with ssh instead, or type q and press Enter to quit: "
)
