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
//	✓ <label>：<meaning>
//	<lines of the subcommand>
//	<notes>
//	<usage text>
//	下一步：<next step>
//	详情：<detail>                 (with --verbose, or for INVALID_ARGUMENT)
//	（结果码 <CODE>…）
//
// A plain result shows only its lines and the usage text. The detail, in
// English, is left out unless asked for; the last line then says where it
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
	line(fmt.Sprintf("%s %s：%s", mark, e.Label, e.Meaning))
	for _, l := range res.Lines {
		line(l)
	}
	for _, n := range res.Notes {
		line(n)
	}
	b.WriteString(usageText)
	line("下一步：" + e.NextStep)
	shown := res.Detail != "" && (verbose || res.Code == codes.InvalidArgument)
	if shown {
		line("详情：")
		for _, d := range strings.Split(res.Detail, "\n") {
			line("  " + d)
		}
	}
	switch {
	case res.Detail == "" || shown || res.DetailInLines:
		line(fmt.Sprintf("（结果码 %s）", res.Code))
	case res.LogPath != "":
		line(fmt.Sprintf("（结果码 %s，详情见 %s）", res.Code, res.LogPath))
	default:
		line(fmt.Sprintf("（结果码 %s；加 %s 查看详情）", res.Code, optVerbose))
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

// fieldLines returns "<label>：<value>" for each field of names that fields
// holds as a non-empty string.
func fieldLines(fields map[string]any, names ...[2]string) []string {
	var out []string
	for _, n := range names {
		if s, ok := text(fields[n[0]]); ok {
			out = append(out, n[1]+"："+s)
		}
	}
	return out
}

// workspaceFields are the fields that say where the workspace is.
var workspaceFields = [][2]string{{"vm_hostname", "工作区"}, {"desktop_url", "远程桌面"}}

// installLines are the terminal lines of an install result.
func installLines(code codes.Code, fields map[string]any) []string {
	var out []string
	if s, ok := text(fields["command"]); ok {
		out = append(out, "请运行："+s)
	}
	if c, ok := fields["candidates"].([]string); ok && len(c) > 0 {
		out = append(out, "找到的设备包：")
		for _, n := range c {
			out = append(out, "  "+n)
		}
	}
	out = append(out, fieldLines(fields, append([][2]string{{"registered_user", "登记员工"}}, workspaceFields...)...)...)
	if code == codes.InstalledVerifyFailed {
		c, _ := fields["verify"].(codes.Code)
		if e, ok := codes.Lookup(c); ok {
			out = append(out, fmt.Sprintf("连接验证：%s（%s）：%s", e.Label, e.Code, e.Meaning), "处理办法："+e.NextStep)
		} else if s, ok := text(fields["verify"]); ok {
			out = append(out, "连接验证："+s)
		}
	}
	return out
}

// checkNames are the names of the verify checks in a terminal.
var checkNames = map[verify.Check]string{
	verify.CheckDaemon:    "守护进程",
	verify.CheckTunnel:    "隧道",
	verify.CheckHandshake: "握手",
	verify.CheckTLSPin:    "证书指纹",
	verify.CheckSSH:       "ssh",
	verify.CheckWorkspace: "工作区",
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
		out = append(out, "检查："+strings.Join(parts, " · "))
	}
	return append(out, fieldLines(fields, workspaceFields...)...)
}

// tunnelNames are the tunnel states in a terminal.
var tunnelNames = map[control.TunnelState]string{
	control.TunnelStateUp:         "已连接",
	control.TunnelStateConnecting: "连接中",
	control.TunnelStateDown:       "已断开",
}

// statusLines are the terminal lines of a status result.
func statusLines(version string, s control.StatusData) []string {
	orNone := func(p *string) string {
		if p == nil || *p == "" {
			return "无"
		}
		return *p
	}
	tunnel, ok := tunnelNames[s.Tunnel]
	if !ok {
		tunnel = string(s.Tunnel)
	}
	auto := "关闭"
	if s.AutoCheck {
		auto = "开启"
	}
	return []string{
		"隧道：" + tunnel,
		"最近握手：" + orNone(s.LastHandshake),
		"线路：" + orNone(s.Route),
		"自动检查：" + auto,
		"工作区：" + orNone(s.VMHostname),
		"远程桌面：" + orNone(s.DesktopURL),
		"设备：" + orNone(s.DeviceID),
		fmt.Sprintf("版本：客户端 %s，守护进程 %s", version, s.Version),
	}
}

// Terminal lines for results whose detail a person must act on.
const (
	lineDaemonByHand = "守护进程由系统服务运行，不用手动启动。要安装或修复：sudo remotecc install"
	lineNotRoot      = "不要加 sudo：用登记员工自己的账号运行。"
	lineNoMosh       = "没有找到 mosh：先用 Homebrew 安装（brew install mosh），再运行 remotecc。"
	lineNotInstalled = "这台电脑还没有安装 remotecc：先运行 sudo remotecc install。"
)
