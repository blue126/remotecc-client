package cli

import (
	"path/filepath"
	"strings"

	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/core/codes"
)

// installUsage is the synopsis of install.
const installUsage = "usage: sudo remotecc install [<device-bundle.zip>] [--user <account>] [--allow-dev-build]"

// runInstall parses the arguments of install and runs the install role.
func runInstall(deps Deps, args []string) Result {
	req, detail := parseInstall(args)
	if detail != "" {
		return Result{Code: codes.InvalidArgument, Detail: detail + "\n" + installUsage}
	}
	if deps.Install == nil {
		return Result{Code: codes.UnsupportedEnvironment, Detail: "install is not available on this operating system yet"}
	}
	res := deps.Install(req)
	return Result{Code: res.Code, Fields: res.Fields, Detail: res.Detail, Notes: res.Notes,
		LogPath: res.LogPath, Lines: installLines(res.Code, res.Fields), NextStep: res.NextStep,
		// The sudo command in the lines is all the detail says.
		DetailInLines: res.Code == codes.NeedsAdmin}
}

// parseInstall turns the arguments of install into a request, or returns
// why they are wrong. A relative bundle path is made absolute against the
// working directory.
func parseInstall(args []string) (install.Request, string) {
	req := install.Request{Args: append([]string{}, args...)}
	userSet := false
	setUser := func(v string) string {
		if userSet {
			return "--user is given twice"
		}
		if v == "" {
			return "--user needs an account name"
		}
		req.User, userSet = v, true
		return ""
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--allow-dev-build":
			req.AllowDevBuild = true
		case a == "--user":
			// An option in its place is a forgotten name, not an account.
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return req, "--user needs an account name"
			}
			i++
			if d := setUser(args[i]); d != "" {
				return req, d
			}
		case strings.HasPrefix(a, "--user="):
			if d := setUser(strings.TrimPrefix(a, "--user=")); d != "" {
				return req, d
			}
		case strings.HasPrefix(a, "-"):
			return req, "unknown option " + a
		case a == "":
			return req, "the device bundle path is empty"
		case req.BundlePath != "":
			return req, "install takes at most one device bundle path"
		default:
			p, err := filepath.Abs(a)
			if err != nil {
				return req, "cannot make the device bundle path absolute: " + err.Error()
			}
			req.BundlePath = p
		}
	}
	return req, ""
}
