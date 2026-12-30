package e2e

import (
	"bytes"
	"testing"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// TestScenarios has one test for each way in which install, the control
// channel and an update are expected to end (R13.1). Each runs by itself:
//
//	go test ./test/e2e -run 'TestScenarios/ROUTE_CONFLICT'
func TestScenarios(t *testing.T) {
	for _, s := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"fresh install INSTALLED", freshInstall},
		{"fresh install without a handshake INSTALL_ROLLED_BACK", installFails},
		{"migration without a handshake INSTALL_ROLLED_BACK", migrationFails},
		{"another certificate INSTALLED_VERIFY_FAILED", verifyFails},
		{"legacy tunnel of another key TUNNEL_CONFLICT", legacyDiffers},
		{"addresses held by another interface ROUTE_CONFLICT", routeTaken},
		{"control channel for another user NOT_AUTHORIZED", anotherUser},
		{"update signed by another key UPDATE_SIGNATURE_INVALID", updateRefused("UPDATE_SIGNATURE_INVALID", signedByAnother)},
		{"update with another program UPDATE_HASH_MISMATCH", updateRefused("UPDATE_HASH_MISMATCH", anotherProgram)},
		{"update of an old manifest UPDATE_MANIFEST_EXPIRED", updateRefused("UPDATE_MANIFEST_EXPIRED", expired)},
		{"bad release withdrawn UPDATE_DOWNGRADE_REJECTED", withdrawn},
		{"device bundle key replaced BUNDLE_SIGNATURE_INVALID", bundleKeyRotation},
		{"release key replaced UPDATE_SIGNATURE_INVALID", releaseKeyChange},
		{"record of the versions repaired INSTALL_DOWNGRADE_REJECTED", recordRepaired},
		{"update that crashes UPDATE_TRIAL_FAILED", trialFails},
		{"update that cannot connect UPDATE_ROLLED_BACK", updatesAndReturns},
	} {
		t.Run(s.name, s.run)
	}
}

// anotherUser is an account of the computer that is not the registered
// employee.
func anotherUser(t *testing.T) {
	m := startDaemon(t, fakehub.Options{})
	m.want("up", "OK")
	for uid, want := range map[string]codes.Code{"502": codes.NotAuthorized, employeeUID: codes.OK} {
		for _, cmd := range []string{"status", "check-update"} {
			if cmd == "check-update" && want == codes.OK {
				continue // there is no server
			}
			var stdout, stderr bytes.Buffer
			exit := cli.Main([]string{cmd}, &stdout, &stderr, cli.Deps{Version: "1.2.3", Control: dialer{m, uid}, Clock: systemClock{}})
			if exit != want.ExitCode() || !bytes.Contains(stdout.Bytes(), []byte(`"code":"`+want+`"`)) {
				t.Errorf("%s as %s: exit %d, %s, want %s", cmd, uid, exit, stdout.String(), want)
			}
			if want != codes.OK && bytes.Contains(stdout.Bytes(), []byte(vmHostname)) {
				t.Errorf("%s as %s says %s", cmd, uid, stdout.String())
			}
		}
	}
}
