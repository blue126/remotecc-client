package userfschild

import (
	"bytes"
	"testing"

	"github.com/blue126/remotecc-client/internal/platform/darwin"
)

func TestRoleMatchesAdapter(t *testing.T) {
	if Role != darwin.UserFSRole {
		t.Fatalf("Role %q, the darwin UserFS starts %q", Role, darwin.UserFSRole)
	}
}

func TestMainUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := Main(nil, bytes.NewReader(nil), &out, &errOut); code == 0 || out.Len() != 0 {
		t.Fatalf("no arguments: exit %d, stdout %q", code, out.String())
	}
}
