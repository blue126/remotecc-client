package darwin

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

func TestProcRunnerStdinData(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	data := bytes.Repeat([]byte("0123456789abcdef"), 64<<10) // 1 MiB: more than a pipe holds
	res, err := testRunner(2<<20).Run(ctx, port.Cmd{Path: "/bin/cat", Stdin: data})
	if err != nil || res.ExitCode != 0 || !bytes.Equal(res.Stdout, data) {
		t.Fatalf("cat: %d bytes, exit %d, %v", len(res.Stdout), res.ExitCode, err)
	}
	// Empty, not nil: the child reads an empty pipe.
	res, err = NewProcRunner().Run(ctx, port.Cmd{Path: "/bin/cat", Stdin: []byte{}})
	if err != nil || res.ExitCode != 0 || len(res.Stdout) != 0 {
		t.Fatalf("empty: %q, %v", res.Stdout, err)
	}
}

// TestProcRunnerStdinNotRead checks that a child that exits without reading
// its input, or a descendant that keeps it open, does not hold up the run.
func TestProcRunnerStdinNotRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	data := bytes.Repeat([]byte{'x'}, 4<<20)
	start := time.Now()
	res, err := NewProcRunner().Run(ctx, port.Cmd{Path: "/usr/bin/true", Stdin: data})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("true: %+v, %v", res, err)
	}
	// The descendant leaves the group, so the run does not kill it, and
	// keeps stdin open without reading it.
	// The shell gives a background job /dev/null unless stdin is redirected.
	holder := sh(`exec 3<&0; /usr/bin/perl -e 'use POSIX; POSIX::setsid(); sleep 6' <&3 >/dev/null 2>&1 & exit 0`)
	holder.Stdin = data
	res, err = testRunner(0).Run(ctx, holder)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("descendant holds stdin: %+v, %v", res, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestProcRunnerCredAttributes(t *testing.T) {
	attr := sysProcAttr(port.Cmd{Path: "/bin/true"}, true)
	if !attr.Setpgid || attr.Credential != nil {
		t.Errorf("without Cred: %+v", attr)
	}
	attr = sysProcAttr(port.Cmd{Path: "/bin/true", Cred: &port.Cred{UID: 501, GID: 20}}, true)
	want := &syscall.Credential{Uid: 501, Gid: 20, Groups: []uint32{}, NoSetGroups: false}
	if !attr.Setpgid || !reflect.DeepEqual(attr.Credential, want) {
		t.Errorf("with Cred: %+v", attr.Credential)
	}
	// An interactive child stays in the process group of the terminal.
	if attr = sysProcAttr(port.Cmd{Path: "/bin/true", Interactive: true}, false); attr.Setpgid || attr.Credential != nil {
		t.Errorf("interactive: %+v", attr)
	}
}

func TestProcRunnerCredRefusesInheritedEnv(t *testing.T) {
	file := t.TempDir() + "/ran"
	_, err := NewProcRunner().Run(context.Background(), port.Cmd{
		Path: touchPath, Args: []string{file}, Cred: &port.Cred{UID: 501, GID: 20}, InheritEnv: true,
	})
	if !errors.Is(err, port.ErrCredInheritEnv) {
		t.Fatalf("err = %v", err)
	}
	wantNotStarted(t, file)
}

// TestProcRunnerCredWithoutPrivilege checks that an ordinary account cannot
// start a child with credentials: clearing the groups needs root.
func TestProcRunnerCredWithoutPrivilege(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may switch")
	}
	file := t.TempDir() + "/ran"
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	res, err := NewProcRunner().Run(context.Background(), port.Cmd{
		Path: touchPath, Args: []string{file}, Cred: &port.Cred{UID: uid, GID: gid},
	})
	wantFailed(t, res, err, syscall.EPERM)
	wantNotStarted(t, file)
}
