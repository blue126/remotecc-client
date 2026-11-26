package darwin

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestOpenTUNRefusesNameFile(t *testing.T) {
	rg := newRig(t)
	rg.env[tunNameFileEnv] = "/tmp/name"
	dev, err := rg.net.OpenTUN(1280)
	if dev != nil || err != ErrTUNNameFile {
		t.Errorf("OpenTUN = %v, %v", dev, err)
	}
	if len(rg.opened) != 0 {
		t.Error("the library was called")
	}
}

func TestOpenTUNKeepsErrno(t *testing.T) {
	rg := newRig(t)
	rg.createErr = fmt.Errorf("IoctlGetCtlInfo: %w", syscall.EPERM)
	dev, err := rg.net.OpenTUN(1280)
	var errno syscall.Errno
	if dev != nil || !errors.Is(err, ErrOpen) || !errors.As(err, &errno) || errno != syscall.EPERM || err.Error() != ErrOpen.Error() {
		t.Errorf("OpenTUN = %v, %v", dev, err)
	}
	if rg.net.lookup("utun7") != nil {
		t.Error("recorded")
	}
}

func TestOpenTUNClosesDeviceWithoutName(t *testing.T) {
	rg := newRig(t)
	rg.nameErr = fmt.Errorf("GetSockoptString: %w", syscall.EBADF)
	dev, err := rg.net.OpenTUN(1280)
	var errno syscall.Errno
	if dev != nil || !errors.Is(err, ErrOpen) || !errors.As(err, &errno) || errno != syscall.EBADF {
		t.Errorf("OpenTUN = %v, %v", dev, err)
	}
	if len(rg.opened) != 1 || rg.opened[0].closes != 1 {
		t.Error("the device was not closed")
	}
	if rg.net.lookup("utun7") != nil {
		t.Error("recorded")
	}
	if _, ok := rg.snapshot().ifaces["utun7"]; ok {
		t.Error("the interface is left")
	}
}

func TestOpenTUNKeepsCloseError(t *testing.T) {
	rg := newRig(t)
	rg.nameErr = fmt.Errorf("GetSockoptString: %w", syscall.EBADF)
	rg.closeErr = fmt.Errorf("close: %w", syscall.EIO)
	dev, err := rg.net.OpenTUN(1280)
	if dev != nil || !errors.Is(err, ErrOpen) || err.Error() != ErrOpen.Error() {
		t.Errorf("OpenTUN = %v, %v", dev, err)
	}
	for _, want := range []error{syscall.EBADF, syscall.EIO} {
		if !errors.Is(err, want) {
			t.Errorf("error does not hold %v", want)
		}
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		t.Error("no errno")
	}
}

func TestOpenTUNRecord(t *testing.T) {
	rg := newRig(t)
	dev := rg.open()
	if name, err := dev.Name(); err != nil || name != "utun7" {
		t.Errorf("Name = %q, %v", name, err)
	}
	if mtu, err := dev.MTU(); err != nil || mtu != 1280 {
		t.Errorf("MTU = %d, %v", mtu, err)
	}
	if r := rg.record(); !r.open || r.local.IsValid() {
		t.Errorf("record %+v", r)
	}
	// A device with nothing recorded leaves no record behind.
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	if rg.net.lookup("utun7") != nil {
		t.Error("record kept")
	}
	// A second Close is harmless.
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenTUNReplacesClosedRecord(t *testing.T) {
	rg := newRig(t)
	old := rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if r := rg.record(); r.open || r.local != local {
		t.Errorf("record %+v", r)
	}
	// The kernel gives the name to a new device: the old interface is gone.
	rg.open()
	if r := rg.record(); !r.open || r.local.IsValid() {
		t.Errorf("record %+v", r)
	}
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	// Closing the old device again does not touch the new record.
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if r := rg.record(); !r.open || r.local != local {
		t.Errorf("record %+v", r)
	}
}
