package darwin

import (
	"errors"

	"golang.zx2c4.com/wireguard/tun"
)

// tunNameFileEnv is the variable that makes the library write the name of a
// new interface to a file.
const tunNameFileEnv = "WG_TUN_NAME_FILE"

// OpenTUN makes a utun interface with the given MTU and lets the kernel
// choose its number. It meets the contract of daemon.Deps.OpenTUN: it
// leaves nothing behind when it fails, and the error keeps the
// syscall.Errno of the system call that failed.
//
// It refuses with ErrTUNNameFile, without calling the library, when
// WG_TUN_NAME_FILE is set in the environment of the process: the library
// would write that file as root.
//
// The library call is synchronous and cannot be bounded in time; OpenTUN
// returns when it does.
//
// The name of a closed device can come back with a new one. That proves
// the old interface gone, and its record is replaced: the caller must not
// open a new device while a Reset for an old one is still due.
func (n *Net) OpenTUN(mtu int) (tun.Device, error) {
	if n.getenv(tunNameFileEnv) != "" {
		return nil, ErrTUNNameFile
	}
	dev, err := n.create("utun", mtu)
	if err != nil {
		return nil, fail(ErrOpen, err)
	}
	name, err := dev.Name()
	if err != nil || !validName(name) {
		return nil, fail(ErrOpen, errors.Join(err, dev.Close()))
	}
	r := newRecord(name)
	n.mu.Lock()
	n.records[name] = r
	n.mu.Unlock()
	return &device{Device: dev, net: n, rec: r}, nil
}

// device is a utun device whose Close is ordered with Configure and Reset
// of its interface.
type device struct {
	tun.Device
	net *Net
	rec *record
}

// Close closes the device. It waits for a Configure or Reset of the
// interface that is under way.
func (d *device) Close() error {
	d.rec.lock()
	defer d.rec.unlock()
	err := d.Device.Close()
	// Even when closing failed, the name may no longer be ours.
	d.rec.open = false
	d.net.forget(d.rec)
	return err
}
