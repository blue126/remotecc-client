package darwin

import (
	"errors"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/port"
)

// Errors of OpenTUN, Configure, Reset and Conflict. Their texts are fixed; errors.Is
// matches them, and errors.As reaches a syscall.Errno or a context error
// when the system or the deadline was the cause. A tool that exits with a
// non-zero status, or whose output is incomplete or cannot be parsed, gives
// the error of the step alone, without an errno. Nothing of what a tool
// printed is kept.
var (
	// ErrTUNNameFile reports that WG_TUN_NAME_FILE is set in the environment
	// of the process, which would make the library write that file as root.
	ErrTUNNameFile = errors.New("darwin: WG_TUN_NAME_FILE is set in the environment")
	// ErrOpen reports that no utun interface could be made.
	ErrOpen = errors.New("darwin: cannot open a utun interface")
	// ErrInvalid reports arguments that Configure does not accept.
	ErrInvalid = errors.New("darwin: invalid interface configuration")
	// ErrNotOpen reports an interface that no device of this process holds.
	ErrNotOpen = errors.New("darwin: the interface is not open in this process")
	// ErrReconfigure reports a Configure with addresses other than the ones
	// already recorded for the interface; Reset has to come first.
	ErrReconfigure = errors.New("darwin: the interface is recorded with other addresses")
	// ErrMissing reports that the interface of an open device is not listed.
	ErrMissing = errors.New("darwin: the interface is not listed")
	// ErrConflict reports that the local address or the route to the peer
	// belongs to another interface. Configure writes nothing then. It matches
	// port.ErrRouteConflict.
	ErrConflict error = conflictError{}
	// ErrOtherAddress reports that the interface has addresses that Configure did
	// not give it. Configure writes nothing then.
	ErrOtherAddress = errors.New("darwin: the interface has other addresses")
	// ErrRead reports that the interfaces or the routing table could not be
	// read.
	ErrRead = errors.New("darwin: cannot read the interface configuration")
	// ErrSetAddress reports that the address could not be set or did not
	// take effect.
	ErrSetAddress = errors.New("darwin: cannot set the interface address")
	// ErrSetMTU reports that the MTU could not be set or did not take effect.
	ErrSetMTU = errors.New("darwin: cannot set the interface MTU")
	// ErrAddRoute reports that the route to the peer could not be added, or
	// that there is not exactly one.
	ErrAddRoute = errors.New("darwin: cannot add the route to the peer")
	// ErrDeleteAddress reports that the address could not be removed.
	ErrDeleteAddress = errors.New("darwin: cannot remove the interface address")
	// ErrDeleteRoute reports that the route could not be removed.
	ErrDeleteRoute = errors.New("darwin: cannot remove the route to the peer")
	// ErrLeft reports that an interface of the same name, after the device
	// was closed, still has what was recorded for it. Reset does not change
	// it.
	ErrLeft = errors.New("darwin: the recorded configuration is still present")
)

// conflictError is the type of ErrConflict.
type conflictError struct{}

func (conflictError) Error() string        { return "darwin: the address or route is in use elsewhere" }
func (conflictError) Is(target error) bool { return target == port.ErrRouteConflict }

// opError is an error of a step: a fixed text, and maybe the system or
// context error that caused it.
type opError struct {
	kind  error
	cause error
}

func (e *opError) Error() string { return e.kind.Error() }

func (e *opError) Unwrap() []error {
	if e.cause == nil {
		return []error{e.kind}
	}
	return []error{e.kind, e.cause}
}

func fail(kind, cause error) error { return &opError{kind: kind, cause: cause} }

// opTimeout is the time limit of a whole Configure or Reset.
const opTimeout = 15 * time.Second

// Net makes utun interfaces and configures them. It is the OpenTUN of
// daemon.Deps and a port.NetConfig, and keeps one record of the devices it
// opened: their names, whether they are still open, and the addresses and
// explicit routes that Configure wrote or was about to write.
//
// It changes an interface only while the device that made it is open, so
// that the kernel cannot have given the name to anyone else; after that it
// only reads. The application makes one Net per process.
type Net struct {
	run port.ProcRunner

	// create and getenv are tun.CreateTUN and os.Getenv, except in tests.
	create func(name string, mtu int) (tun.Device, error)
	getenv func(string) string

	mu      sync.Mutex
	records map[string]*record // by interface name
}

var _ port.NetConfig = (*Net)(nil)

// New returns a Net that runs the system tools with run.
func New(run port.ProcRunner) *Net {
	return &Net{run: run, create: tun.CreateTUN, getenv: os.Getenv, records: map[string]*record{}}
}

// record is what Net knows about one interface it opened. Its lock is held
// for every Configure, Reset and Close of it, so that the device cannot
// close while a command for its interface runs.
type record struct {
	// sem is the lock: a channel with room for one, held while it has a
	// value in it.
	sem  chan struct{}
	name string
	open bool
	// local and peer are valid once Configure was about to write the
	// address; explicit is set once it was about to add the route to peer
	// itself, rather than leaving it to the kernel.
	local, peer netip.Addr
	explicit    bool
}

func newRecord(name string) *record {
	return &record{sem: make(chan struct{}, 1), name: name, open: true}
}

func (r *record) lock()   { r.sem <- struct{}{} }
func (r *record) unlock() { <-r.sem }

func (r *record) recorded() bool { return r.local.IsValid() }

func (r *record) clear() {
	r.local, r.peer, r.explicit = netip.Addr{}, netip.Addr{}, false
}

// lookup returns the record of ifname, or nil.
func (n *Net) lookup(ifname string) *record {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.records[ifname]
}

// forget drops r once it is closed and holds nothing. The caller holds the
// lock of r.
func (n *Net) forget(r *record) {
	if r.open || r.recorded() {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.records[r.name] == r {
		delete(n.records, r.name)
	}
}
