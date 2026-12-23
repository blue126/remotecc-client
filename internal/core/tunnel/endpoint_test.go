package tunnel

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// endpointRig is a tunnel on a scripted device, after its self-check.
type endpointRig struct {
	cfg Config
	eng *stubEngine
	tn  *Tunnel

	mu    sync.Mutex
	texts []string // of IpcSet after Up
}

func newEndpointRig(t *testing.T) *endpointRig {
	t.Helper()
	r := &endpointRig{cfg: testConfig(t)}
	r.cfg.Bind = newStubBind()
	handshake := peerText(time.Now(), 0, 0) // settles the self-check at once
	r.eng = newStubEngine(func() (string, error) { return handshake, nil })
	var err error
	r.tn, err = up(r.cfg, newTestTUN(), &recorder{}, newTestClock(), r.eng.make)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeTunnel(t, r.tn) })
	await(t, limit(t), r.tn.tracked, "tracking ends")
	r.eng.onSet = func(text string) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.texts = append(r.texts, text)
	}
	return r
}

func (r *endpointRig) sets() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.texts...)
}

func TestSetEndpoint(t *testing.T) {
	r := newEndpointRig(t)
	next := netip.MustParseAddrPort("203.0.113.31:51824")
	if err := r.tn.SetEndpoint(next); err != nil {
		t.Fatal(err)
	}
	want := "public_key=" + hex.EncodeToString(r.cfg.HubPublicKey[:]) + "\nupdate_only=true\nendpoint=203.0.113.31:51824\n"
	if got := r.sets(); len(got) != 1 || got[0] != want {
		t.Errorf("IpcSet %q, want %q", got, want)
	}
}

func TestSetEndpointRefuses(t *testing.T) {
	r := newEndpointRig(t)
	for name, tc := range map[string]struct {
		endpoint netip.AddrPort
		reason   string
	}{
		"none":    {netip.AddrPort{}, "the endpoint is not an IPv4 address"},
		"IPv6":    {netip.MustParseAddrPort("[2001:db8::1]:51824"), "the endpoint is not an IPv4 address"},
		"mapped":  {netip.MustParseAddrPort("[::ffff:203.0.113.31]:51824"), "the endpoint is not an IPv4 address"},
		"no port": {netip.MustParseAddrPort("203.0.113.31:0"), "the endpoint has no port"},
		"gateway": {netip.AddrPortFrom(fakehub.Gateway, 51824), "the endpoint is the gateway"},
		"device":  {netip.AddrPortFrom(fakehub.DeviceAddress, 51824), "the endpoint is the device address"},
	} {
		err := r.tn.SetEndpoint(tc.endpoint)
		if !errors.Is(err, ErrConfig) || err.Error() != ErrConfig.Error()+": "+tc.reason {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := r.sets(); len(got) != 0 {
		t.Errorf("IpcSet %q", got)
	}
}

// TestSetEndpointFails has a device that refuses, with an error that
// quotes the text.
func TestSetEndpointFails(t *testing.T) {
	r := newEndpointRig(t)
	marker := errors.Join(errors.New("public_key="+hex.EncodeToString(r.cfg.HubPublicKey[:])), syscall.EACCES)
	r.eng.setErr = marker
	err := r.tn.SetEndpoint(netip.MustParseAddrPort("203.0.113.31:51824"))
	if err != ErrEndpoint || errors.Is(err, syscall.EACCES) || strings.Contains(fakehub.Rendered(err), "public_key") {
		t.Errorf("SetEndpoint: %v", err)
	}
}

func TestSetEndpointAfterClose(t *testing.T) {
	r := newEndpointRig(t)
	if err := closeTunnel(t, r.tn); err != nil {
		t.Fatal(err)
	}
	if err := r.tn.SetEndpoint(netip.MustParseAddrPort("203.0.113.31:51824")); err != ErrClosed {
		t.Errorf("SetEndpoint: %v", err)
	}
	if got := r.sets(); len(got) != 0 {
		t.Errorf("IpcSet %q", got)
	}
}

func TestHandshake(t *testing.T) {
	r := newEndpointRig(t)
	r.eng.responses = 3
	if n, err := r.tn.Handshake(); err != nil || n != 3 {
		t.Fatalf("baseline %d, %v", n, err)
	}
	if s, err := r.tn.Stats(); err != nil || s.Responses != 3 {
		t.Errorf("%+v, %v", s, err)
	}
	if got := r.eng.started(); len(got) != 1 || got[0] != r.cfg.HubPublicKey {
		t.Errorf("handshakes with %x", got)
	}
	if got := r.sets(); len(got) != 0 {
		t.Errorf("IpcSet %q", got)
	}
}

// TestHandshakeFails has a device that cannot send, with an error that
// quotes the key.
func TestHandshakeFails(t *testing.T) {
	r := newEndpointRig(t)
	r.eng.handshakeErr = errors.Join(errors.New("public_key="+hex.EncodeToString(r.cfg.HubPublicKey[:])), syscall.EACCES)
	r.eng.responses = 3
	n, err := r.tn.Handshake()
	if n != 3 {
		t.Errorf("baseline %d", n) // WireGuard tries again by itself
	}
	if err != ErrHandshake || errors.Is(err, syscall.EACCES) || strings.Contains(fakehub.Rendered(err), "public_key") {
		t.Errorf("Handshake: %v", err)
	}
}

func TestHandshakeAfterClose(t *testing.T) {
	r := newEndpointRig(t)
	if err := closeTunnel(t, r.tn); err != nil {
		t.Fatal(err)
	}
	if _, err := r.tn.Handshake(); err != ErrClosed {
		t.Errorf("Handshake: %v", err)
	}
	if got := r.eng.started(); len(got) != 0 {
		t.Errorf("handshakes with %x", got)
	}
}
