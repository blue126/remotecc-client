package tunnel

import "golang.zx2c4.com/wireguard/device"

// Event is something that wireguard-go has logged, as a fixed name.
type Event string

// Events. Whether there was a handshake does not follow from them; that is
// what Stats is for.
const (
	// EventInitiation: a handshake could not be started.
	EventInitiation Event = "wireguard_initiation_failed"
	// EventResponse: a handshake could not be answered.
	EventResponse Event = "wireguard_response_failed"
	// EventKeypair: the keys of a session could not be derived.
	EventKeypair Event = "wireguard_keypair_failed"
	// EventTUNRead and EventTUNWrite: the interface failed.
	EventTUNRead  Event = "wireguard_tun_read_failed"
	EventTUNWrite Event = "wireguard_tun_write_failed"
	// EventSend and EventReceive: encrypted packets could not be sent, or
	// received.
	EventSend    Event = "wireguard_send_failed"
	EventReceive Event = "wireguard_receive_failed"
	// EventBindUpdate and EventBindClose: the sockets could not be opened,
	// or closed.
	EventBindUpdate Event = "wireguard_bind_update_failed"
	EventBindClose  Event = "wireguard_bind_close_failed"
	// EventError is any other error.
	EventError Event = "wireguard_error"
)

// level is a function of device.Logger.
type level string

const (
	levelError   level = "Errorf"
	levelVerbose level = "Verbosef"
)

// call is a call of the library's logger: the level and the format, which is
// a literal there.
type call struct {
	level  level
	format string
}

// events are the calls that are known. Of the others, those of levelError are
// EventError and the rest is dropped.
var events = map[call]Event{
	{levelError, "%v - Failed to create initiation message: %v"}: EventInitiation,
	{levelError, "%v - Failed to send handshake initiation: %v"}: EventInitiation,
	{levelError, "%v - Failed to create response message: %v"}:   EventResponse,
	{levelError, "%v - Failed to send handshake response: %v"}:   EventResponse,
	{levelError, "%v - Failed to derive keypair: %v"}:            EventKeypair,
	{levelError, "Failed to read packet from TUN device: %v"}:    EventTUNRead,
	{levelError, "Failed to write packets to TUN device: %v"}:    EventTUNWrite,
	{levelError, "%v - Failed to send data packets: %v"}:         EventSend,
	{levelVerbose, "Failed to receive %s packet: %v"}:            EventReceive,
	{levelError, "Unable to update bind: %v"}:                    EventBindUpdate,
	{levelError, "Bind close failed: %v"}:                        EventBindClose,
}

// responseReceived is the call for a handshake response that was accepted:
// one to an initiation of this device, and not one that the Hub started. It
// comes just before the time of the handshake changes.
var responseReceived = call{levelVerbose, "%v - Received handshake response"}

// newLogger returns a logger that reports events, if report is set, and
// calls responded for each handshake response. Neither the arguments nor
// the formats go any further: the formats are not all literals, and the
// arguments can hold configuration values.
func newLogger(report func(Event), responded func()) *device.Logger {
	if report == nil {
		report = func(Event) {}
	}
	return &device.Logger{
		Errorf: func(format string, _ ...any) {
			e, ok := events[call{levelError, format}]
			if !ok {
				e = EventError
			}
			report(e)
		},
		Verbosef: func(format string, _ ...any) {
			if format == responseReceived.format {
				responded()
				return
			}
			if e, ok := events[call{levelVerbose, format}]; ok {
				report(e)
			}
		},
	}
}
