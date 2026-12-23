package tunnel

import (
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// keepaliveSeconds is the persistent keepalive interval.
const keepaliveSeconds = 15

// Stats is the state of the tunnel as WireGuard sees it.
type Stats struct {
	// LastHandshake is the wall time of the last completed handshake, zero
	// if there was none.
	LastHandshake time.Time
	// RxBytes and TxBytes count the encrypted bytes received from and sent
	// to the Hub.
	RxBytes, TxBytes uint64
	// Responses counts the handshake responses received from the Hub, which
	// are those to handshakes that this side started (see Tunnel.Handshake).
	Responses uint64
}

// This file is the only one that handles UAPI text, which holds the private
// key. The text does not leave the functions below, and neither do the
// errors of wireguard-go, which quote it.

// configure gives the device its identity and its only peer. The listen
// port is left to the system.
func configure(eng engine, cfg Config) error {
	key, ok := decodeKeyFile(cfg.WGKeyFile)
	if !ok {
		return ErrSetup
	}
	defer clear(key[:])
	text := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=%d\nallowed_ip=%s\n",
		hex.EncodeToString(key[:]), hex.EncodeToString(cfg.HubPublicKey[:]), cfg.Endpoint, keepaliveSeconds, cfg.route())
	if eng.IpcSet(text) != nil {
		return ErrSetup
	}
	return nil
}

// setEndpoint changes the address of the only peer, which is hub, and
// nothing else: the session and its keys stay.
func setEndpoint(eng engine, hub [keySize]byte, endpoint netip.AddrPort) error {
	text := fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", hex.EncodeToString(hub[:]), endpoint)
	if eng.IpcSet(text) != nil {
		return ErrEndpoint
	}
	return nil
}

// readStats reads the state of the only peer. Anything but exactly one peer
// with exactly one well-formed value per field is ErrStats.
func readStats(eng engine) (Stats, error) {
	// Read before the time of the handshake, which changes after the count:
	// a time that is new here may still come without its response, and the
	// next read has both.
	responses := eng.Responses()
	text, err := eng.IpcGet()
	if err != nil {
		return Stats{}, ErrStats
	}
	// The limit on seconds keeps the time representable in nanoseconds, as
	// wireguard-go does.
	var sec, nsec, rx, tx uint64
	peers := 0
	fields := map[string]struct {
		dst *uint64
		max uint64
	}{
		"last_handshake_time_sec":  {&sec, math.MaxInt64 / uint64(time.Second)},
		"last_handshake_time_nsec": {&nsec, uint64(time.Second) - 1},
		"rx_bytes":                 {&rx, math.MaxUint64},
		"tx_bytes":                 {&tx, math.MaxUint64},
	}
	for line := range strings.Lines(text) {
		key, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		if key == "public_key" {
			peers++
			continue
		}
		f, ok := fields[key]
		if !ok {
			continue
		}
		if f.dst == nil {
			return Stats{}, ErrStats // second occurrence
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil || n > f.max {
			return Stats{}, ErrStats
		}
		*f.dst = n
		f.dst = nil
		fields[key] = f
	}
	for _, f := range fields {
		if f.dst != nil {
			return Stats{}, ErrStats // missing
		}
	}
	if peers != 1 {
		return Stats{}, ErrStats
	}
	s := Stats{RxBytes: rx, TxBytes: tx, Responses: responses}
	if sec != 0 || nsec != 0 {
		s.LastHandshake = time.Unix(int64(sec), int64(nsec))
	}
	return s, nil
}
