package tunnel

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func TestReadStats(t *testing.T) {
	const ok = "private_key=00\npublic_key=01\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\ntx_bytes=7\nrx_bytes=1234567890123\nallowed_ip=192.0.2.10/32\n"
	edit := func(old, with string) string {
		if !strings.Contains(ok, old) {
			t.Fatalf("no %q", old)
		}
		return strings.Replace(ok, old, with, 1)
	}
	at := time.Unix(1700000000, 5)
	max := uint64(math.MaxInt64 / int64(time.Second))
	for name, tc := range map[string]struct {
		text string
		want *Stats // nil for ErrStats
	}{
		"plain":                {ok, &Stats{at, 1234567890123, 7, 0}},
		"no handshake":         {edit("sec=1700000000\nlast_handshake_time_nsec=5", "sec=0\nlast_handshake_time_nsec=0"), &Stats{time.Time{}, 1234567890123, 7, 0}},
		"only nanoseconds":     {edit("sec=1700000000", "sec=0"), &Stats{time.Unix(0, 5), 1234567890123, 7, 0}},
		"no traffic":           {edit("tx_bytes=7\nrx_bytes=1234567890123", "tx_bytes=0\nrx_bytes=0"), &Stats{at, 0, 0, 0}},
		"largest counters":     {edit("tx_bytes=7", "tx_bytes=18446744073709551615"), &Stats{at, 1234567890123, math.MaxUint64, 0}},
		"largest seconds":      {edit("1700000000", fmt.Sprint(max)), &Stats{time.Unix(int64(max), 5), 1234567890123, 7, 0}},
		"seconds too large":    {edit("1700000000", fmt.Sprint(max+1)), nil},
		"nanoseconds too many": {edit("nsec=5", "nsec=1000000000"), nil},
		"negative seconds":     {edit("sec=1700000000", "sec=-1"), nil},
		"empty text":           {"", nil},
		"no peer":              {"private_key=00\nlisten_port=1\n", nil},
		"fields without peer":  {edit("public_key=01\n", ""), nil},
		"two peers":            {ok + "public_key=02\n", nil},
		"missing seconds":      {edit("last_handshake_time_sec=1700000000\n", ""), nil},
		"missing nanoseconds":  {edit("last_handshake_time_nsec=5\n", ""), nil},
		"missing tx":           {edit("tx_bytes=7\n", ""), nil},
		"missing rx":           {edit("rx_bytes=1234567890123\n", ""), nil},
		"repeated tx":          {ok + "tx_bytes=7\n", nil},
		"bad seconds":          {edit("sec=1700000000", "sec=x"), nil},
		"bad nanoseconds":      {edit("nsec=5", "nsec="), nil},
		"bad tx":               {edit("tx_bytes=7", "tx_bytes=7.0"), nil},
		"negative rx":          {edit("rx_bytes=1", "rx_bytes=-1"), nil},
		"rx overflow":          {edit("rx_bytes=1234567890123", "rx_bytes=18446744073709551616"), nil},
		"no value":             {edit("tx_bytes=7", "tx_bytes"), nil},
	} {
		got, err := readStats(newStubEngine(func() (string, error) { return tc.text, nil }))
		switch {
		case tc.want == nil:
			if err != ErrStats || got != (Stats{}) {
				t.Errorf("%s: %+v, %v, want ErrStats", name, got, err)
			}
		case err != nil || !got.LastHandshake.Equal(tc.want.LastHandshake) || got.LastHandshake.IsZero() != tc.want.LastHandshake.IsZero() ||
			got.RxBytes != tc.want.RxBytes || got.TxBytes != tc.want.TxBytes:
			t.Errorf("%s: %+v, %v, want %+v", name, got, err, *tc.want)
		}
	}
	if _, err := readStats(newStubEngine(func() (string, error) { return ok, errInjected })); err != ErrStats {
		t.Errorf("read error: %v", err)
	}
}

// TestStatsPrecedence makes several of the reasons against Stats true while
// the device is being read.
func TestStatsPrecedence(t *testing.T) {
	type rig struct {
		tn  *Tunnel
		eng *stubEngine
	}
	for name, tc := range map[string]struct {
		during func(rig)
		text   string
		err    error
		want   error
	}{
		"fine":                     {func(rig) {}, peerText(time.Time{}, 1, 2), nil, nil},
		"read error":               {func(rig) {}, "", errInjected, ErrStats},
		"bad text":                 {func(rig) {}, "junk", nil, ErrStats},
		"lost":                     {func(r rig) { r.eng.lose() }, peerText(time.Time{}, 1, 2), nil, ErrDeviceLost},
		"lost and unreadable":      {func(r rig) { r.eng.lose() }, "", errInjected, ErrDeviceLost},
		"closed":                   {func(r rig) { _ = closeTunnel(t, r.tn) }, peerText(time.Time{}, 1, 2), nil, ErrClosed},
		"lost, closed, unreadable": {func(r rig) { r.eng.lose(); _ = closeTunnel(t, r.tn) }, "", errInjected, ErrClosed},
	} {
		var armed bool
		var r rig
		handshake := peerText(time.Now(), 0, 0) // settles the self-check at once
		r.eng = newStubEngine(func() (string, error) {
			if !armed {
				return handshake, nil
			}
			tc.during(r)
			return tc.text, tc.err
		})
		var err error
		r.tn, err = up(testConfig(t), newTestTUN(), &recorder{}, newTestClock(), r.eng.make)
		if err != nil {
			t.Fatal(err)
		}
		await(t, limit(t), r.tn.tracked, "tracking ends")
		armed = true
		s, err := r.tn.Stats()
		if !errors.Is(err, tc.want) || (err != nil && s != (Stats{})) {
			t.Errorf("%s: %+v, %v, want %v", name, s, err, tc.want)
		}
		if tc.want == nil && (err != nil || s.RxBytes != 1 || s.TxBytes != 2 || !s.LastHandshake.IsZero()) {
			t.Errorf("%s: %+v, %v", name, s, err)
		}
		if err := closeTunnel(t, r.tn); err != nil {
			t.Errorf("%s: Close: %v", name, err)
		}
	}
}
