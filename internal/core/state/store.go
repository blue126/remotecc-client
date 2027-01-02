package state

import (
	"errors"
	"io/fs"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// Store reads and writes the state files of one data root. Its methods may be
// called concurrently. What they return is not shared with the Store.
type Store struct {
	fs    port.PrivFS
	files paths.StateFileSet
	mu    sync.Mutex
}

// New returns a Store for the state files below roots, or paths.ErrRoots. It
// does not touch any file.
func New(privFS port.PrivFS, roots paths.Roots) (*Store, error) {
	files, err := paths.StateFiles(roots)
	if err != nil {
		return nil, err
	}
	return &Store{fs: privFS, files: files}, nil
}

// State reads state.json. It returns ErrNotInstalled when there is none.
func (s *Store) State() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.load(s.files.State)
	return decoded(d, err, decodeState)
}

// Device reads device.json. It returns ErrNotInstalled when there is none.
func (s *Store) Device() (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.load(s.files.Device)
	return decoded(d, err, decodeDevice)
}

// AntiRollback reads antirollback.json. Without it the record is empty when
// neither state.json nor device.json exists, and corrupt when one does.
func (s *Store) AntiRollback() (AntiRollback, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.loadAntiRollback()
	return decoded(d, err, decodeAntiRollback)
}

// IssuedAt returns the highest issue time seen for a device, and whether
// there is one.
func (s *Store) IssuedAt(deviceID string) (time.Time, bool, error) {
	a, err := s.AntiRollback()
	if err != nil {
		return time.Time{}, false, err
	}
	at, ok := parseIssuedAt(a.IssuedAt[deviceID])
	return at, ok, nil
}

// SetRoute changes the route in state.json. An unchanged value is not
// written.
func (s *Store) SetRoute(route string) error {
	return s.changeState(func(st State, fields object) (changed bool, err error) {
		if !validRoute(route) {
			return false, ErrInvalid
		}
		fields["route"] = quote(route)
		return route != st.Route, nil
	})
}

// SetAutoCheck changes auto_check in state.json. An unchanged value is not
// written.
func (s *Store) SetAutoCheck(on bool) error {
	return s.changeState(func(st State, fields object) (changed bool, err error) {
		fields["auto_check"] = []byte("false")
		if on {
			fields["auto_check"] = []byte("true")
		}
		return on != st.AutoCheck, nil
	})
}

// SetSwitch replaces the record of an update in state.json, or removes it
// when sw is nil. An unchanged record is not written.
func (s *Store) SetSwitch(sw *Switch) error {
	return s.changeState(func(st State, fields object) (changed bool, err error) {
		if sw == nil {
			_, there := fields["update_switch"]
			delete(fields, "update_switch")
			return there, nil
		}
		if !sw.valid() {
			return false, ErrInvalid
		}
		data, err := marshal(sw)
		if err != nil {
			return false, ErrInvalid
		}
		fields["update_switch"] = data
		return st.Switch == nil || *st.Switch != *sw, nil
	})
}

// changeState applies change to state.json; unknown fields stay.
func (s *Store) changeState(change func(st State, fields object) (changed bool, err error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.load(s.files.State)
	if err != nil {
		return err
	}
	st, err := changeable(d, decodeState)
	if err != nil {
		return err
	}
	changed, err := change(st, d.fields)
	if err != nil || !changed {
		return err
	}
	data := d.fields.encode()
	if err := checkSize(data); err != nil {
		return err
	}
	return s.write(s.files.State, data)
}

// RaiseIssuedAt records the issue time of a device in antirollback.json. A
// time before the recorded one is ErrSuperseded; the same time is written
// again, because an earlier write may not have reached the disk.
func (s *Store) RaiseIssuedAt(deviceID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.raised(deviceID, at, "", nil)
	if err != nil {
		return err
	}
	return s.write(s.files.AntiRollback, data)
}

// raised returns antirollback.json with a raised issue time, and with the
// highest release raised to release as RaiseHighestRelease does, unless
// release is empty. The caller holds the lock.
func (s *Store) raised(deviceID string, at time.Time, release string, above func(version, recorded string) (bool, error)) ([]byte, error) {
	d, err := s.loadAntiRollback()
	if err != nil {
		return nil, err
	}
	record, err := changeable(d, decodeAntiRollback)
	if err != nil {
		return nil, err
	}
	formatted, ok := formatIssuedAt(at)
	if !ok || !deviceIDRule.matches(deviceID) {
		return nil, ErrInvalid
	}
	if old, ok := parseIssuedAt(record.IssuedAt[deviceID]); ok && at.Before(old) {
		return nil, ErrSuperseded
	}
	times, ok := d.fields.object("issued_at")
	if !ok {
		return nil, ErrCorrupt
	}
	times[deviceID] = quote(formatted)
	d.fields["issued_at"] = times.encode()
	if release != "" {
		if _, err := raiseRelease(d, record, release, above); err != nil {
			return nil, err
		}
	}
	data := d.fields.encode()
	return data, checkSize(data)
}

// raiseRelease sets the highest release in d, whose value is record, when
// version is above it, and reports whether it did.
func raiseRelease(d document, record AntiRollback, version string, above func(version, recorded string) (bool, error)) (bool, error) {
	if version == "" || !utf8.ValidString(version) {
		return false, ErrInvalid
	}
	if record.HighestRelease != "" {
		if higher, err := above(version, record.HighestRelease); err != nil || !higher {
			return false, err
		}
	}
	d.fields["highest_release"] = quote(version)
	return true, nil
}

// RaiseHighestRelease records version as the highest verified release in
// antirollback.json when it is above the recorded one, or none is recorded.
// Otherwise nothing is written. above compares two versions, which this
// package cannot; its error is returned as it is.
func (s *Store) RaiseHighestRelease(version string, above func(version, recorded string) (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.loadAntiRollback()
	if err != nil {
		return err
	}
	record, err := changeable(d, decodeAntiRollback)
	if err != nil {
		return err
	}
	if raised, err := raiseRelease(d, record, version, above); err != nil || !raised {
		return err
	}
	data := d.fields.encode()
	if err := checkSize(data); err != nil {
		return err
	}
	return s.write(s.files.AntiRollback, data)
}

// RejectRelease adds version to the rejected releases in antirollback.json.
// One that is there already is not written again.
func (s *Store) RejectRelease(version string) error {
	_, err := s.recordFailure(version, true)
	return err
}

// FailRelease records in antirollback.json that version could not connect,
// and reports whether it is rejected: that is the case from the second time
// on.
func (s *Store) FailRelease(version string) (rejected bool, err error) {
	return s.recordFailure(version, false)
}

func (s *Store) recordFailure(version string, reject bool) (rejected bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.loadAntiRollback()
	if err != nil {
		return false, err
	}
	record, err := changeable(d, decodeAntiRollback)
	if err != nil {
		return false, err
	}
	if version == "" || !utf8.ValidString(version) {
		return false, ErrInvalid
	}
	if slices.Contains(record.RejectedReleases, version) {
		return true, nil
	}
	reject = reject || slices.Contains(record.FailedReleases, version)
	field, versions := "failed_releases", record.FailedReleases
	if reject {
		field, versions = "rejected_releases", record.RejectedReleases
	}
	list, err := marshal(append(versions, version))
	if err != nil {
		return false, ErrInvalid
	}
	d.fields[field] = list
	data := d.fields.encode()
	if err := checkSize(data); err != nil {
		return false, err
	}
	return reject, s.write(s.files.AntiRollback, data)
}

// Prepared is a checked install that has not written anything yet.
type Prepared struct {
	store    *Store
	deviceID string
	issuedAt time.Time
	device   []byte
	state    State
	routes   []string // the names of the routes of the bundle
	keep     bool     // Commit keeps the choices of the employee
	// release is what Commit raises the highest release to, or empty.
	release string
	above   func(version, recorded string) (bool, error)
}

// RaiseHighestRelease makes Commit also raise the highest verified release in
// antirollback.json to version, in the same write, by the rules of
// Store.RaiseHighestRelease. Without it that field stays as it is.
func (p *Prepared) RaiseHighestRelease(version string, above func(version, recorded string) (bool, error)) {
	p.release, p.above = version, above
}

// KeepChoices makes Commit keep the choices of the employee from the
// state.json it replaces: auto_check, and the route when the bundle has a
// route of that name. A state.json that is missing or not valid leaves
// those of the state given to PrepareInstall, as does a route that the
// bundle does not have.
func (p *Prepared) KeepChoices() { p.keep = true }

// PrepareInstall checks, without writing anything, that Commit can record the
// installation of b with the state st.
func (s *Store) PrepareInstall(b *bundle.Bundle, st State) (*Prepared, error) {
	if b == nil {
		return nil, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &Prepared{store: s, deviceID: b.DeviceID, issuedAt: b.IssuedAt, state: st}
	for _, e := range b.Root.Endpoints {
		p.routes = append(p.routes, e.Name)
	}
	if _, err := p.check(); err != nil {
		return nil, err
	}
	device, err := DeviceFromBundle(b)
	if err != nil {
		return nil, err
	}
	if !st.valid() {
		return nil, ErrInvalid
	}
	if p.device, err = device.encode(); err != nil {
		return nil, ErrInvalid
	}
	state, err := st.encode()
	if err != nil {
		return nil, ErrInvalid
	}
	for _, data := range [][]byte{p.device, state} {
		if err := checkSize(data); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// kept is the state to write: that of PrepareInstall, with the choices of
// the employee from the current state.json when they are kept. The caller
// holds the lock.
func (p *Prepared) kept() State {
	st := p.state
	if !p.keep {
		return st
	}
	d, err := p.store.load(p.store.files.State)
	if err != nil || d.newer() {
		return st
	}
	old, ok := decodeState(d)
	if !ok {
		return st
	}
	st.AutoCheck = old.AutoCheck
	if slices.Contains(p.routes, old.Route) {
		st.Route = old.Route
	}
	return st
}

// check reads the three files and returns the new antirollback.json. The
// caller holds the lock.
func (p *Prepared) check() ([]byte, error) {
	// A higher version counts before anything that is wrong with the record.
	for _, f := range []paths.File{p.store.files.Device, p.store.files.State} {
		switch d, err := p.store.load(f); {
		case errors.Is(err, ErrNotInstalled):
		case err != nil:
			return nil, err
		case d.newer():
			return nil, ErrNewerSchema
		}
	}
	return p.store.raised(p.deviceID, p.issuedAt, p.release, p.above)
}

// Commit repeats the checks and writes antirollback.json, device.json and
// state.json, in this order, up to the first error. The last two are replaced
// as a whole; with KeepChoices, state.json keeps the choices of the employee
// that the one it replaces holds.
func (p *Prepared) Commit() error {
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	record, err := p.check()
	if err != nil {
		return err
	}
	state, err := p.kept().encode()
	if err != nil {
		return ErrInvalid
	}
	if err := checkSize(state); err != nil {
		return err
	}
	if err := s.write(s.files.AntiRollback, record); err != nil {
		return err
	}
	if err := s.write(s.files.Device, p.device); err != nil {
		return err
	}
	return s.write(s.files.State, state)
}

// load reads a file.
func (s *Store) load(f paths.File) (document, error) {
	data, err := s.fs.ReadFile(f.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return document{}, &fileError{kind: ErrNotInstalled, cause: err}
	case err != nil:
		return document{}, &fileError{kind: ErrRead, cause: err}
	}
	return parseDocument(data), nil
}

// loadAntiRollback reads antirollback.json, or decides what its absence
// means.
func (s *Store) loadAntiRollback() (document, error) {
	d, err := s.load(s.files.AntiRollback)
	if !errors.Is(err, ErrNotInstalled) {
		return d, err
	}
	var failed error
	exists := false
	for _, f := range []paths.File{s.files.State, s.files.Device} {
		switch _, err := s.load(f); {
		case err == nil:
			exists = true
		case !errors.Is(err, ErrNotInstalled) && failed == nil:
			failed = err
		}
	}
	switch {
	case exists:
		// Without a cause: the error must not look like a missing file.
		return document{}, ErrCorrupt
	case failed != nil:
		return document{}, failed
	}
	return emptyAntiRollback(), nil
}

// decoded returns the value of a file that was loaded for reading.
func decoded[T any](d document, err error, decode func(document) (T, bool)) (T, error) {
	var none T
	if err != nil {
		return none, err
	}
	v, ok := decode(d)
	if !ok {
		return none, ErrCorrupt
	}
	return v, nil
}

// changeable returns the value of a file that was loaded for a change.
func changeable[T any](d document, decode func(document) (T, bool)) (T, error) {
	if d.newer() {
		var none T
		return none, ErrNewerSchema
	}
	return decoded(d, nil, decode)
}

func checkSize(data []byte) error {
	if len(data) > maxFileSize {
		return ErrTooLarge
	}
	return nil
}

func (s *Store) write(f paths.File, data []byte) error {
	if err := s.fs.WriteFileAtomic(f.Path, data, f.Mode); err != nil {
		return &fileError{kind: ErrWrite, cause: err}
	}
	return nil
}
