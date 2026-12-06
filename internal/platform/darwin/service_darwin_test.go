package darwin

import (
	"errors"
	"reflect"
	"testing"

	"github.com/kardianos/service"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Service = (*Service)(nil)

const (
	testLabel  = "com.example.remotecc"
	testExe    = "/p/current/remotecc"
	testLogDir = "/d/logs"
)

func TestServiceConfig(t *testing.T) {
	var got *service.Config
	saved := newService
	t.Cleanup(func() { newService = saved })
	newService = func(i service.Interface, c *service.Config) (service.Service, error) {
		if _, ok := i.(program); !ok {
			t.Errorf("interface %T", i)
		}
		got = c
		return &fakeSvc{}, nil
	}
	if _, err := NewService(testLabel, testExe, testLogDir); err != nil {
		t.Fatal(err)
	}
	want := &service.Config{
		Name:       testLabel,
		Executable: testExe,
		Arguments:  []string{"daemon"},
		Option:     service.KeyValue{"KeepAlive": true, "RunAtLoad": true, "LogDirectory": testLogDir},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("config %+v, want %+v", got, want)
	}
}

// TestNewServiceIsLaunchd builds the real service, which touches no file.
func TestNewServiceIsLaunchd(t *testing.T) {
	s, err := NewService(testLabel, testExe, testLogDir)
	if err != nil {
		t.Fatal(err)
	}
	if p := s.svc.Platform(); p != "darwin-launchd" {
		t.Errorf("platform %q", p)
	}
	if n := s.svc.String(); n != testLabel {
		t.Errorf("name %q", n)
	}
}

func TestNewServiceRefusesConfig(t *testing.T) {
	saved := newService
	t.Cleanup(func() { newService = saved })
	newService = func(service.Interface, *service.Config) (service.Service, error) {
		t.Error("service.New called")
		return &fakeSvc{}, nil
	}
	for _, args := range [][3]string{
		{"", testExe, testLogDir},
		{testLabel, "", testLogDir},
		{testLabel, "current/remotecc", testLogDir},
		{testLabel, testExe, ""},
		{testLabel, testExe, "logs"},
	} {
		if s, err := NewService(args[0], args[1], args[2]); !errors.Is(err, ErrServiceConfig) || s != nil {
			t.Errorf("%q: %v, %v", args, s, err)
		}
	}
}

func TestNewServiceWrapsError(t *testing.T) {
	saved := newService
	t.Cleanup(func() { newService = saved })
	boom := errors.New("boom")
	newService = func(service.Interface, *service.Config) (service.Service, error) { return nil, boom }
	if s, err := NewService(testLabel, testExe, testLogDir); !errors.Is(err, boom) || s != nil {
		t.Errorf("%v, %v", s, err)
	}
}

// fakeSvc is a service.Service that counts calls and returns what it is
// given.
type fakeSvc struct {
	calls  map[string]int
	err    error // of Install, Uninstall, Start and Stop
	status service.Status
	stErr  error
	// afterRunning makes Status report running once Uninstall was called;
	// otherwise it reports not installed then.
	afterRunning bool
}

func (f *fakeSvc) count(name string) error {
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[name]++
	return f.err
}

func (f *fakeSvc) Run() error       { return f.count("Run") }
func (f *fakeSvc) Start() error     { return f.count("Start") }
func (f *fakeSvc) Stop() error      { return f.count("Stop") }
func (f *fakeSvc) Restart() error   { return f.count("Restart") }
func (f *fakeSvc) Install() error   { return f.count("Install") }
func (f *fakeSvc) Uninstall() error { return f.count("Uninstall") }
func (f *fakeSvc) Logger(chan<- error) (service.Logger, error) {
	return nil, f.count("Logger")
}
func (f *fakeSvc) SystemLogger(chan<- error) (service.Logger, error) {
	return nil, f.count("SystemLogger")
}
func (f *fakeSvc) String() string   { return testLabel }
func (f *fakeSvc) Platform() string { return "fake" }
func (f *fakeSvc) Status() (service.Status, error) {
	_ = f.count("Status")
	switch {
	case f.calls["Uninstall"] == 0:
		return f.status, f.stErr
	case f.afterRunning:
		return service.StatusRunning, nil
	}
	return service.StatusUnknown, service.ErrNotInstalled
}

// only checks that exactly the named calls were made, as often as named.
func (f *fakeSvc) only(t *testing.T, names ...string) {
	t.Helper()
	want := map[string]int{}
	for _, n := range names {
		want[n]++
	}
	if len(f.calls) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(f.calls, want) {
		t.Errorf("calls %v, want %v", f.calls, want)
	}
}

func TestServiceDelegates(t *testing.T) {
	boom := errors.New("boom")
	for name, call := range map[string]func(*Service) error{
		"Install": (*Service).Install,
		"Start":   (*Service).Start,
		"Stop":    (*Service).Stop,
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeSvc{}
			if err := call(&Service{svc: f}); err != nil {
				t.Errorf("err %v", err)
			}
			f.only(t, name)

			f = &fakeSvc{err: boom}
			if err := call(&Service{svc: f}); !errors.Is(err, boom) {
				t.Errorf("err %v, want it to wrap %v", err, boom)
			}
			f.only(t, name)
		})
	}
}

func TestServiceStatus(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name    string
		status  service.Status
		err     error
		want    port.ServiceStatus
		wantErr error
	}{
		{"running", service.StatusRunning, nil, port.ServiceRunning, nil},
		{"stopped", service.StatusStopped, nil, port.ServiceStopped, nil},
		{"not installed", service.StatusUnknown, service.ErrNotInstalled, port.ServiceNotInstalled, nil},
		{"error", service.StatusUnknown, boom, port.ServiceUnknown, boom},
		{"error while running", service.StatusRunning, boom, port.ServiceUnknown, boom},
		{"unknown without error", service.StatusUnknown, nil, port.ServiceUnknown, ErrServiceStatus},
		{"out of range", service.Status(9), nil, port.ServiceUnknown, ErrServiceStatus},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSvc{status: tc.status, stErr: tc.err}
			got, err := (&Service{svc: f}).Status()
			if got != tc.want {
				t.Errorf("status %q, want %q", got, tc.want)
			}
			if tc.wantErr == nil && err != nil || tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("err %v, want %v", err, tc.wantErr)
			}
			f.only(t, "Status")
		})
	}
}

func TestServiceUninstall(t *testing.T) {
	boom := errors.New("boom")
	f := &fakeSvc{stErr: service.ErrNotInstalled}
	if err := (&Service{svc: f}).Uninstall(); err != nil {
		t.Errorf("not installed: %v", err)
	}
	f.only(t, "Status")

	f = &fakeSvc{stErr: boom}
	if err := (&Service{svc: f}).Uninstall(); !errors.Is(err, boom) {
		t.Errorf("status error: err %v, want it to wrap %v", err, boom)
	}
	f.only(t, "Status")

	for _, st := range []service.Status{service.StatusStopped, service.StatusRunning} {
		f = &fakeSvc{status: st}
		if err := (&Service{svc: f}).Uninstall(); err != nil {
			t.Errorf("%v: %v", st, err)
		}
		f.only(t, "Status", "Uninstall", "Status")

		f = &fakeSvc{status: st, err: boom}
		if err := (&Service{svc: f}).Uninstall(); !errors.Is(err, boom) {
			t.Errorf("%v: err %v, want it to wrap %v", st, err, boom)
		}
		f.only(t, "Status", "Uninstall")

		f = &fakeSvc{status: st, afterRunning: true}
		if err := (&Service{svc: f}).Uninstall(); !errors.Is(err, errStillLoaded) {
			t.Errorf("%v, still running: err %v", st, err)
		}
		f.only(t, "Status", "Uninstall", "Status")
	}
}

func TestServiceRestartSelf(t *testing.T) {
	saved := exit
	t.Cleanup(func() { exit = saved })
	var codes []int
	exit = func(code int) { codes = append(codes, code) }
	f := &fakeSvc{}
	if err := (&Service{svc: f}).RestartSelf(); err != nil {
		t.Errorf("err %v", err)
	}
	if len(codes) != 1 || codes[0] != RestartExitCode {
		t.Errorf("exit codes %v, want [%d]", codes, RestartExitCode)
	}
	if RestartExitCode != 75 {
		t.Errorf("RestartExitCode %d", RestartExitCode)
	}
	f.only(t)
}
