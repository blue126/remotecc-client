package paths

import (
	"errors"
	"runtime"
	"testing"
)

func TestDefaultRoots(t *testing.T) {
	for goos, want := range map[string]Roots{
		"darwin": {"/Library/Application Support/remotecc", "/Library/Application Support/remotecc"},
		"linux":  {"/opt/remotecc", "/opt/remotecc"},
	} {
		got, ok := defaultRootsOf(goos)
		if !ok || got != want {
			t.Errorf("%s: %+v, %v", goos, got, ok)
		}
		if _, err := stateFiles(goos, got); err != nil {
			t.Errorf("%s: %v", goos, err)
		}
	}
	for _, goos := range []string{"windows", "plan9"} {
		if got, ok := defaultRootsOf(goos); ok || got != (Roots{}) {
			t.Errorf("%s: %+v, %v", goos, got, ok)
		}
	}
}

func TestStateFiles(t *testing.T) {
	for _, tc := range []struct {
		goos  string
		roots Roots
		dir   string
	}{
		{"darwin", Roots{"/p", "/d"}, "/d/"},
		{"linux", Roots{"/p", "/d/"}, "/d/"},
		{"linux", Roots{"/", "/"}, "/"},
		{"windows", Roots{`C:\Program Files\remotecc`, `D:\ProgramData\remotecc`}, `D:\ProgramData\remotecc\`},
		{"windows", Roots{`C:\p`, `d:/data/`}, `d:/data\`},
		{"windows", Roots{`C:\`, `C:\`}, `C:\`},
		{"windows", Roots{`\\srv\share`, `\\srv\share\d`}, `\\srv\share\d\`},
	} {
		got, err := stateFiles(tc.goos, tc.roots)
		want := StateFileSet{
			State:        File{tc.dir + "state.json", 0o600},
			AntiRollback: File{tc.dir + "antirollback.json", 0o600},
			Device:       File{tc.dir + "device.json", 0o600},
			WGKey:        File{tc.dir + "wg.key", 0o600},
		}
		if err != nil || got != want {
			t.Errorf("%s %+v: %+v, %v", tc.goos, tc.roots, got, err)
		}
	}
}

func TestStateFilesRefusesRoots(t *testing.T) {
	good := map[string]string{"darwin": "/r", "linux": "/r", "windows": `C:\r`}
	bad := map[string][]string{
		"darwin":  {"", ".", "r", "./r", "../r", `C:\r`, `\r`, " /r"},
		"linux":   {"", ".", "r", "./r", "../r", `C:\r`, `\r`, " /r"},
		"windows": {"", ".", "r", `.\r`, `..\r`, "/r", `\r`, "C:", "C:r", `1:\r`, `\\`, `\\srv`, `\\srv\`, `\\\share`, `\\srv\\share`, `\\.\C:\r`, `\\?\C:\r`},
	}
	for goos, list := range bad {
		for _, root := range list {
			for _, roots := range []Roots{{Program: good[goos], Data: root}, {Program: root, Data: good[goos]}} {
				if got, err := stateFiles(goos, roots); !errors.Is(err, ErrRoots) || got != (StateFileSet{}) {
					t.Errorf("%s: %+v: %+v, %v", goos, roots, got, err)
				}
			}
		}
	}
}

func TestLockFile(t *testing.T) {
	for _, tc := range []struct {
		goos  string
		roots Roots
		want  string
	}{
		{"darwin", Roots{"/p", "/d"}, "/d/daemon.lock"},
		{"darwin", Roots{"/Library/Application Support/remotecc", "/Library/Application Support/remotecc"}, "/Library/Application Support/remotecc/daemon.lock"},
		{"linux", Roots{"/p", "/d/"}, "/d/daemon.lock"},
		{"linux", Roots{"/", "/"}, "/daemon.lock"},
		{"windows", Roots{`C:\Program Files\remotecc`, `D:\ProgramData\remotecc`}, `D:\ProgramData\remotecc\daemon.lock`},
		{"windows", Roots{`C:\p`, `d:/data/`}, `d:/data\daemon.lock`},
		{"windows", Roots{`C:\`, `C:\`}, `C:\daemon.lock`},
		{"windows", Roots{`\\srv\share`, `\\srv\share\d`}, `\\srv\share\d\daemon.lock`},
	} {
		got, err := lockFile(tc.goos, tc.roots)
		if err != nil || got != (File{tc.want, 0o600}) {
			t.Errorf("%s %+v: %+v, %v", tc.goos, tc.roots, got, err)
		}
	}
	for goos, want := range map[string]string{
		"darwin": "/Library/Application Support/remotecc/daemon.lock",
		"linux":  "/opt/remotecc/daemon.lock",
	} {
		roots, _ := defaultRootsOf(goos)
		if got, err := lockFile(goos, roots); err != nil || got != (File{want, 0o600}) {
			t.Errorf("%s default: %+v, %v", goos, got, err)
		}
	}
}

func TestLockFileRefusesRoots(t *testing.T) {
	good := map[string]string{"darwin": "/r", "linux": "/r", "windows": `C:\r`}
	bad := map[string][]string{
		"darwin":  {"", ".", "r", "./r", "../r", `C:\r`, `\r`, " /r"},
		"linux":   {"", ".", "r", "./r", "../r", `C:\r`, `\r`, " /r"},
		"windows": {"", ".", "r", `.\r`, `..\r`, "/r", `\r`, "C:", "C:r", `1:\r`, `\\`, `\\srv`, `\\srv\`, `\\\share`, `\\srv\\share`, `\\.\C:\r`, `\\?\C:\r`},
	}
	for goos, list := range bad {
		for _, root := range list {
			for _, roots := range []Roots{{Program: good[goos], Data: root}, {Program: root, Data: good[goos]}} {
				if got, err := lockFile(goos, roots); !errors.Is(err, ErrRoots) || got != (File{}) {
					t.Errorf("%s: %+v: %+v, %v", goos, roots, got, err)
				}
			}
		}
	}
}

func TestStateFilesIgnoreTheEnvironment(t *testing.T) {
	fixed := Roots{"/p", "/d"}
	if runtime.GOOS == "windows" {
		fixed = Roots{`C:\p`, `D:\d`}
	}
	type answer struct {
		roots         Roots
		ok            bool
		files, others StateFileSet
		lock, log     File
		exe           string
	}
	ask := func() answer {
		var a answer
		a.roots, a.ok = DefaultRoots()
		if a.ok {
			var err error
			if a.files, err = StateFiles(a.roots); err != nil {
				t.Fatal(err)
			}
			if a.lock, err = LockFile(a.roots); err != nil {
				t.Fatal(err)
			}
			if a.log, err = DaemonLog(a.roots); err != nil {
				t.Fatal(err)
			}
			if a.exe, err = ServiceExecutable(a.roots); err != nil {
				t.Fatal(err)
			}
		}
		var err error
		if a.others, err = StateFiles(fixed); err != nil {
			t.Fatal(err)
		}
		return a
	}
	want := ask()
	for _, name := range []string{
		"HOME", "USERPROFILE", "ProgramFiles", "ProgramData", "ProgramW6432", "SystemDrive", "ALLUSERSPROFILE",
		"APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "PATH", "TMPDIR", "PWD",
	} {
		for _, value := range []string{"", "/elsewhere", `E:\elsewhere`} {
			t.Run(name+"="+value, func(t *testing.T) {
				t.Setenv(name, value)
				if got := ask(); got != want {
					t.Errorf("%+v, want %+v", got, want)
				}
			})
		}
	}
}

func TestDaemonLog(t *testing.T) {
	for _, tc := range []struct {
		goos  string
		roots Roots
		want  string
	}{
		{"darwin", Roots{"/p", "/d"}, "/d/logs/daemon.log"},
		{"darwin", Roots{"/p", "/d/"}, "/d/logs/daemon.log"},
		{"linux", Roots{"/", "/"}, "/logs/daemon.log"},
		{"windows", Roots{`C:\Program Files\remotecc`, `D:\ProgramData\remotecc`}, `D:\ProgramData\remotecc\logs\daemon.log`},
		{"windows", Roots{`C:\p`, `d:/data/`}, `d:/data\logs\daemon.log`},
		{"windows", Roots{`C:\`, `C:\`}, `C:\logs\daemon.log`},
		{"windows", Roots{`\\srv\share`, `\\srv\share\d`}, `\\srv\share\d\logs\daemon.log`},
	} {
		got, err := daemonLog(tc.goos, tc.roots)
		if err != nil || got != (File{tc.want, 0o600}) {
			t.Errorf("%s %+v: %+v, %v", tc.goos, tc.roots, got, err)
		}
	}
	for goos, want := range map[string]string{
		"darwin": "/Library/Application Support/remotecc/logs/daemon.log",
		"linux":  "/opt/remotecc/logs/daemon.log",
	} {
		roots, _ := defaultRootsOf(goos)
		if got, err := daemonLog(goos, roots); err != nil || got != (File{want, 0o600}) {
			t.Errorf("%s default: %+v, %v", goos, got, err)
		}
	}
	if LogDirMode != 0o700 {
		t.Errorf("LogDirMode %v", LogDirMode)
	}
}

func TestDaemonLogRefusesRoots(t *testing.T) {
	good := map[string]string{"darwin": "/r", "linux": "/r", "windows": `C:\r`}
	bad := map[string][]string{
		"darwin":  {"", ".", "r", "./r", "../r", `C:\r`, `\r`, " /r"},
		"linux":   {"", ".", "r", "./r", "../r", `C:\r`, `\r`, " /r"},
		"windows": {"", ".", "r", `.\r`, `..\r`, "/r", `\r`, "C:", "C:r", `1:\r`, `\\`, `\\srv`, `\\srv\`, `\\\share`, `\\srv\\share`, `\\.\C:\r`, `\\?\C:\r`},
	}
	for goos, list := range bad {
		for _, root := range list {
			for _, roots := range []Roots{{Program: good[goos], Data: root}, {Program: root, Data: good[goos]}} {
				if got, err := daemonLog(goos, roots); !errors.Is(err, ErrRoots) || got != (File{}) {
					t.Errorf("%s: %+v: %+v, %v", goos, roots, got, err)
				}
			}
		}
	}
}

func TestServiceExecutable(t *testing.T) {
	for _, tc := range []struct {
		goos  string
		roots Roots
		want  string
	}{
		{"darwin", Roots{"/p", "/d"}, "/p/current/remotecc"},
		{"darwin", Roots{"/p/", "/d"}, "/p/current/remotecc"},
		{"darwin", Roots{"/Library/Application Support/remotecc", "/Library/Application Support/remotecc"}, "/Library/Application Support/remotecc/current/remotecc"},
		{"linux", Roots{"/", "/"}, "/current/remotecc"},
		{"linux", Roots{"/opt/remotecc", "/d"}, "/opt/remotecc/current/remotecc"},
	} {
		got, err := serviceExecutable(tc.goos, tc.roots)
		if err != nil || got != tc.want {
			t.Errorf("%s %+v: %q, %v", tc.goos, tc.roots, got, err)
		}
	}
	for goos, want := range map[string]string{
		"darwin": "/Library/Application Support/remotecc/current/remotecc",
		"linux":  "/opt/remotecc/current/remotecc",
	} {
		roots, _ := defaultRootsOf(goos)
		if got, err := serviceExecutable(goos, roots); err != nil || got != want {
			t.Errorf("%s default: %q, %v", goos, got, err)
		}
	}
	for _, roots := range []Roots{{`C:\Program Files\remotecc`, `D:\ProgramData\remotecc`}, {`C:\`, `C:\`}} {
		if got, err := serviceExecutable("windows", roots); !errors.Is(err, ErrNoCurrent) || got != "" {
			t.Errorf("windows %+v: %q, %v", roots, got, err)
		}
	}
	if ServiceLabel != "com.github.blue126.remotecc" {
		t.Errorf("ServiceLabel %q", ServiceLabel)
	}
}

func TestServiceExecutableRefusesRoots(t *testing.T) {
	good := map[string]string{"darwin": "/r", "linux": "/r", "windows": `C:\r`}
	bad := map[string][]string{
		"darwin":  {"", ".", "r", "./r", "../r", `C:\r`, `\r`, " /r"},
		"linux":   {"", ".", "r", "./r", "../r", `C:\r`, `\r`, " /r"},
		"windows": {"", ".", "r", `.\r`, `..\r`, "/r", `\r`, "C:", "C:r", `1:\r`, `\\`, `\\srv`, `\\srv\`, `\\\share`, `\\srv\\share`, `\\.\C:\r`, `\\?\C:\r`},
	}
	for goos, list := range bad {
		for _, root := range list {
			for _, roots := range []Roots{{Program: good[goos], Data: root}, {Program: root, Data: good[goos]}} {
				if got, err := serviceExecutable(goos, roots); !errors.Is(err, ErrRoots) || got != "" {
					t.Errorf("%s: %+v: %q, %v", goos, roots, got, err)
				}
			}
		}
	}
}

func TestInstallLog(t *testing.T) {
	for _, tc := range []struct {
		goos  string
		roots Roots
		want  string
	}{
		{"darwin", Roots{"/p", "/d/"}, "/d/logs/install.log"},
		{"linux", Roots{"/", "/"}, "/logs/install.log"},
		{"windows", Roots{`C:\p`, `D:\ProgramData\remotecc`}, `D:\ProgramData\remotecc\logs\install.log`},
	} {
		got, err := installLog(tc.goos, tc.roots)
		if err != nil || got != (File{tc.want, 0o600}) {
			t.Errorf("%s %+v: %+v, %v", tc.goos, tc.roots, got, err)
		}
	}
	if _, err := installLog("darwin", Roots{"/p", "d"}); !errors.Is(err, ErrRoots) {
		t.Errorf("relative root: %v", err)
	}
}

func TestEmployeeFilesAndSSHConfig(t *testing.T) {
	got, err := employeeFiles("darwin", "/Users/a/EmployeeWorkspace/remotecc/demo/")
	want := EmployeeFileSet{
		ClientKey:  "/Users/a/EmployeeWorkspace/remotecc/demo/client-key",
		KnownHosts: "/Users/a/EmployeeWorkspace/remotecc/demo/known_hosts",
		SSHConfig:  "/Users/a/EmployeeWorkspace/remotecc/demo/ssh_config",
	}
	if err != nil || got != want {
		t.Errorf("%+v, %v", got, err)
	}
	if _, err := employeeFiles("darwin", "rel"); !errors.Is(err, ErrRoots) {
		t.Errorf("relative state directory: %v", err)
	}
	if p, err := sshConfig("darwin", "/Users/a/"); err != nil || p != "/Users/a/.ssh/config" {
		t.Errorf("ssh config %q, %v", p, err)
	}
	if p, err := sshConfig("windows", `C:\Users\a`); err != nil || p != `C:\Users\a\.ssh\config` {
		t.Errorf("windows ssh config %q, %v", p, err)
	}
	if _, err := sshConfig("darwin", ""); !errors.Is(err, ErrRoots) {
		t.Errorf("empty home: %v", err)
	}
	if EmployeeStateDirMode != 0o700 || EmployeeFileMode != 0o600 || SSHDirMode != 0o700 {
		t.Error("modes")
	}
}

func TestRotatedLog(t *testing.T) {
	log := File{Path: "/d/logs/daemon.log", Mode: 0o600}
	for n, want := range []string{"/d/logs/daemon.log", "/d/logs/daemon.log.1", "/d/logs/daemon.log.2"} {
		if got := RotatedLog(log, n); got != (File{Path: want, Mode: 0o600}) {
			t.Errorf("%d: %+v", n, got)
		}
	}
	if LogBackups != 2 || LogMaxSize > 10_000_000 {
		t.Errorf("%d files of %d bytes", 1+LogBackups, LogMaxSize)
	}
}
