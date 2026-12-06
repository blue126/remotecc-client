package update

import (
	"errors"
	"testing"
)

func TestParseVersion(t *testing.T) {
	for _, s := range []string{
		"0.0.0", "1.2.3", "10.20.30", "1.2.3-rc.1", "0.0.0-dev", "1.0.0-alpha-a.b-c", "1.2.3+build.5",
		"1.2.3-rc.1+exp.sha.5114f85", "1.0.0-0A.is.legal", "1.0.0+0.build.1-rc.10000aaa-kk-0.1",
	} {
		if _, err := ParseVersion(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{
		"", "v1.2.3", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.3-", "1.2.3+", "1.2.3-01",
		"1.2.3-a..b", "1.2.3-a_b", "1.2.3+a+b", "a.b.c", "-1.2.3", "1.2.3 ", "1.2.3-é",
		"99999999999999999999.0.0",
	} {
		if _, err := ParseVersion(s); !errors.Is(err, ErrVersion) {
			t.Errorf("%q: %v, want ErrVersion", s, err)
		}
	}
	v, err := ParseVersion("1.2.3-rc.1+b")
	if err != nil || v.Major != 1 || v.Minor != 2 || v.Patch != 3 || len(v.Pre) != 2 || v.Build != "b" {
		t.Errorf("%+v, %v", v, err)
	}
}

func TestCompare(t *testing.T) {
	// The precedence example of SemVer 2.0.0, ascending.
	order := []string{
		"0.0.0-dev", "0.0.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
		"1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "2.0.0", "2.1.0", "2.1.1", "10.0.0",
	}
	for i, a := range order {
		for j, b := range order {
			c, err := CompareVersions(a, b)
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if err != nil || c != want {
				t.Errorf("%s vs %s: %d, %v, want %d", a, b, c, err, want)
			}
		}
	}
	if c, _ := CompareVersions("1.0.0+a", "1.0.0+b"); c != 0 {
		t.Errorf("build metadata counts: %d", c)
	}
	if c, _ := CompareVersions("1.0.0-99999999999999999999", "1.0.0-99999999999999999998"); c != 1 {
		t.Errorf("long numeric identifiers: %d", c)
	}
	if _, err := CompareVersions("1.0.0", "x"); !errors.Is(err, ErrVersion) {
		t.Errorf("%v", err)
	}
	if _, err := CompareVersions("x", "1.0.0"); !errors.Is(err, ErrVersion) {
		t.Errorf("%v", err)
	}
}

func TestIsDowngrade(t *testing.T) {
	for _, tc := range []struct {
		version, highest string
		want             bool
		bad              bool
	}{
		{"1.0.0", "", false, false},
		{"0.0.0-dev", "", false, false},
		{"1.0.0", "1.0.0", false, false},
		{"1.0.1", "1.0.0", false, false},
		{"0.9.9", "1.0.0", true, false},
		{"1.0.0-rc.1", "1.0.0", true, false},
		{"0.0.0-dev", "0.1.0", true, false},
		{"x", "", false, true},
		{"1.0.0", "x", false, true},
	} {
		got, err := IsDowngrade(tc.version, tc.highest)
		if got != tc.want || (err != nil) != tc.bad {
			t.Errorf("%s over %s: %v, %v", tc.version, tc.highest, got, err)
		}
	}
}
