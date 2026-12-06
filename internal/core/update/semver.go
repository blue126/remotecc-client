package update

import (
	"errors"
	"strconv"
	"strings"
)

// ErrVersion reports a string that is not a SemVer 2.0.0 version without a
// "v" prefix.
var ErrVersion = errors.New("update: not a semantic version")

// Version is a parsed SemVer 2.0.0 version. Build metadata is kept but does
// not take part in comparisons.
type Version struct {
	Major, Minor, Patch uint64
	// Pre are the dot-separated identifiers of the pre-release, or nil.
	Pre []string
	// Build is the build metadata after "+", or "".
	Build string
}

// ParseVersion parses s as a SemVer 2.0.0 version, such as 1.2.3,
// 1.2.3-rc.1 or 1.2.3+build.5. A "v" prefix, leading zeros in a number and
// empty identifiers are rejected with ErrVersion.
func ParseVersion(s string) (Version, error) {
	var v Version
	rest, build, hasBuild := strings.Cut(s, "+")
	if hasBuild {
		if !identifiers(build, false) {
			return Version{}, ErrVersion
		}
		v.Build = build
	}
	core, pre, hasPre := strings.Cut(rest, "-")
	if hasPre {
		if !identifiers(pre, true) {
			return Version{}, ErrVersion
		}
		v.Pre = strings.Split(pre, ".")
	}
	nums := strings.Split(core, ".")
	if len(nums) != 3 {
		return Version{}, ErrVersion
	}
	for i, p := range []*uint64{&v.Major, &v.Minor, &v.Patch} {
		n, ok := number(nums[i])
		if !ok {
			return Version{}, ErrVersion
		}
		*p = n
	}
	return v, nil
}

// number parses a numeric identifier: digits only, no leading zero.
func number(s string) (uint64, bool) {
	if s == "" || (len(s) > 1 && s[0] == '0') || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

// identifiers checks dot-separated identifiers of [0-9A-Za-z-]. In a
// pre-release a numeric identifier must not have a leading zero.
func identifiers(s string, pre bool) bool {
	for _, id := range strings.Split(s, ".") {
		if id == "" {
			return false
		}
		for _, r := range id {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-') {
				return false
			}
		}
		if pre && isNumeric(id) && len(id) > 1 && id[0] == '0' {
			return false
		}
	}
	return true
}

func isNumeric(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

// Compare returns -1, 0 or +1 as v has lower, equal or higher precedence
// than w by SemVer 2.0.0: a pre-release is lower than its release, and
// build metadata is ignored.
func (v Version) Compare(w Version) int {
	for _, d := range [][2]uint64{{v.Major, w.Major}, {v.Minor, w.Minor}, {v.Patch, w.Patch}} {
		if d[0] != d[1] {
			return cmp(d[0] < d[1])
		}
	}
	switch {
	case len(v.Pre) == 0 && len(w.Pre) == 0:
		return 0
	case len(v.Pre) == 0:
		return 1
	case len(w.Pre) == 0:
		return -1
	}
	for i := 0; i < len(v.Pre) && i < len(w.Pre); i++ {
		a, b := v.Pre[i], w.Pre[i]
		if a == b {
			continue
		}
		an, bn := isNumeric(a), isNumeric(b)
		switch {
		case an && bn:
			x, _ := strconv.ParseUint(a, 10, 64)
			y, _ := strconv.ParseUint(b, 10, 64)
			if x == y { // only when too large for uint64
				return cmp(len(a) < len(b) || len(a) == len(b) && a < b)
			}
			return cmp(x < y)
		case an:
			return -1
		case bn:
			return 1
		}
		return cmp(a < b)
	}
	switch {
	case len(v.Pre) < len(w.Pre):
		return -1
	case len(v.Pre) > len(w.Pre):
		return 1
	}
	return 0
}

func cmp(less bool) int {
	if less {
		return -1
	}
	return 1
}

// CompareVersions parses a and b and compares them like Version.Compare.
func CompareVersions(a, b string) (int, error) {
	va, err := ParseVersion(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseVersion(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}

// IsDowngrade reports whether installing version would go below highest,
// the highest verified release recorded in antirollback.json. An empty
// highest means none is recorded, and nothing is a downgrade. A version that
// does not parse is ErrVersion.
func IsDowngrade(version, highest string) (bool, error) {
	if highest == "" {
		_, err := ParseVersion(version)
		return false, err
	}
	c, err := CompareVersions(version, highest)
	return c < 0, err
}
