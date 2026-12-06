package darwin

import (
	"bytes"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// errParse reports output that is incomplete or not understood. It never
// leaves this package: callers turn it into the error of their step.
var errParse = errors.New("darwin: unexpected tool output")

// iface is an interface as ifconfig lists it.
type iface struct {
	name string
	up   bool
	mtu  int
	inet []inetAddr
}

// inetAddr is an IPv4 address of an interface. dest is the address of the
// other end of a point-to-point link, or invalid.
type inetAddr struct {
	local, dest netip.Addr
	mask        uint32
}

// hasLocal reports whether the interface has local as an address.
func (i *iface) hasLocal(local netip.Addr) bool {
	for _, a := range i.inet {
		if a.local == local {
			return true
		}
	}
	return false
}

// route is an IPv4 route as netstat lists it.
type route struct {
	dest   netip.Prefix
	host   bool // RTF_HOST
	scoped bool // RTF_IFSCOPE
	netif  string
}

// snapshot is what Configure and Reset see of the system at one time.
type snapshot struct {
	ifaces map[string]*iface
	routes []route
}

var nameRE = regexp.MustCompile(`^utun[0-9]+$`)

// validName reports whether name is that of a utun interface.
func validName(name string) bool { return nameRE.MatchString(name) }

// lines splits complete output into lines. Output that is empty or does not
// end with a newline is incomplete.
func lines(out []byte) ([]string, error) {
	if len(out) == 0 || out[len(out)-1] != '\n' {
		return nil, errParse
	}
	return strings.Split(string(bytes.TrimSuffix(out, []byte("\n"))), "\n"), nil
}

// parseIfconfig reads the output of "ifconfig -a". Lines of an interface
// other than its header and its "inet" lines are skipped.
func parseIfconfig(out []byte) (map[string]*iface, error) {
	ls, err := lines(out)
	if err != nil {
		return nil, err
	}
	ifaces := map[string]*iface{}
	var cur *iface
	for _, l := range ls {
		if l == "" {
			continue
		}
		if l[0] != '\t' && l[0] != ' ' {
			i, err := parseIfHeader(l)
			if err != nil {
				return nil, err
			}
			if ifaces[i.name] != nil {
				return nil, errParse
			}
			ifaces[i.name] = i
			cur = i
			continue
		}
		if cur == nil {
			return nil, errParse
		}
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != "inet" {
			continue
		}
		a, err := parseInet(f[1:])
		if err != nil {
			return nil, err
		}
		cur.inet = append(cur.inet, a)
	}
	if len(ifaces) == 0 {
		return nil, errParse
	}
	return ifaces, nil
}

// parseIfHeader reads a line like
//
//	utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
func parseIfHeader(l string) (*iface, error) {
	name, rest, ok := strings.Cut(l, ": ")
	if !ok || name == "" || strings.ContainsAny(name, " \t") {
		return nil, errParse
	}
	f := strings.Fields(rest)
	if len(f) < 3 || !strings.HasPrefix(f[0], "flags=") {
		return nil, errParse
	}
	hex, list, ok := strings.Cut(strings.TrimPrefix(f[0], "flags="), "<")
	if !ok || !strings.HasSuffix(list, ">") {
		return nil, errParse
	}
	if _, err := strconv.ParseUint(hex, 16, 32); err != nil {
		return nil, errParse
	}
	i := &iface{name: name, mtu: -1}
	for _, flag := range strings.Split(strings.TrimSuffix(list, ">"), ",") {
		if flag == "UP" {
			i.up = true
		}
	}
	for k := 1; k+1 < len(f); k++ {
		if f[k] == "mtu" {
			mtu, err := strconv.Atoi(f[k+1])
			if err != nil || mtu < 0 || f[k+1] != strconv.Itoa(mtu) {
				return nil, errParse
			}
			i.mtu = mtu
			break
		}
	}
	if i.mtu < 0 {
		return nil, errParse
	}
	return i, nil
}

// parseInet reads the fields after "inet", like
//
//	10.0.0.2 --> 10.0.0.1 netmask 0xffffffff
//	192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255
func parseInet(f []string) (inetAddr, error) {
	var a inetAddr
	if len(f) == 0 {
		return a, errParse
	}
	var err error
	if a.local, err = parseAddr4(f[0]); err != nil {
		return a, err
	}
	f = f[1:]
	if len(f) > 0 && f[0] == "-->" {
		if len(f) < 2 {
			return a, errParse
		}
		if a.dest, err = parseAddr4(f[1]); err != nil {
			return a, err
		}
		f = f[2:]
	}
	if len(f) < 2 || f[0] != "netmask" || !strings.HasPrefix(f[1], "0x") {
		return a, errParse
	}
	m, err := strconv.ParseUint(f[1][2:], 16, 32)
	if err != nil {
		return a, errParse
	}
	a.mask = uint32(m)
	return a, nil
}

func parseAddr4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, errParse
	}
	return a, nil
}

// parseNetstat reads the output of "netstat -rn -f inet". The columns are
// found by the names in the header.
func parseNetstat(out []byte) ([]route, error) {
	ls, err := lines(out)
	if err != nil {
		return nil, err
	}
	routes := []route{}
	section, header := false, false
	var flagsCol, netifCol int
	for _, l := range ls {
		f := strings.Fields(l)
		switch {
		case len(f) == 0:
			continue
		case !section:
			if strings.TrimSpace(l) == "Internet:" {
				section = true
			}
			continue
		case !header:
			if f[0] != "Destination" {
				return nil, errParse
			}
			flagsCol, netifCol = -1, -1
			for k, name := range f {
				switch name {
				case "Flags":
					flagsCol = k
				case "Netif":
					netifCol = k
				}
			}
			if flagsCol < 0 || netifCol < 0 {
				return nil, errParse
			}
			header = true
			continue
		}
		if len(f) == 1 && strings.HasSuffix(f[0], ":") {
			break // another family
		}
		if len(f) <= max(flagsCol, netifCol) {
			return nil, errParse
		}
		r := route{
			host:   strings.Contains(f[flagsCol], "H"),
			scoped: strings.Contains(f[flagsCol], "I"),
			netif:  f[netifCol],
		}
		if r.dest, err = parseDest(f[0], r.host); err != nil {
			return nil, err
		}
		routes = append(routes, r)
	}
	if !header {
		return nil, errParse
	}
	return routes, nil
}

// parseDest reads a destination as netstat prints it: "default", a host
// address, or a network with its trailing zero octets left out and maybe a
// prefix length, like "127", "192.168.1", "224.0.0/4" or "10.1.2.3/32".
func parseDest(s string, host bool) (netip.Prefix, error) {
	if s == "default" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), nil
	}
	addr, bits := s, -1
	if a, b, ok := strings.Cut(s, "/"); ok {
		n, err := strconv.Atoi(b)
		if err != nil || n < 0 || n > 32 || b != strconv.Itoa(n) {
			return netip.Prefix{}, errParse
		}
		addr, bits = a, n
	}
	parts := strings.Split(addr, ".")
	if len(parts) > 4 {
		return netip.Prefix{}, errParse
	}
	var b4 [4]byte
	for k, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 || p != strconv.Itoa(n) {
			return netip.Prefix{}, errParse
		}
		b4[k] = byte(n)
	}
	switch {
	case bits >= 0:
	case host:
		if len(parts) != 4 {
			return netip.Prefix{}, errParse
		}
		bits = 32
	default:
		bits = 8 * len(parts)
	}
	return netip.PrefixFrom(netip.AddrFrom4(b4), bits), nil
}
