package darwin

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

const sampleIfconfig = `lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	options=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>
	inet 127.0.0.1 netmask 0xff000000
	inet6 ::1 prefixlen 128
	inet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
	nd6 options=201<PERFORMNUD,DAD>
gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280
stf0: flags=0<> mtu 1280
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	options=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>
	ether 3c:22:fb:00:00:01
	inet6 fe80::1c:1%en0 prefixlen 64 secured scopeid 0xb
	inet 198.51.100.10 netmask 0xffffff00 broadcast 198.51.100.255
	nd6 options=201<PERFORMNUD,DAD>
	media: autoselect
	status: active
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	options=63<RXCSUM,TXCSUM,TSO4,TSO6>
	Configuration:
		id 0:0:0:0:0:0 priority 0 hellotime 0 fwddelay 0
	member: en1 flags=3<LEARNING,DISCOVER>
	        ifmaxaddr 0 port 9 priority 0 path cost 0
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
	inet 192.0.2.2 --> 192.0.2.1 netmask 0xffffffff
utun4: flags=8050<POINTOPOINT,RUNNING,MULTICAST> mtu 1420
XHC20: flags=0<> mtu 0
`

const sampleNetstat = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            198.51.100.1       UGScg                 en0
default            link#20            UCSIg               utun3
127                127.0.0.1          UCS                   lo0
127.0.0.1          127.0.0.1          UH                    lo0
169.254            link#11            UCS                   en0      !
192.0.2.1          192.0.2.2          UH                  utun3
198.51.100         link#11            UCS                   en0      !
198.51.100.1/32    link#11            UCS                   en0      !
198.51.100.1       3c:22:fb:0:0:2     UHLWIir               en0   1183
224.0.0/4          link#11            UmCS                  en0      !
224.0.0.251        1:0:5e:0:0:fb      UHmLWI                en0
255.255.255.255/32 link#11            UCS                   en0      !
`

func TestParseIfconfig(t *testing.T) {
	got, err := parseIfconfig([]byte(sampleIfconfig))
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr
	want := map[string]*iface{
		"lo0":     {name: "lo0", up: true, mtu: 16384, inet: []inetAddr{{local: a("127.0.0.1"), mask: 0xff000000}}},
		"gif0":    {name: "gif0", mtu: 1280},
		"stf0":    {name: "stf0", mtu: 1280},
		"en0":     {name: "en0", up: true, mtu: 1500, inet: []inetAddr{{local: a("198.51.100.10"), mask: 0xffffff00}}},
		"bridge0": {name: "bridge0", up: true, mtu: 1500},
		"utun3":   {name: "utun3", up: true, mtu: 1280, inet: []inetAddr{{local: a("192.0.2.2"), dest: a("192.0.2.1"), mask: hostMask}}},
		"utun4":   {name: "utun4", mtu: 1420},
		"XHC20":   {name: "XHC20"},
	}
	if !reflect.DeepEqual(got, want) {
		for k, v := range got {
			t.Logf("%s: %+v", k, *v)
		}
		t.Error("parse differs")
	}
}

func TestParseIfconfigRejects(t *testing.T) {
	for name, out := range map[string]string{
		"empty":               "",
		"no final newline":    "lo0: flags=8049<UP> mtu 16384",
		"cut inet line":       "utun3: flags=8051<UP> mtu 1280\n\tinet 192.0.2.\n",
		"inet without mask":   "utun3: flags=8051<UP> mtu 1280\n\tinet 192.0.2.2 --> 192.0.2.1\n",
		"inet6 as inet":       "utun3: flags=8051<UP> mtu 1280\n\tinet ::1 netmask 0xffffffff\n",
		"no mtu":              "utun3: flags=8051<UP>\n",
		"negative mtu":        "utun3: flags=8051<UP> mtu -1\n",
		"signed mtu":          "utun3: flags=8051<UP> mtu +1280\n",
		"non-numeric mtu":     "utun3: flags=8051<UP> mtu x\n",
		"bad flags":           "utun3: flags=zz<UP> mtu 1280\n",
		"detail before name":  "\tinet 192.0.2.2 netmask 0xffffffff\n",
		"unknown header":      "something else\n",
		"duplicate interface": "lo0: flags=8049<UP> mtu 16384\nlo0: flags=8049<UP> mtu 16384\n",
		"only blank lines":    "\n\n",
	} {
		if _, err := parseIfconfig([]byte(out)); !errors.Is(err, errParse) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

func TestParseNetstat(t *testing.T) {
	got, err := parseNetstat([]byte(sampleNetstat))
	if err != nil {
		t.Fatal(err)
	}
	p := netip.MustParsePrefix
	want := []route{
		{dest: p("0.0.0.0/0"), netif: "en0"},
		{dest: p("0.0.0.0/0"), scoped: true, netif: "utun3"},
		{dest: p("127.0.0.0/8"), netif: "lo0"},
		{dest: p("127.0.0.1/32"), host: true, netif: "lo0"},
		{dest: p("169.254.0.0/16"), netif: "en0"},
		{dest: p("192.0.2.1/32"), host: true, netif: "utun3"},
		{dest: p("198.51.100.0/24"), netif: "en0"},
		{dest: p("198.51.100.1/32"), netif: "en0"},
		{dest: p("198.51.100.1/32"), host: true, scoped: true, netif: "en0"},
		{dest: p("224.0.0.0/4"), netif: "en0"},
		{dest: p("224.0.0.251/32"), host: true, scoped: true, netif: "en0"},
		{dest: p("255.255.255.255/32"), netif: "en0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("routes\n%+v\nwant\n%+v", got, want)
	}
}

func TestParseNetstatOldColumns(t *testing.T) {
	out := "Routing tables\n\nInternet:\nDestination Gateway Flags Refs Use Netif Expire\n192.0.2.1 192.0.2.2 UH 0 0 utun3\n"
	got, err := parseNetstat([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	want := []route{{dest: netip.MustParsePrefix("192.0.2.1/32"), host: true, netif: "utun3"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("routes %+v", got)
	}
}

func TestParseNetstatRejects(t *testing.T) {
	const head = "Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\n"
	for name, out := range map[string]string{
		"empty":            "",
		"no final newline": head + "default 198.51.100.1 UGScg en0",
		"no section":       "Routing tables\n",
		"no header":        "Routing tables\n\nInternet:\n",
		"other header":     "Routing tables\n\nInternet:\nfoo bar\n",
		"no netif column":  "Routing tables\n\nInternet:\nDestination Gateway Flags\n",
		"short line":       head + "default 198.51.100.1 UGScg\n",
		"bad octet":        head + "192.0.2.300 192.0.2.2 UH utun3\n",
		"bad length":       head + "192.0.2/33 link#1 UCS en0\n",
		"short host":       head + "192.0.2 192.0.2.2 UH utun3\n",
		"name":             head + "localhost 127.0.0.1 UH lo0\n",
		"five octets":      head + "1.2.3.4.5 link#1 UCS en0\n",
	} {
		if _, err := parseNetstat([]byte(out)); !errors.Is(err, errParse) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

func TestParseNetstatStopsAtOtherFamily(t *testing.T) {
	out := "Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\n192.0.2.1 192.0.2.2 UH utun3\n\nInternet6:\nDestination Gateway Flags Netif Expire\n::1 ::1 UHL lo0\n"
	got, err := parseNetstat([]byte(out))
	if err != nil || len(got) != 1 {
		t.Errorf("routes %+v, error %v", got, err)
	}
}

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{
		"utun0": true, "utun12": true, "utun": false, "en0": false, "utun1 ": false, "utun-1": false, "xutun1": false,
	} {
		if validName(name) != want {
			t.Errorf("validName(%q) = %v", name, !want)
		}
	}
}
