// Prototype: unprivileged WireGuard agent (wireguard-go + gVisor netstack).
// Not production code. Runs as a normal user: no TUN, no routes, no sudo.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type tcpForward struct {
	Listen string `json:"listen"` // local host:port (client side)
	Target string `json:"target"` // overlay host:port
}

type portRange struct {
	ListenIP string `json:"listen_ip"` // client side: local bind IP; server side: unused
	TargetIP string `json:"target_ip"` // client side: overlay IP; server side: host IP
	From     int    `json:"from"`
	To       int    `json:"to"`
}

type serveTCP struct {
	Port   int    `json:"port"`   // overlay port to listen on inside netstack
	Target string `json:"target"` // host host:port to relay to
}

type config struct {
	PrivateKey    string     `json:"private_key"`
	Address       string     `json:"address"`
	PeerPublicKey string     `json:"peer_public_key"`
	Endpoint      string     `json:"endpoint"`
	ListenPort    int        `json:"listen_port"`
	AllowedIP     string     `json:"allowed_ip"`
	MTU           int        `json:"mtu"`
	Keepalive     int        `json:"keepalive"`
	ControlSocket string     `json:"control_socket"`
	LockFile      string     `json:"lock_file"`
	LocalTCP      []tcpForward `json:"local_tcp"`
	LocalUDP      *portRange `json:"local_udp"`
	ServeTCP      []serveTCP `json:"serve_tcp"`
	ServeUDP      *portRange `json:"serve_udp"`
}

func b64hex(s string) string {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		log.Fatalf("invalid key")
	}
	return hex.EncodeToString(b)
}

var lockHandle *os.File

type agent struct {
	cfg  config
	dev  *device.Device
	tnet *netstack.Net
	gw   netip.Prefix
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: wgagent run CONFIG | nc SOCK HOST PORT | status SOCK | endpoint SOCK HOST:PORT")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		run(os.Args[2])
	case "nc":
		ncmd(os.Args[2], net.JoinHostPort(os.Args[3], os.Args[4]))
	case "status":
		fmt.Println(control(os.Args[2], "STATUS"))
	case "endpoint":
		fmt.Println(control(os.Args[2], "ENDPOINT "+os.Args[3]))
	default:
		os.Exit(2)
	}
}

func run(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatal(err)
	}
	// One agent per device key: a second process would make the Hub endpoint flap.
	if cfg.LockFile != "" {
		f, err := os.OpenFile(cfg.LockFile, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		if err := lockFile(f); err != nil {
			fmt.Fprintln(os.Stderr, "AGENT_ALREADY_RUNNING")
			os.Exit(3)
		}
		lockHandle = f // keep the descriptor (and the lock) for the process lifetime
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	addr := netip.MustParseAddr(cfg.Address)
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, cfg.MTU)
	if err != nil {
		log.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wg: "))
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s\npersistent_keepalive_interval=%d\n",
		b64hex(cfg.PrivateKey), cfg.ListenPort, b64hex(cfg.PeerPublicKey), cfg.AllowedIP, cfg.Keepalive)
	if cfg.Endpoint != "" {
		uapi += "endpoint=" + cfg.Endpoint + "\n"
	}
	if err := dev.IpcSet(uapi); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	a := &agent{cfg: cfg, dev: dev, tnet: tnet, gw: netip.MustParsePrefix(cfg.AllowedIP)}
	for _, f := range cfg.LocalTCP {
		go a.localTCP(f)
	}
	if cfg.LocalUDP != nil {
		a.localUDP(*cfg.LocalUDP)
	}
	for _, s := range cfg.ServeTCP {
		go a.serveTCP(s)
	}
	if cfg.ServeUDP != nil {
		a.serveUDP(*cfg.ServeUDP)
	}
	if cfg.ControlSocket != "" {
		go a.controlLoop()
	}
	log.Printf("agent up: %s mtu=%d", cfg.Address, cfg.MTU)
	select {}
}

func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

// The agent only ever dials the assigned VM, never an arbitrary overlay address.
func (a *agent) dialVM(target string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(target)
	if err != nil || !a.gw.Contains(ap.Addr()) {
		return nil, errors.New("target not allowed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return a.tnet.DialContext(ctx, "tcp", target)
}

func (a *agent) localTCP(f tcpForward) {
	ln, err := net.Listen("tcp", f.Listen)
	if err != nil {
		log.Fatalf("listen %s: %v", f.Listen, err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func() {
			r, err := a.dialVM(f.Target)
			if err != nil {
				c.Close()
				return
			}
			pipe(c, r)
		}()
	}
}

// Client side: one loopback UDP socket per port, each relayed to the same port on the VM.
func (a *agent) localUDP(r portRange) {
	target := netip.MustParseAddr(r.TargetIP)
	for p := r.From; p <= r.To; p++ {
		lc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(r.ListenIP), Port: p})
		if err != nil {
			log.Fatalf("udp listen %d: %v", p, err)
		}
		go func(p int, lc *net.UDPConn) {
			var mu sync.Mutex
			sessions := map[string]net.Conn{}
			buf := make([]byte, 65535)
			for {
				n, from, err := lc.ReadFromUDP(buf)
				if err != nil {
					return
				}
				key := from.String()
				mu.Lock()
				rc := sessions[key]
				if rc == nil {
					rc, err = a.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(target, uint16(p)))
					if err != nil {
						mu.Unlock()
						continue
					}
					sessions[key] = rc
					go func(rc net.Conn, from *net.UDPAddr) {
						b := make([]byte, 65535)
						for {
							rc.SetReadDeadline(time.Now().Add(10 * time.Minute))
							m, err := rc.Read(b)
							if err != nil {
								break
							}
							lc.WriteToUDP(b[:m], from)
						}
						mu.Lock()
						delete(sessions, from.String())
						mu.Unlock()
						rc.Close()
					}(rc, from)
				}
				mu.Unlock()
				rc.Write(buf[:n])
			}
		}(p, lc)
	}
	log.Printf("udp forward %s:%d-%d -> %s", r.ListenIP, r.From, r.To, r.TargetIP)
}

// VM-simulator side: accept TCP inside the overlay and relay to a host service.
func (a *agent) serveTCP(s serveTCP) {
	ln, err := a.tnet.ListenTCP(&net.TCPAddr{Port: s.Port})
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func() {
			r, err := net.Dial("tcp", s.Target)
			if err != nil {
				c.Close()
				return
			}
			pipe(c, r)
		}()
	}
}

// VM-simulator side: overlay UDP port P relayed to host TargetIP:P.
func (a *agent) serveUDP(r portRange) {
	for p := r.From; p <= r.To; p++ {
		lc, err := a.tnet.ListenUDP(&net.UDPAddr{Port: p})
		if err != nil {
			log.Fatal(err)
		}
		go func(p int) {
			var mu sync.Mutex
			sessions := map[string]*net.UDPConn{}
			buf := make([]byte, 65535)
			for {
				n, from, err := lc.ReadFrom(buf)
				if err != nil {
					return
				}
				mu.Lock()
				hc := sessions[from.String()]
				if hc == nil {
					hc, err = net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(r.TargetIP), Port: p})
					if err != nil {
						mu.Unlock()
						continue
					}
					sessions[from.String()] = hc
					go func(hc *net.UDPConn, from net.Addr) {
						b := make([]byte, 65535)
						for {
							m, err := hc.Read(b)
							if err != nil {
								return
							}
							lc.WriteTo(b[:m], from)
						}
					}(hc, from)
				}
				mu.Unlock()
				hc.Write(buf[:n])
			}
		}(p)
	}
}

// Control socket: owner-only Unix socket; no TCP control port is exposed.
func (a *agent) controlLoop() {
	os.Remove(a.cfg.ControlSocket)
	ln, err := listenPrivateUnix(a.cfg.ControlSocket)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go a.handleControl(c)
	}
}

func (a *agent) handleControl(c net.Conn) {
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		c.Close()
		return
	}
	line = strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(line, "DIAL "):
		r, err := a.dialVM(strings.TrimPrefix(line, "DIAL "))
		if err != nil {
			fmt.Fprintf(c, "ERR %v\n", err)
			c.Close()
			return
		}
		fmt.Fprint(c, "OK\n")
		// Bytes already buffered after the command line belong to the stream.
		if br.Buffered() > 0 {
			b, _ := br.Peek(br.Buffered())
			r.Write(b)
		}
		pipe(c, r)
	case line == "STATUS":
		fmt.Fprintln(c, a.status())
		c.Close()
	case strings.HasPrefix(line, "ENDPOINT "):
		ep := strings.TrimPrefix(line, "ENDPOINT ")
		// Route switch in place, as `wg set ... endpoint` does today, without sudo.
		err := a.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", b64hex(a.cfg.PeerPublicKey), ep))
		if err != nil {
			fmt.Fprintf(c, "ERR %v\n", err)
		} else {
			fmt.Fprintln(c, "OK")
		}
		c.Close()
	default:
		c.Close()
	}
}

func (a *agent) status() string {
	s, _ := a.dev.IpcGet()
	out := map[string]any{"address": a.cfg.Address}
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch k {
		case "last_handshake_time_sec":
			sec, _ := strconv.ParseInt(v, 10, 64)
			if sec > 0 {
				out["handshake_age_sec"] = time.Now().Unix() - sec
			} else {
				out["handshake_age_sec"] = nil
			}
		case "rx_bytes", "tx_bytes":
			n, _ := strconv.ParseInt(v, 10, 64)
			out[k] = n
		case "endpoint":
			out["endpoint"] = v
		}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func control(sock, cmd string) string {
	c, err := net.Dial("unix", sock)
	if err != nil {
		fmt.Fprintln(os.Stderr, "AGENT_NOT_RUNNING")
		os.Exit(3)
	}
	defer c.Close()
	fmt.Fprintf(c, "%s\n", cmd)
	b, _ := io.ReadAll(c)
	return strings.TrimSpace(string(b))
}

// ProxyCommand helper: stdio <-> agent <-> VM TCP.
func ncmd(sock, target string) {
	c, err := net.Dial("unix", sock)
	if err != nil {
		fmt.Fprintln(os.Stderr, "AGENT_NOT_RUNNING")
		os.Exit(3)
	}
	fmt.Fprintf(c, "DIAL %s\n", target)
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "OK" {
		fmt.Fprintln(os.Stderr, "DIAL_FAILED", strings.TrimSpace(line))
		os.Exit(4)
	}
	done := make(chan struct{})
	go func() {
		io.Copy(os.Stdout, br)
		close(done)
	}()
	io.Copy(c, os.Stdin)
	c.(*net.UnixConn).CloseWrite()
	<-done
}
