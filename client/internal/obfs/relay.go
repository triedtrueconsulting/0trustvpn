package obfs

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const bufSize = Headroom + 65535 + 512

// pathQuery is what the client asks its own relay, on the loopback port
// WireGuard uses, to learn which path the tunnel is on.
var pathQuery = []byte("0trust path?")

// Relay is the client half: a UDP socket on loopback that WireGuard talks to
// as though it were the node. WireGuard has no notion of a transport, so this
// is the only way to wrap it without patching it.
type Relay struct {
	// Local is the loopback address WireGuard must use as its Endpoint. Only
	// valid after Start returns.
	Local netip.AddrPort

	// LocalPort pins the loopback port instead of taking an ephemeral one.
	// The connect path needs this because the peer Endpoint has to be written
	// into the WireGuard config BEFORE the relay process exists.
	LocalPort int

	// Mark, when set, is put on packets to the node so the tunnel does not
	// capture them. See wg.RelayMark.
	Mark int

	ep   Endpoint
	port uint16
	down *net.UDPConn
	link *Link
	peer atomic.Pointer[netip.AddrPort] // where WireGuard talks to us from
	done atomic.Bool
}

// NewRelay prepares a relay to ep. port is the WireGuard port on the node,
// published by the control plane.
func NewRelay(ep Endpoint, port uint16) (*Relay, error) {
	if _, err := ParseKey(ep.Key); err != nil {
		return nil, err
	}
	if _, err := parseAddr(ep.Addr); err != nil {
		return nil, err
	}
	if port == 0 {
		return nil, fmt.Errorf("obfs: no forwarding port")
	}
	return &Relay{ep: ep, port: port}, nil
}

// Start binds the loopback socket and begins carrying traffic.
func (r *Relay) Start() error {
	down, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: r.LocalPort})
	if err != nil {
		return fmt.Errorf("obfs: bind loopback: %w", err)
	}
	down.SetReadBuffer(4 << 20)
	down.SetWriteBuffer(4 << 20)
	r.down = down
	r.Local = down.LocalAddr().(*net.UDPAddr).AddrPort()
	r.link, err = NewLink(r.ep, r.port, r.Mark, func(buf []byte, n int) {
		if p := r.peer.Load(); p != nil {
			down.WriteToUDPAddrPort(buf[Headroom:Headroom+n], *p)
		}
	})
	if err != nil {
		down.Close()
		return err
	}
	go r.pump()
	return nil
}

func (r *Relay) pump() {
	buf := make([]byte, bufSize)
	for {
		n, from, err := r.down.ReadFromUDPAddrPort(buf[Headroom : Headroom+65535])
		if err != nil {
			if r.done.Load() {
				return
			}
			// Windows reports a refused earlier send as a read error.
			log.Printf("obfs: loopback read: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if bytes.Equal(buf[Headroom:Headroom+n], pathQuery) {
			r.down.WriteToUDPAddrPort([]byte("path:"+r.link.Path()), from)
			continue
		}
		if p := r.peer.Load(); p == nil || *p != from {
			r.peer.Store(&from)
		}
		r.link.Send(buf, n)
	}
}

// Path is the path in use now, as Link.Path.
func (r *Relay) Path() string { return r.link.Path() }

// Close tears the relay down. Safe to call more than once.
func (r *Relay) Close() error {
	if r.down != nil && !r.done.Swap(true) {
		r.link.Close()
		return r.down.Close()
	}
	return nil
}

// QueryPath asks the relay at a loopback address which path it is on. An
// empty answer means none yet, or no relay.
func QueryPath(local string) string {
	c, err := net.Dial("udp", local)
	if err != nil {
		return ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(300 * time.Millisecond))
	c.Write(pathQuery)
	b := make([]byte, 64)
	n, err := c.Read(b)
	if err != nil {
		return ""
	}
	p, ok := bytes.CutPrefix(b[:n], []byte("path:"))
	if !ok {
		return ""
	}
	return string(p)
}
