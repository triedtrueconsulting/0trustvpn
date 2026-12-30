package obfs

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Paths a Link can be on.
const (
	pathNone  = int32(iota) // neither has answered yet
	pathUDP                 // sealed UDP
	pathHTTPS               // HTTPS on TCP
)

const (
	// How long the UDP path has to answer before HTTPS is tried as well, and
	// before UDP is given up on. A satellite link takes 700 ms to answer.
	httpsHeadStart = 400 * time.Millisecond
	probeWait      = 1500 * time.Millisecond
	dialWait       = 12 * time.Second

	// Packets going out and nothing coming back for this long is worth a
	// question. Usually the answer is that the far end had nothing to say.
	quietAfter = 5 * time.Second

	// While on HTTPS, how often to see whether UDP works after all. Doubles
	// each time it does not hold.
	upgradeMin = time.Minute
	upgradeMax = 30 * time.Minute

	// fullPacket is the largest WireGuard datagram either end will send: the
	// published 1360-byte tunnel MTU and WireGuard's own 32 bytes. A probe is
	// that size, so a network that passes small UDP packets and loses big
	// ones fails the test instead of passing it and then hanging.
	fullPacket = 1360 + 32
)

// Link carries datagrams to one node by the fastest path that works.
//
// UDP is asked first. If it does not answer, HTTPS takes over, and if a
// working path goes quiet it is tested and replaced. That covers a network
// that blocks UDP, and also a laptop carried from a network that does not to
// one that does, with the tunnel up the whole time.
type Link struct {
	ep   Endpoint
	addr netip.AddrPort
	key  []byte
	port uint16
	mark int
	recv func(buf []byte, n int)

	udp  *net.UDPConn
	seal *sealer
	hdr  cipher.Block
	body cipher.AEAD

	path    atomic.Int32
	tcp     atomic.Pointer[stream]
	lastIn  atomic.Int64 // unix nanoseconds
	lastOut atomic.Int64
	ack     chan struct{}
	hello   atomic.Pointer[hello]

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewLink opens a link to a node. port is the WireGuard port on that node.
// recv gets every datagram that comes back, Headroom bytes into buf; it must
// not keep buf.
func NewLink(ep Endpoint, port uint16, mark int, recv func(buf []byte, n int)) (*Link, error) {
	key, err := ParseKey(ep.Key)
	if err != nil {
		return nil, err
	}
	addr, err := parseAddr(ep.Addr)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: markControl(mark)}
	pc, err := lc.ListenPacket(context.Background(), "udp", ":0")
	if err != nil {
		return nil, err
	}
	udp := pc.(*net.UDPConn)
	udp.SetReadBuffer(4 << 20)
	udp.SetWriteBuffer(4 << 20)
	sid := newSessionID()
	l := &Link{ep: ep, addr: addr, key: key, port: port, mark: mark, recv: recv,
		udp: udp, seal: newSealer(key, sid, toNode),
		hdr: headerCipher(key, toClient), body: bodyCipher(key, sid, toClient),
		ack: make(chan struct{}, 1)}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	l.wg.Add(2)
	go l.readUDP()
	go l.manage()
	return l, nil
}

// hello is the last handshake message sent. WireGuard waits five seconds before
// trying again, so one lost while the path was being chosen is sent once more
// on the path that was.
type hello struct {
	msg []byte
	at  time.Time
}

// Send carries the payload at buf[Headroom:Headroom+n]. It may overwrite buf,
// which needs 512 spare bytes after the payload.
func (l *Link) Send(buf []byte, n int) {
	l.lastOut.Store(time.Now().UnixNano())
	if t := l.tcp.Load(); t != nil && l.path.Load() == pathHTTPS {
		t.send(typeData, l.port, buf[Headroom:Headroom+n])
		return
	}
	if n == 148 && buf[Headroom] == 1 {
		l.hello.Store(&hello{append([]byte(nil), buf[Headroom:Headroom+n]...), time.Now()})
	}
	// Before either path has answered this is a guess, and a good one.
	l.writeUDP(buf, n, typeData, padFor(buf[Headroom:Headroom+n]))
}

func (l *Link) writeUDP(buf []byte, n int, typ byte, pad int) {
	// Errors are dropped. A network that is changing refuses for a moment,
	// and manage notices if it lasts.
	l.udp.WriteToUDPAddrPort(l.seal.seal(buf, n, typ, l.port, pad), l.addr)
}

// Path names the path in use: "udp", "https" or "" while there is none.
func (l *Link) Path() string {
	switch l.path.Load() {
	case pathUDP:
		return "udp"
	case pathHTTPS:
		return "https"
	}
	return ""
}

// Close ends the link and waits for it to stop calling recv.
func (l *Link) Close() {
	l.cancel()
	l.udp.Close()
	if t := l.tcp.Load(); t != nil {
		t.close()
	}
	l.wg.Wait()
}

func (l *Link) readUDP() {
	defer l.wg.Done()
	buf := make([]byte, 65535+Headroom)
	for {
		n, _, err := l.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if l.ctx.Err() != nil {
				return
			}
			time.Sleep(5 * time.Millisecond) // Windows reports ICMP refusals here
			continue
		}
		sid, ctr, ok := readHeader(l.hdr, buf[:n])
		if !ok || sid != l.seal.sid {
			continue // noise. Never logged: anyone can send it.
		}
		typ, _, payload, err := openBody(l.body, ctr, buf[:n])
		if err != nil {
			continue
		}
		l.lastIn.Store(time.Now().UnixNano())
		switch typ {
		case typeAck:
			select {
			case l.ack <- struct{}{}:
			default:
			}
		case typeData:
			l.recv(buf, len(payload))
		}
	}
}

func (l *Link) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-l.ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// probe asks the node over UDP, with full-size packets, and reports whether
// it answered in time.
func (l *Link) probe(wait time.Duration) bool {
	select {
	case <-l.ack:
	default:
	}
	end := time.NewTimer(wait)
	defer end.Stop()
	for _, gap := range []time.Duration{250 * time.Millisecond, 400 * time.Millisecond, wait} {
		buf := make([]byte, Headroom+fullPacket+tagLen+16)
		binary.BigEndian.PutUint64(buf[Headroom:], uint64(time.Now().Unix()))
		l.writeUDP(buf, probeLen, typeProbe, fullPacket-probeLen+mrand.IntN(12))
		again := time.NewTimer(gap)
		select {
		case <-l.ack:
			again.Stop()
			return true
		case <-end.C:
			again.Stop()
			return false
		case <-l.ctx.Done():
			again.Stop()
			return false
		case <-again.C:
		}
	}
	return false
}

// probeLen is a probe's payload: the time, in seconds.
const probeLen = 8

// connect finds a working path. Both are tried, UDP with a head start.
func (l *Link) connect() bool {
	ctx, cancel := context.WithCancel(l.ctx)
	defer cancel()
	https := make(chan *stream, 1)
	if l.ep.Pin == "" {
		https <- nil
	} else {
		go func() {
			select {
			case <-time.After(httpsHeadStart):
			case <-ctx.Done():
				https <- nil
				return
			}
			dctx, done := context.WithTimeout(ctx, dialWait)
			defer done()
			c, r, err := dialUpgraded(dctx, l.ep, modeDatagrams, l.mark)
			if err != nil {
				https <- nil
				return
			}
			https <- newStream(c, r)
		}()
	}
	if l.probe(probeWait) {
		l.path.Store(pathUDP)
		cancel()
		if t := <-https; t != nil {
			t.close()
		}
		return true
	}
	t := <-https
	if t == nil {
		return false
	}
	l.startHTTPS(t)
	return true
}

func (l *Link) startHTTPS(t *stream) {
	l.tcp.Store(t)
	l.path.Store(pathHTTPS)
	if h := l.hello.Swap(nil); h != nil && time.Since(h.at) < 5*time.Second {
		t.send(typeData, l.port, h.msg)
	}
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		t.readLoop(func(_ uint16, buf []byte, n int) {
			l.lastIn.Store(time.Now().UnixNano())
			l.recv(buf, n)
		})
	}()
	if l.ctx.Err() != nil {
		t.close()
	}
}

func (l *Link) manage() {
	defer l.wg.Done()
	retry := time.Second
	upgrade := upgradeMin
	var tryUDP time.Time
	for l.ctx.Err() == nil {
		switch l.path.Load() {
		case pathNone:
			if l.connect() {
				retry = time.Second
				tryUDP = time.Now().Add(upgrade)
				continue
			}
			if !l.sleep(retry) {
				return
			}
			retry = min(retry*2, 15*time.Second)
		case pathUDP:
			if !l.sleep(time.Second) {
				return
			}
			out, in := l.lastOut.Load(), l.lastIn.Load()
			if out > in && time.Since(time.Unix(0, in)) > quietAfter && !l.probe(probeWait) {
				l.path.Store(pathNone)
				// UDP worked and stopped. Do not hurry back to it.
				upgrade = min(upgrade*2, upgradeMax)
			}
		case pathHTTPS:
			t := l.tcp.Load()
			select {
			case <-l.ctx.Done():
				return
			case <-t.done:
				l.path.Store(pathNone)
				continue
			case <-time.After(time.Until(tryUDP)):
			}
			if l.probe(probeWait) {
				l.path.Store(pathUDP)
				l.tcp.Store(nil)
				// Whatever is still on its way over the old path arrives first.
				time.AfterFunc(2*time.Second, t.close)
				continue
			}
			upgrade = min(upgrade*2, upgradeMax)
			tryUDP = time.Now().Add(upgrade)
		}
	}
}
