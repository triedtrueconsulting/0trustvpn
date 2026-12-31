package obfs

import (
	"context"
	"crypto/cipher"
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
	dialWaitShort  = 4 * time.Second // when there is another address to try

	// Some filters slow down what they cannot name instead of blocking it,
	// by losing part of it. This much loss, in lossWindows windows in a row
	// that had enough packets to judge, and HTTPS is tried instead.
	lossWindow  = 5 * time.Second
	lossWindows = 3
	lossMin     = 200 // packets
	lossPercent = 8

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
	eps  []Endpoint // the node's addresses, as published
	cur  int        // the one in use; manage's
	max  bool
	addr atomic.Pointer[netip.AddrPort]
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
	greeted atomic.Int64 // when WireGuard last sent a handshake

	// What arrived over UDP: the highest counter, and how many. The node
	// counts up by one for each packet, so the difference is what got lost.
	inTop, inCount atomic.Uint64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewLink opens a link to a node. recv gets every datagram that comes back,
// Headroom bytes into buf; it must not keep buf.
func NewLink(hop Hop, mark int, recv func(buf []byte, n int)) (*Link, error) {
	key, err := ParseKey(hop.Key)
	if err != nil {
		return nil, err
	}
	addr, err := parseAddr(hop.Addr)
	if err != nil {
		return nil, err
	}
	eps := []Endpoint{hop.Endpoint}
	for _, o := range hop.Others {
		if _, err := parseAddr(o.Addr); err == nil {
			o.Key = hop.Key
			eps = append(eps, o)
		}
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
	l := &Link{eps: eps, max: hop.Max, key: key, port: hop.Port, mark: mark, recv: recv,
		udp: udp, seal: newSealer(key, sid, toNode),
		hdr: headerCipher(key, toClient), body: bodyCipher(key, sid, toClient),
		ack: make(chan struct{}, 1)}
	l.addr.Store(&addr)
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
	now := time.Now().UnixNano()
	if n == 148 && buf[Headroom] == 1 {
		l.greeted.Store(now)
	}
	// WireGuard's keepalive comes like clockwork, and the clockwork is
	// visible however well the packet is sealed. The one that confirms a
	// handshake goes at once, because the node waits for it.
	if n == 32 && now-l.greeted.Load() > int64(5*time.Second) {
		late := make([]byte, Headroom+n+512)
		copy(late[Headroom:], buf[Headroom:Headroom+n])
		time.AfterFunc(mrand.N(keepaliveSpread), func() {
			if l.ctx.Err() == nil {
				l.send(late, n)
			}
		})
		return
	}
	l.send(buf, n)
}

// keepaliveSpread stays small: a home router forgets a quiet UDP connection
// after 30 seconds, and WireGuard gives up on a silent peer after 15.
const keepaliveSpread = 3 * time.Second

func (l *Link) send(buf []byte, n int) {
	l.lastOut.Store(time.Now().UnixNano())
	if t := l.tcp.Load(); t != nil && l.path.Load() == pathHTTPS {
		t.send(typeData, l.port, buf[Headroom:Headroom+n])
		return
	}
	if n == 148 && buf[Headroom] == 1 {
		l.hello.Store(&hello{append([]byte(nil), buf[Headroom:Headroom+n]...), time.Now()})
	}
	if l.max {
		return // never over UDP. The handshake just kept is sent once HTTPS is up.
	}
	// Before either path has answered this is a guess, and a good one.
	l.writeUDP(buf, n, typeData, padFor(buf[Headroom:Headroom+n]))
}

func (l *Link) writeUDP(buf []byte, n int, typ byte, pad int) {
	// Errors are dropped. A network that is changing refuses for a moment,
	// and manage notices if it lasts.
	l.udp.WriteToUDPAddrPort(l.seal.seal(buf, n, typ, l.port, pad), *l.addr.Load())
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
		l.inCount.Add(1)
		if ctr > l.inTop.Load() {
			l.inTop.Store(ctr)
		}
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
		l.seal.touch()
		l.writeUDP(buf, 0, typeProbe, fullPacket+mrand.IntN(12))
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

// connect finds a working path, at the address used last or at another.
func (l *Link) connect() bool {
	for i := range l.eps {
		n := (l.cur + i) % len(l.eps)
		a, _ := parseAddr(l.eps[n].Addr)
		l.addr.Store(&a)
		wait := dialWait
		if len(l.eps) > 1 {
			wait = dialWaitShort
		}
		if l.connectTo(l.eps[n], wait) {
			l.cur = n
			if i > 0 && l.path.Load() == pathUDP {
				l.greetAgain()
			}
			return true
		}
		if l.ctx.Err() != nil {
			return false
		}
	}
	return false
}

func (l *Link) dial(ctx context.Context, ep Endpoint, wait time.Duration) *stream {
	ctx, done := context.WithTimeout(ctx, wait)
	defer done()
	mode := modeDatagrams
	if l.max {
		mode = modeMax
	}
	c, r, err := dialUpgraded(ctx, ep, mode, l.mark)
	if err != nil {
		return nil
	}
	return newStream(c, r, l.max)
}

// connectTo tries both paths to one address, UDP with a head start.
func (l *Link) connectTo(ep Endpoint, wait time.Duration) bool {
	if l.max {
		t := l.dial(l.ctx, ep, wait)
		if t != nil {
			l.startHTTPS(t)
		}
		return t != nil
	}
	ctx, cancel := context.WithCancel(l.ctx)
	defer cancel()
	https := make(chan *stream, 1)
	if ep.Pin == "" {
		https <- nil
	} else {
		go func() {
			select {
			case <-time.After(httpsHeadStart):
			case <-ctx.Done():
				https <- nil
				return
			}
			https <- l.dial(ctx, ep, wait)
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

// greetAgain repeats a handshake that was lost while the path was chosen.
func (l *Link) greetAgain() {
	h := l.hello.Swap(nil)
	if h == nil || time.Since(h.at) > 5*time.Second {
		return
	}
	buf := make([]byte, Headroom+len(h.msg)+512)
	l.send(buf, copy(buf[Headroom:], h.msg))
}

func (l *Link) startHTTPS(t *stream) {
	l.tcp.Store(t)
	l.path.Store(pathHTTPS)
	l.greetAgain()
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
	var loss lossMeter
	for l.ctx.Err() == nil {
		switch l.path.Load() {
		case pathNone:
			if l.connect() {
				retry = time.Second
				loss = lossMeter{}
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
			l.seal.touch()
			if ep := l.eps[l.cur]; ep.Pin != "" &&
				loss.bad(time.Now(), l.inTop.Load(), l.inCount.Load()) {
				if t := l.dial(l.ctx, ep, dialWait); t != nil {
					l.startHTTPS(t)
					upgrade = min(max(upgrade*2, 10*time.Minute), upgradeMax)
					tryUDP = time.Now().Add(upgrade)
					continue
				}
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
			if l.max {
				tryUDP = time.Now().Add(upgradeMax)
				continue
			}
			if l.probe(probeWait) {
				loss = lossMeter{}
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

// lossMeter notices a UDP path that works and works badly.
type lossMeter struct {
	at         time.Time
	top, count uint64
	run        int
}

// bad takes the highest counter seen and the number of packets received, and
// reports whether the path has been losing too much for long enough.
func (m *lossMeter) bad(now time.Time, top, count uint64) bool {
	if m.at.IsZero() {
		*m = lossMeter{at: now, top: top, count: count}
	}
	if now.Sub(m.at) < lossWindow {
		return false
	}
	sent, got := top-m.top, count-m.count
	m.at, m.top, m.count = now, top, count
	switch {
	case sent < lossMin:
		return false // too quiet to tell; says nothing either way
	case sent > 1<<30 || got*100 >= sent*(100-lossPercent):
		// The first is a node that restarted and began a new count.
		m.run = 0
		return false
	}
	if m.run++; m.run < lossWindows {
		return false
	}
	m.run = 0
	return true
}
