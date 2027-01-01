package obfs

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// listenLocal takes a free port outside the multi-hop entry range, which the
// server treats differently.
func listenLocal(t testing.TB) *net.UDPConn {
	t.Helper()
	for {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if p := c.LocalAddr().(*net.UDPAddr).Port; p < entryPortMin || p > entryPortMax {
			return c
		}
		defer c.Close()
	}
}

// wgStub stands in for a WireGuard listener: it answers every datagram with
// "pong:" in front.
func wgStub(t testing.TB) uint16 {
	t.Helper()
	c := listenLocal(t)
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDPAddrPort(b[5:])
			if err != nil {
				return
			}
			copy(b, "pong:")
			c.WriteToUDPAddrPort(b[:5+n], from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

type node struct {
	srv *Server
	ep  Endpoint
	udp *net.UDPConn
}

// newNode starts a relay on one loopback port, over UDP, HTTPS or both.
func newNode(t testing.TB, udp, https bool, hops, control string, ports ...uint16) *node {
	t.Helper()
	key, _ := NewKey()
	srv, err := NewServer(key, ports, time.Minute, hops)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n := &node{srv: srv, ep: Endpoint{Addr: l.Addr().String(), Key: key, Host: "vps12.example.net"}}
	if https {
		pin, blob, err := NewCertificate(n.ep.Host)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := ParseCertificate(blob)
		if err != nil {
			t.Fatal(err)
		}
		n.ep.Pin = pin
		go srv.serveHTTPS(l, cert, control)
	} else {
		l.Close()
	}
	a, _ := net.ResolveUDPAddr("udp4", n.ep.Addr)
	c, err := net.ListenUDP("udp4", a)
	if err != nil {
		t.Skip("port taken for UDP")
	}
	n.udp = c
	t.Cleanup(func() { c.Close() })
	if udp {
		srv.mu.Lock()
		srv.conns = append(srv.conns, c)
		srv.mu.Unlock()
		go srv.read(c)
	}
	return n
}

func dial(t testing.TB, ep Endpoint, port uint16) (*Relay, *net.UDPConn) {
	t.Helper()
	return dialHop(t, Hop{Endpoint: ep, Port: port})
}

func dialHop(t testing.TB, hop Hop) (*Relay, *net.UDPConn) {
	t.Helper()
	r, err := NewRelay(hop)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(r.Local))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return r, c
}

func handshake() []byte {
	m := make([]byte, 148)
	m[0] = 1
	return m
}

func ask(t testing.TB, c *net.UDPConn, msg []byte, wait time.Duration) bool {
	t.Helper()
	c.Write(msg)
	c.SetReadDeadline(time.Now().Add(wait))
	b := make([]byte, 65535)
	n, err := c.Read(b)
	return err == nil && bytes.Equal(b[:n], append([]byte("pong:"), msg...))
}

func waitPath(t testing.TB, r *Relay, want string, wait time.Duration) {
	t.Helper()
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if r.Path() == want {
			return
		}
	}
	t.Fatalf("path is %q, want %q", r.Path(), want)
}

func TestSealOpen(t *testing.T) {
	k, _ := NewKey()
	key, _ := ParseKey(k)
	s := newSealer(key, 7, toNode)
	hdr, body := headerCipher(key, toNode), bodyCipher(key, 7, toNode)
	for _, n := range []int{0, 1, 32, 148, 1392, 9000} {
		msg := bytes.Repeat([]byte{4}, n)
		buf := make([]byte, Headroom+n+512)
		copy(buf[Headroom:], msg)
		pkt := s.seal(buf, n, typeData, 51820, 0)
		if len(pkt) != n+Overhead {
			t.Errorf("%d bytes became %d, want %d", n, len(pkt), n+Overhead)
		}
		sid, ctr, ok := readHeader(hdr, pkt)
		if !ok || sid != 7 {
			t.Fatal("header did not survive")
		}
		damaged := append([]byte(nil), pkt...)
		damaged[len(damaged)-1] ^= 1
		typ, port, got, err := openBody(body, ctr, pkt)
		if err != nil || typ != typeData || port != 51820 || !bytes.Equal(got, msg) {
			t.Fatalf("%d bytes did not survive: %v", n, err)
		}
		if _, _, _, err := openBody(body, ctr, damaged); err == nil {
			t.Error("a changed packet opened")
		}
	}
	for n := range Overhead {
		if _, _, ok := readHeader(hdr, make([]byte, n)); ok {
			t.Errorf("%d bytes is too short to be a packet", n)
		}
	}
}

// The claim is that nothing on the wire can be matched. Every byte position
// must vary across packets of the same handshake message, both ways, and so
// must the length.
func TestNothingConstantOnTheWire(t *testing.T) {
	k, _ := NewKey()
	key, _ := ParseKey(k)
	for _, dir := range []string{toNode, toClient} {
		s := newSealer(key, newSessionID(), dir)
		seen := make([]map[byte]bool, 148+Overhead)
		for i := range seen {
			seen[i] = map[byte]bool{}
		}
		sizes := map[int]bool{}
		for range 400 {
			buf := make([]byte, Headroom+148+512)
			copy(buf[Headroom:], handshake())
			pkt := s.seal(buf, 148, typeData, 51820, padFor(handshake()))
			sizes[len(pkt)] = true
			for i := range seen {
				seen[i][pkt[i]] = true
			}
		}
		for i, v := range seen {
			if len(v) < 100 {
				t.Errorf("byte %d takes only %d values in 400 packets", i, len(v))
			}
		}
		if len(sizes) < 100 {
			t.Errorf("a handshake has only %d lengths on the wire", len(sizes))
		}
	}
}

func TestDirectionsAndSessionsDiffer(t *testing.T) {
	k, _ := NewKey()
	key, _ := ParseKey(k)
	a, b := newSealer(key, 1, toNode), newSealer(key, 1, toClient)
	a.ctr.Store(5)
	b.ctr.Store(5)
	mk := func(s *sealer) []byte { return s.seal(make([]byte, Headroom+32+16), 32, 0, 0, 0) }
	if bytes.Equal(mk(a)[:hdrLen], mk(b)[:hdrLen]) {
		t.Error("the two directions share a header block")
	}
}

func TestUDP(t *testing.T) {
	wg := wgStub(t)
	n := newNode(t, true, true, "", "", wg)
	r, c := dial(t, n.ep, wg)
	if !ask(t, c, handshake(), 2*time.Second) {
		t.Fatal("no answer over UDP")
	}
	waitPath(t, r, "udp", time.Second)
	if got := QueryPath(r.Local.String()); got != "udp" {
		t.Errorf("the relay says its path is %q", got)
	}
	big := bytes.Repeat([]byte{4}, fullPacket)
	if !ask(t, c, big, 2*time.Second) {
		t.Error("a full-size packet was lost")
	}
}

// A network that drops UDP: the first handshake still has to be answered well
// inside WireGuard's own five-second retry.
func TestBlockedUDPUsesHTTPS(t *testing.T) {
	wg := wgStub(t)
	n := newNode(t, false, true, "", "", wg)
	r, c := dial(t, n.ep, wg)
	start := time.Now()
	if !ask(t, c, handshake(), 4*time.Second) {
		t.Fatal("no answer with UDP blocked")
	}
	t.Logf("first answer after %v", time.Since(start).Round(time.Millisecond))
	waitPath(t, r, "https", time.Second)
	if !ask(t, c, bytes.Repeat([]byte{4}, fullPacket), 2*time.Second) {
		t.Error("a full-size packet was lost")
	}
}

// UDP that worked and then stops, as when a laptop changes network.
func TestUDPDiesMidway(t *testing.T) {
	wg := wgStub(t)
	n := newNode(t, true, true, "", "", wg)
	r, c := dial(t, n.ep, wg)
	if !ask(t, c, handshake(), 2*time.Second) {
		t.Fatal("no answer over UDP")
	}
	waitPath(t, r, "udp", time.Second)
	n.udp.Close()
	msg := bytes.Repeat([]byte{4}, 600)
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); {
		if ask(t, c, msg, 500*time.Millisecond) {
			waitPath(t, r, "https", time.Second)
			return
		}
	}
	t.Fatal("never recovered")
}

func TestWrongCertificateIsRefused(t *testing.T) {
	wg := wgStub(t)
	n := newNode(t, false, true, "", "", wg)
	ep := n.ep
	ep.Pin, _, _ = NewCertificate("other")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := dialUpgraded(ctx, ep, modeDatagrams, 0); err == nil {
		t.Fatal("accepted somebody else's certificate")
	}
	ep = n.ep
	ep.Key, _ = NewKey()
	if _, _, err := dialUpgraded(ctx, ep, modeDatagrams, 0); err == nil {
		t.Fatal("the node upgraded a client with the wrong key")
	}
}

// Someone who connects to see what this is finds nginx, just installed.
func TestProberSeesAWebServer(t *testing.T) {
	n := newNode(t, false, true, "", "", wgStub(t))
	talk := func(max uint16, send string) (string, tls.ConnectionState) {
		c, err := tls.Dial("tcp", n.ep.Addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: max})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, send)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b), c.ConnectionState()
	}
	const bye = "Host: x\r\nConnection: close\r\n"
	for send, want := range map[string]string{
		"GET / HTTP/1.1\r\n" + bye + "\r\n":           "200 OK",
		"HEAD / HTTP/1.1\r\n" + bye + "\r\n":          "200 OK",
		"GET /admin HTTP/1.1\r\n" + bye + "\r\n":      "404 Not Found",
		"DELETE / HTTP/1.1\r\n" + bye + "\r\n":        "405 Not Allowed",
		"GET / HTTP/1.1\r\nConnection: close\r\n\r\n": "400 Bad Request",
		"nonsense\r\n\r\n":                            "400 Bad Request",
		"GET / HTTP/1.1\r\n" + bye + "Upgrade: websocket\r\nCookie: sid=AAAA\r\nX-Mode: d\r\n\r\n": "200 OK",
		// Two requests on one connection.
		"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\n" + bye + "\r\n": "404 Not Found",
	} {
		got, st := talk(0, send)
		if !strings.HasPrefix(got, "HTTP/1.1 "+want+"\r\nServer: nginx/") {
			t.Errorf("%q: %.80q, want %s", send, got, want)
		}
		if low := strings.ToLower(got); strings.Contains(low, "vpn") || strings.Contains(low, "0trust") {
			t.Errorf("%q: names the product", send)
		}
		if strings.HasPrefix(send, "HEAD") != !strings.Contains(got, "<html>") {
			t.Errorf("%q: %q", send, got)
		}
		if n := strings.Count(send, " HTTP/1.1"); strings.Count(got, "HTTP/1.1 ") != max(n, 1) {
			t.Errorf("%q: %d answers", send, strings.Count(got, "HTTP/1.1 "))
		}
		if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
			t.Errorf("TLS %x with %v, want 1.3 and the post-quantum hybrid", st.Version, st.CurveID)
		}
	}
	// A web server answers older browsers. It must not carry a customer
	// there, because the certificate crosses in clear.
	key, _ := ParseKey(n.ep.Key)
	up := "GET / HTTP/1.1\r\n" + bye + "X-Mode: d\r\nCookie: sid=" +
		base64.RawURLEncoding.EncodeToString(upgradeToken(key, "d", make([]byte, 16))) + "\r\n\r\n"
	if got, _ := talk(tls.VersionTLS12, up); !strings.HasPrefix(got, "HTTP/1.1 200 OK") {
		t.Errorf("TLS 1.2: %.60q", got)
	}
	if got, _ := talk(0, up); !strings.HasPrefix(got, "HTTP/1.1 101 ") {
		t.Errorf("the same request over 1.3, or the check above proves nothing: %.60q", got)
	}
	c, _ := net.Dial("tcp", n.ep.Addr)
	defer c.Close()
	io.WriteString(c, "GET / HTTP/1.1\r\n"+bye+"\r\n")
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if b, _ := io.ReadAll(c); !bytes.Contains(b, []byte("sent to HTTPS port")) {
		t.Errorf("plain HTTP: %.80q", b)
	}
}

// What the client's own first message says to somebody watching.
func TestClientHello(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, host := range []string{"vps12.example.net", ""} {
		got := make(chan *tls.ClientHelloInfo, 1)
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			tls.Server(c, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				got <- h
				return nil, io.EOF
			}}).Handshake()
			c.Close()
		}()
		k, _ := NewKey()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		dialUpgraded(ctx, Endpoint{Addr: l.Addr().String(), Key: k, Pin: "x", Host: host}, modeDatagrams, 0)
		cancel()
		h := <-got
		if h.ServerName != host {
			t.Errorf("asks for %q, want %q", h.ServerName, host)
		}
		pq := false
		for _, c := range h.SupportedCurves {
			pq = pq || c == tls.X25519MLKEM768
		}
		if !pq {
			t.Error("does not offer the post-quantum key exchange")
		}
		if len(h.SupportedProtos) == 0 || h.SupportedProtos[0] != "h2" {
			t.Errorf("offers %v, unlike a browser", h.SupportedProtos)
		}
	}
}

func TestRelayIsNotAnOpenProxy(t *testing.T) {
	wg, other := wgStub(t), wgStub(t)
	n := newNode(t, true, true, "", "", wg)
	_, c := dial(t, n.ep, wg)
	if !ask(t, c, handshake(), 2*time.Second) {
		t.Fatal("the allowed port does not answer, so the next check would prove nothing")
	}
	_, c = dial(t, n.ep, other)
	if ask(t, c, handshake(), 3*time.Second) {
		t.Fatal("forwarded to a port that is not on the list")
	}
	if _, err := NewServer(n.ep.Key, nil, 0, ""); err == nil {
		t.Error("ran with no allowlist")
	}
}

// Silence to noise, and to a real packet played back by somebody else. Nor may
// a replay reach WireGuard.
func TestNothingCanBeReplayed(t *testing.T) {
	wg := wgStub(t) // answers everything, so an answer means it was reached
	n := newNode(t, true, false, "", "", wg)
	key, _ := ParseKey(n.ep.Key)
	made := func(typ byte, when time.Time) ([]byte, uint64) {
		buf := make([]byte, Headroom+fullPacket+tagLen)
		s := newSealer(key, newSessionID(), toNode)
		s.ctr.Store(uint64(when.UnixNano()))
		return s.seal(buf, 148, typ, wg, fullPacket-148), s.sid
	}
	answered := func(pkt []byte) bool {
		c, _ := net.Dial("udp4", n.ep.Addr)
		defer c.Close()
		c.Write(pkt)
		c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		_, err := c.Read(make([]byte, 4096))
		return err == nil
	}
	for name, typ := range map[string]byte{"probe": typeProbe, "data": typeData} {
		pkt, sid := made(typ, time.Now())
		if !answered(pkt) {
			t.Fatalf("%s: a real one got no answer", name)
		}
		if answered(pkt) {
			t.Errorf("%s: a replay was answered", name)
		}
		n.srv.mu.Lock()
		n.srv.forget(sid, n.srv.sessions[sid])
		n.srv.mu.Unlock()
		if answered(pkt) {
			t.Errorf("%s: a replay was answered once its session was gone", name)
		}
		for _, when := range []time.Duration{-time.Hour, time.Hour, -time.Minute} {
			// The last is recent, and from before this node started.
			if old, _ := made(typ, time.Now().Add(when)); answered(old) {
				t.Errorf("%s: one made %v from now was answered", name, when)
			}
		}
	}
	if answered(bytes.Repeat([]byte{7}, 1400)) {
		t.Error("noise was answered")
	}
}

// A node blocked at one address is reached at another.
func TestSpareAddress(t *testing.T) {
	wg := wgStub(t)
	n := newNode(t, true, true, "", "", wg)
	dead := listenLocal(t) // takes UDP and says nothing; refuses TCP
	defer dead.Close()
	hop := Hop{Endpoint: n.ep, Port: wg, Others: []Endpoint{{Addr: n.ep.Addr, Pin: n.ep.Pin, Host: n.ep.Host}}}
	hop.Addr = dead.LocalAddr().String()
	for _, hop.Max = range []bool{false, true} {
		r, c := dialHop(t, hop)
		if !ask(t, c, handshake(), 8*time.Second) {
			t.Errorf("max=%v: did not move to the other address", hop.Max)
		}
		r.Close()
	}
}

// Maximum stealth: nothing over UDP, and every packet the same size.
func TestMaximum(t *testing.T) {
	wg := wgStub(t)
	n := newNode(t, false, true, "", "", wg) // a UDP socket nobody reads
	r, c := dialHop(t, Hop{Endpoint: n.ep, Port: wg, Max: true})
	if !ask(t, c, handshake(), 4*time.Second) {
		t.Fatal("no answer")
	}
	waitPath(t, r, "https", time.Second)
	for _, size := range []int{32, 80, 600, fullPacket} {
		if size != 32 && !ask(t, c, bytes.Repeat([]byte{4}, size), 2*time.Second) {
			t.Errorf("%d bytes were lost", size)
		}
	}
	n.udp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if m, _, err := n.udp.ReadFrom(make([]byte, 4096)); err == nil {
		t.Errorf("%d bytes went out over UDP", m)
	}
	s := &stream{out: make(chan *[]byte, 8), max: true}
	for _, size := range []int{0, 32, 148, 700, fullPacket} {
		s.send(typeData, 1, make([]byte, size))
		if f := <-s.out; len(*f) != frameLen+fullPacket {
			t.Errorf("%d bytes became %d, unlike the others", size, len(*f))
		}
	}
}

func TestLossMeter(t *testing.T) {
	run := func(lost, windows int, perWindow uint64) bool {
		var m lossMeter
		now := time.Now()
		top, count := uint64(now.UnixNano()), uint64(0)
		for range windows + 1 {
			if m.bad(now, top, count) {
				return true
			}
			now = now.Add(lossWindow)
			top += perWindow
			count += perWindow * uint64(100-lost) / 100
		}
		return false
	}
	for _, c := range []struct {
		lost, windows int
		n             uint64
		want          bool
	}{
		{0, 50, 1000, false}, {3, 50, 1000, false}, {30, 2, 1000, false},
		{30, 3, 1000, true}, {12, 3, 100000, true}, {90, 50, 50, false},
	} {
		if got := run(c.lost, c.windows, c.n); got != c.want {
			t.Errorf("%d%% lost for %d windows of %d: %v", c.lost, c.windows, c.n, got)
		}
	}
	var m lossMeter
	now := time.Now()
	for i := range 6 { // a node that restarts every few seconds is not a lossy path
		now = now.Add(lossWindow)
		if m.bad(now, uint64(now.UnixNano()), uint64(i)) {
			t.Error("took a restarted node for loss")
		}
	}
}

// A path that passes probes and loses a third of everything.
func TestLossyUDPMovesToHTTPS(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 20 seconds")
	}
	wg := wgStub(t)
	n := newNode(t, true, true, "", "", wg)
	front := listenLocal(t) // stands in for the network
	defer front.Close()
	tcp, err := net.Listen("tcp4", front.LocalAddr().String())
	if err != nil {
		t.Skip("port taken for TCP")
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", n.ep.Addr)
			if err != nil {
				return
			}
			go io.Copy(up, c)
			go io.Copy(c, up)
		}
	}()
	back, _ := net.Dial("udp4", n.ep.Addr)
	defer back.Close()
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		b := make([]byte, 4096)
		for {
			m, from, err := front.ReadFromUDP(b)
			if err != nil {
				return
			}
			client.Store(from)
			back.Write(b[:m])
		}
	}()
	go func() {
		b := make([]byte, 4096)
		for i := 0; ; i++ {
			m, err := back.Read(b)
			if err != nil {
				return
			}
			if m > 1000 || i%3 != 0 {
				front.WriteToUDP(b[:m], client.Load())
			}
		}
	}()
	ep := n.ep
	ep.Addr = front.LocalAddr().String()
	r, c := dial(t, ep, wg)
	c.Write(handshake())
	waitPath(t, r, "udp", 3*time.Second)
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		c.Write(bytes.Repeat([]byte{4}, 200))
		if r.Path() == "https" {
			return
		}
	}
	t.Fatal("stayed on a path that loses a third")
}

// WireGuard's keepalive leaves at once after a handshake and at no fixed time
// otherwise.
func TestKeepalivesAreNotClockwork(t *testing.T) {
	wg := wgStub(t)
	n := newNode(t, true, false, "", "", wg)
	keepalive := make([]byte, 32)
	keepalive[0] = 4
	r, c := dial(t, n.ep, wg)
	waitPath(t, r, "udp", 2*time.Second)
	var least, most time.Duration = time.Hour, 0
	for range 6 {
		start := time.Now()
		if !ask(t, c, keepalive, keepaliveSpread+time.Second) {
			t.Fatal("a keepalive was lost")
		}
		d := time.Since(start)
		least, most = min(least, d), max(most, d)
	}
	if most-least < 200*time.Millisecond {
		t.Errorf("all took between %v and %v", least, most)
	}
	ask(t, c, handshake(), time.Second)
	if start := time.Now(); !ask(t, c, keepalive, time.Second) {
		t.Errorf("held back right after a handshake, %v", time.Since(start))
	}
}

// Two countries: the entry node seals the packet again for the exit.
func TestTwoHops(t *testing.T) {
	wg := wgStub(t)
	exit := newNode(t, true, true, "", "", wg)
	const entryPort = 52007
	file := filepath.Join(t.TempDir(), "hops.json")
	raw, _ := json.Marshal(map[uint16]Hop{entryPort: {Endpoint: exit.ep, Port: wg}})
	os.WriteFile(file, raw, 0o600)
	entry := newNode(t, true, true, file, "", entryPort)
	_, c := dial(t, entry.ep, entryPort)
	if !ask(t, c, handshake(), 4*time.Second) {
		t.Fatal("no answer through two nodes")
	}
	if !ask(t, c, bytes.Repeat([]byte{4}, fullPacket), 2*time.Second) {
		t.Error("a full-size packet was lost")
	}
}

func TestControlOnly(t *testing.T) {
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	n := newNode(t, false, true, "", l.Addr().String(), wgStub(t))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := DialControl(ctx, n.ep)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hello"))
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}
	off := newNode(t, false, true, "", "", wgStub(t))
	if _, err := DialControl(ctx, off.ep); err == nil {
		t.Error("a node with no control address opened a stream")
	}
}

func TestFlowsAreBounded(t *testing.T) {
	wg := wgStub(t)
	n := newNode(t, true, false, "", "", wg)
	n.srv.mu.Lock()
	n.srv.maxFlows = 2
	n.srv.mu.Unlock()
	_, a := dial(t, n.ep, wg)
	_, b := dial(t, n.ep, wg)
	if !ask(t, a, handshake(), 2*time.Second) || !ask(t, b, handshake(), 2*time.Second) {
		t.Fatal("under the cap, and refused")
	}
	_, c := dial(t, n.ep, wg)
	if ask(t, c, handshake(), time.Second) {
		t.Error("over the cap, and served")
	}
	if !ask(t, a, handshake(), 2*time.Second) {
		t.Error("the cap cut off an existing customer")
	}
	if n.srv.refused.Load() == 0 {
		t.Error("refusals are not counted")
	}
}

func TestKeySizeIsEnforced(t *testing.T) {
	for _, k := range []string{"", "!!!!", "AAAA", "QUFBQUFBQUFBQUFBQUFBQQ=="} {
		if _, err := ParseKey(k); err == nil {
			t.Errorf("accepted %q", k)
		}
	}
}

func BenchmarkSeal(b *testing.B) {
	k, _ := NewKey()
	key, _ := ParseKey(k)
	s := newSealer(key, 7, toNode)
	buf := make([]byte, Headroom+fullPacket+tagLen)
	b.SetBytes(fullPacket)
	for b.Loop() {
		s.seal(buf, fullPacket, typeData, 51820, 0)
	}
}

func throughput(b *testing.B, udp bool) {
	sink := listenLocal(b)
	defer sink.Close()
	sink.SetReadBuffer(8 << 20)
	wg := sink.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	n := newNode(b, udp, true, "", "", wg)
	r, c := dial(b, n.ep, wg)
	c.Write(handshake())
	want := "https"
	if udp {
		want = "udp"
	}
	waitPath(b, r, want, 5*time.Second)
	got := make(chan int)
	go func() {
		buf, total := make([]byte, 65535), 0
		for {
			sink.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			m, _, err := sink.ReadFrom(buf)
			if err != nil {
				got <- total
				return
			}
			total += m
		}
	}()
	msg := bytes.Repeat([]byte{4}, fullPacket)
	start := time.Now()
	for time.Since(start) < 2*time.Second {
		c.Write(msg)
	}
	d := time.Since(start)
	b.ReportMetric(float64(<-got)*8/d.Seconds()/1e6, "Mbit/s")
	b.ReportMetric(0, "ns/op")
}

func BenchmarkThroughputUDP(b *testing.B)   { throughput(b, true) }
func BenchmarkThroughputHTTPS(b *testing.B) { throughput(b, false) }
