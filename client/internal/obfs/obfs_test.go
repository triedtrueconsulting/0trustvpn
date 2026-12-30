package obfs

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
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
	r, err := NewRelay(ep, port)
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

// Someone who connects to see what this is finds a small web server.
func TestProberSeesAWebServer(t *testing.T) {
	n := newNode(t, false, true, "", "", wgStub(t))
	var st tls.ConnectionState
	hc := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	for path, want := range map[string]int{"/": 200, "/admin": 404} {
		req, _ := http.NewRequest("GET", "https://"+n.ep.Addr+path, nil)
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Cookie", "sid=AAAA")
		req.Header.Set("X-Mode", "d")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		st = *resp.TLS
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
		}
		if bytes.Contains(bytes.ToLower(body), []byte("vpn")) || bytes.Contains(body, []byte("0trust")) {
			t.Errorf("%s names the product", path)
		}
	}
	if st.Version != tls.VersionTLS13 {
		t.Error("not TLS 1.3")
	}
	if st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("key exchange is %v, want the post-quantum hybrid", st.CurveID)
	}
	// Below 1.3 the certificate would cross in clear.
	if c, err := tls.Dial("tcp", n.ep.Addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}); err == nil {
		c.Close()
		t.Error("answered TLS 1.2")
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

// Silence to noise, and to a real packet played back by somebody else.
func TestProbesCannotBeReplayed(t *testing.T) {
	wg := wgStub(t)
	n := newNode(t, true, false, "", "", wg)
	key, _ := ParseKey(n.ep.Key)
	probe := func(when time.Time) []byte {
		buf := make([]byte, Headroom+fullPacket+tagLen)
		binary.BigEndian.PutUint64(buf[Headroom:], uint64(when.Unix()))
		return newSealer(key, newSessionID(), toNode).seal(buf, probeLen, typeProbe, wg, fullPacket-probeLen)
	}
	answered := func(pkt []byte) bool {
		c, _ := net.Dial("udp4", n.ep.Addr)
		defer c.Close()
		c.Write(pkt)
		c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		_, err := c.Read(make([]byte, 4096))
		return err == nil
	}
	pkt := probe(time.Now())
	if !answered(pkt) {
		t.Fatal("a real probe got no answer")
	}
	if answered(pkt) {
		t.Error("a replayed probe was answered")
	}
	// After the session has been forgotten.
	n.srv.mu.Lock()
	n.srv.sessions = map[uint64]*session{}
	n.srv.mu.Unlock()
	if answered(pkt) {
		t.Error("a replayed probe was answered once its session was gone")
	}
	if answered(probe(time.Now().Add(-time.Hour))) {
		t.Error("an hour-old probe was answered")
	}
	if answered(bytes.Repeat([]byte{7}, 1400)) {
		t.Error("noise was answered")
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
