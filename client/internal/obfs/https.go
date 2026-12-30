package obfs

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// The HTTPS path.
//
// On the wire it is a TLS 1.3 connection to TCP 443 opened with Chrome's
// handshake, agreed with ML-KEM as well as X25519. Inside, the client asks for
// a protocol upgrade the way a WebSocket page does and proves it holds the
// node's key. Anyone who does not prove it gets a small web page, so a prober
// that connects to check finds a web server.
//
// The certificate is self-signed and the client accepts exactly that one, by
// the fingerprint the control plane published. TLS 1.3 encrypts it, so a
// passive observer never sees it; somebody who connects does.

// Mark is the routing mark for packets that must not enter the tunnel. The
// WireGuard config for a relayed tunnel sets the same one.
const Mark = 51880

// What an upgraded connection carries.
const (
	modeDatagrams = "d"
	modeControl   = "c" // a byte stream to the control plane and nowhere else
)

const cookieName = "sid"

func upgradeToken(key []byte, mode string, nonce []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("0trust relay v2 https " + mode))
	m.Write(nonce)
	return append(append([]byte{}, nonce...), m.Sum(nil)...)
}

func tokenOK(key []byte, mode, cookie string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil || len(raw) != 16+sha256.Size {
		return false
	}
	return subtle.ConstantTimeCompare(raw, upgradeToken(key, mode, raw[:16])) == 1
}

// Pin is how a node's certificate is published: SHA-256 of its public key.
func Pin(cert *x509.Certificate) string {
	h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(h[:])
}

// NewCertificate makes a node's certificate. It returns the pin to publish
// and the certificate with its key, as one line that fits an environment file.
func NewCertificate(host string) (pin, blob string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", "", err
	}
	// Not created this minute: a node makes a new one at every boot.
	from := time.Now().Add(-time.Duration(24+mrand.IntN(24*60)) * time.Hour)
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    from, NotAfter: from.AddDate(2, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else if host != "" {
		t.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", "", err
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	p = append(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})...)
	return Pin(cert), base64.StdEncoding.EncodeToString(p), nil
}

// ParseCertificate reads what NewCertificate wrote.
func ParseCertificate(blob string) (tls.Certificate, error) {
	p, err := base64.StdEncoding.DecodeString(strings.TrimSpace(blob))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("obfs: certificate is not base64: %w", err)
	}
	return tls.X509KeyPair(p, p)
}

// Endpoint is one node's relay, as the control plane publishes it.
type Endpoint struct {
	Addr string `json:"endpoint"` // ip:port, the same number for UDP and TCP
	Key  string `json:"key"`
	Pin  string `json:"tls_pin"`  // empty: this node has no HTTPS path
	Host string `json:"tls_host"` // the name to ask for; may be empty
}

// dialUpgraded opens the HTTPS path to a node and leaves the connection ready
// for the given mode.
func dialUpgraded(ctx context.Context, ep Endpoint, mode string, mark int) (net.Conn, *bufio.Reader, error) {
	key, err := ParseKey(ep.Key)
	if err != nil {
		return nil, nil, err
	}
	if ep.Pin == "" {
		return nil, nil, errors.New("obfs: this node has no HTTPS path")
	}
	d := net.Dialer{Control: markControl(mark)}
	raw, err := d.DialContext(ctx, "tcp", ep.Addr)
	if err != nil {
		return nil, nil, err
	}
	tuneTCP(raw)
	stop := context.AfterFunc(ctx, func() { raw.SetDeadline(time.Unix(1, 0)) })
	conn := utls.UClient(raw, &utls.Config{
		ServerName: ep.Host,
		// Chain and name checks cannot apply to a self-signed certificate.
		// The check below replaces them and is stricter: one exact key.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(certs [][]byte, _ [][]*x509.Certificate) error {
			if len(certs) == 0 {
				return errors.New("obfs: no certificate")
			}
			c, err := x509.ParseCertificate(certs[0])
			if err != nil {
				return err
			}
			if subtle.ConstantTimeCompare([]byte(Pin(c)), []byte(ep.Pin)) != 1 {
				return errors.New("obfs: this is not the node's certificate")
			}
			return nil
		},
	}, utls.HelloChrome_Auto)
	fail := func(err error) (net.Conn, *bufio.Reader, error) {
		stop()
		raw.Close()
		return nil, nil, err
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return fail(err)
	}
	var n [16]byte
	if _, err := rand.Read(n[:]); err != nil {
		return fail(err)
	}
	host := ep.Host
	if host == "" {
		host, _, _ = net.SplitHostPort(ep.Addr)
	}
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: %s=%s\r\nX-Mode: %s\r\n\r\n",
		host, cookieName, base64.RawURLEncoding.EncodeToString(upgradeToken(key, mode, n[:])), mode)
	if _, err := io.WriteString(conn, req); err != nil {
		return fail(err)
	}
	br := bufio.NewReaderSize(conn, 64<<10)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fail(fmt.Errorf("obfs: the node refused the HTTPS path (%s)", resp.Status))
	}
	if !stop() {
		raw.Close()
		return nil, nil, ctx.Err()
	}
	return conn, br, nil
}

// DialControl opens a connection to the control plane through a node, for a
// customer whose network blocks the control plane itself. The node only ever
// connects it to the control plane, and TLS to the control plane runs inside,
// so the node cannot read it.
func DialControl(ctx context.Context, ep Endpoint) (net.Conn, error) {
	// Outside the tunnel where that is possible, because a tunnel that has
	// stopped working is one reason to be here.
	mark := 0
	if os.Geteuid() == 0 {
		mark = Mark
	}
	c, br, err := dialUpgraded(ctx, ep, modeControl, mark)
	if err != nil {
		return nil, err
	}
	return &bufferedConn{Conn: c, r: br}, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// --- datagrams over a stream ---

const frameLen = 7 // type, port, payload length, padding length

const (
	pingEvery = 15 * time.Second
	streamTTL = 40 * time.Second // nothing at all heard for this long: dead
)

// stream carries datagrams over one upgraded connection.
//
// TCP inside TCP goes wrong when the outer connection queues without limit:
// the inner one sees no loss, only ever longer delays. So the queue here is
// short and a full one drops packets, which is what a network does and what
// the TCP inside knows how to respond to.
type stream struct {
	conn net.Conn
	r    *bufio.Reader
	out  chan *[]byte
	done chan struct{}
	once sync.Once
}

const streamQueue = 512

var framePool = sync.Pool{New: func() any { b := make([]byte, 0, 2048); return &b }}

func newStream(c net.Conn, r *bufio.Reader) *stream {
	s := &stream{conn: c, r: r, out: make(chan *[]byte, streamQueue), done: make(chan struct{})}
	go s.writeLoop()
	return s
}

func (s *stream) close() {
	s.once.Do(func() {
		close(s.done)
		// Close writes a TLS goodbye, which blocks on a dead connection.
		s.conn.SetDeadline(time.Now().Add(time.Second))
		go s.conn.Close()
	})
}

func (s *stream) closed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *stream) send(typ byte, port uint16, payload []byte) {
	pad := padFor(payload)
	p := framePool.Get().(*[]byte)
	f := (*p)[:0]
	f = append(f, typ)
	f = binary.BigEndian.AppendUint16(f, port)
	f = binary.BigEndian.AppendUint16(f, uint16(len(payload)))
	f = binary.BigEndian.AppendUint16(f, uint16(pad))
	f = append(f, payload...)
	f = append(f, zeros[:pad]...)
	*p = f
	select {
	case s.out <- p:
	default:
		framePool.Put(p)
	}
}

var zeros [1024]byte

func (s *stream) writeLoop() {
	defer s.close()
	// One TLS record's worth. Everything already waiting goes out together.
	buf := make([]byte, 0, 16<<10)
	ping := time.NewTicker(pingEvery)
	defer ping.Stop()
	for {
		var f *[]byte
		select {
		case <-s.done:
			return
		case <-ping.C:
			s.send(typeProbe, 0, nil)
			continue
		case f = <-s.out:
		}
		buf = buf[:0]
		for f != nil {
			buf = append(buf, *f...)
			framePool.Put(f)
			f = nil
			if len(buf)+2048 <= cap(buf) {
				select {
				case f = <-s.out:
				default:
				}
			}
		}
		s.conn.SetWriteDeadline(time.Now().Add(streamTTL))
		if _, err := s.conn.Write(buf); err != nil {
			return
		}
	}
}

// readLoop hands every datagram to recv until the connection ends. The
// payload lies Headroom bytes into the buffer recv is given.
func (s *stream) readLoop(recv func(port uint16, buf []byte, n int)) {
	defer s.close()
	buf := make([]byte, Headroom+65535+2048)
	var h [frameLen]byte
	var deadline time.Time
	for {
		if now := time.Now(); deadline.Sub(now) < streamTTL-time.Second {
			deadline = now.Add(streamTTL)
			s.conn.SetReadDeadline(deadline)
		}
		if _, err := io.ReadFull(s.r, h[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(h[3:]))
		if _, err := io.ReadFull(s.r, buf[Headroom:Headroom+n]); err != nil {
			return
		}
		if _, err := s.r.Discard(int(binary.BigEndian.Uint16(h[5:]))); err != nil {
			return
		}
		switch h[0] {
		case typeData:
			recv(binary.BigEndian.Uint16(h[1:]), buf, n)
		case typeProbe:
			s.send(typeAck, 0, nil)
		}
	}
}

// --- node side ---

// maxStreams bounds open TCP connections the way MaxFlows bounds UDP ones.
const maxStreams = 6000

// ServeHTTPS answers TCP connections on addr until the listener fails.
// control is where modeControl connections go, "" for nowhere.
func (s *Server) ServeHTTPS(addr string, cert tls.Certificate, control string) error {
	lc := net.ListenConfig{}
	l, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return fmt.Errorf("obfs: listen: %w", err)
	}
	return s.serveHTTPS(l, cert, control)
}

func (s *Server) serveHTTPS(l net.Listener, cert tls.Certificate, control string) error {
	s.mu.Lock()
	s.tcp = l
	s.mu.Unlock()
	srv := &http.Server{
		Handler:           s.handler(control),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          discardLog, // strangers must not be able to fill the journal
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13, // below it the certificate is sent in clear
			// HTTP/2 connections cannot be upgraded.
			NextProtos:       []string{"http/1.1"},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	return srv.ServeTLS(&limitListener{Listener: l, sem: make(chan struct{}, maxStreams)}, "", "")
}

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Home</title></head>
<body><h1>It works</h1><p>There is no content here yet.</p></body></html>
`

func (s *Server) handler(control string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode := r.Header.Get("X-Mode")
		c, err := r.Cookie(cookieName)
		if err != nil || (mode != modeDatagrams && (mode != modeControl || control == "")) ||
			!tokenOK(s.key, mode, c.Value) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			io.WriteString(w, page)
			return
		}
		h, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, rw, err := h.Hijack()
		if err != nil {
			return
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			conn.Close()
			return
		}
		conn.SetDeadline(time.Time{})
		if mode == modeControl {
			spliceControl(conn, rw.Reader, control)
			return
		}
		if t, ok := conn.(*tls.Conn); ok {
			tuneTCP(t.NetConn())
		}
		s.serveStream(conn, rw.Reader)
	})
}

func (s *Server) serveStream(conn net.Conn, r *bufio.Reader) {
	st := newStream(conn, bufio.NewReaderSize(r, 64<<10))
	f := s.newFlow(func(buf []byte, n int) {
		st.send(typeData, 0, buf[Headroom:Headroom+n])
	})
	if f == nil {
		st.close()
		return
	}
	defer f.close()
	st.readLoop(func(port uint16, buf []byte, n int) { s.forward(f, port, buf, n) })
}

// spliceControl joins an upgraded connection to the control plane. Bounded in
// time and size: it carries API calls, and must not become a free tunnel.
func spliceControl(conn net.Conn, r io.Reader, control string) {
	defer conn.Close()
	up, err := net.DialTimeout("tcp", control, 10*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	end := time.Now().Add(time.Minute)
	conn.SetDeadline(end)
	up.SetDeadline(end)
	go func() {
		io.Copy(up, io.LimitReader(r, 4<<20))
		up.(*net.TCPConn).CloseWrite()
	}()
	io.Copy(conn, io.LimitReader(up, 4<<20))
}

type limitListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: sync.OnceFunc(func() { <-l.sem })}, nil
}

type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

// parseAddr is netip.ParseAddrPort for an address that must be literal.
func parseAddr(s string) (netip.AddrPort, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return a, fmt.Errorf("obfs: relay address %q: %w", s, err)
	}
	return a, nil
}

func unwrapTCP(c net.Conn) (*net.TCPConn, bool) {
	if l, ok := c.(*limitConn); ok {
		c = l.Conn
	}
	t, ok := c.(*net.TCPConn)
	return t, ok
}
