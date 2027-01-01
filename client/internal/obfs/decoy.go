package obfs

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// What a stranger finds on TCP 443: nginx as Ubuntu installs it, with nothing
// set up. There are a great many of those, and that is the point. A page of
// our own, however dull, would be the same on every node and nowhere else,
// and one search engine for servers would list the whole mesh.
//
// It is written out by hand because net/http answers in its own way: other
// headers, in another order, and other error pages.
//
// This is not a perfect imitation. Go's TLS library and nginx's differ in
// small ways that a scanner built to compare them can see.
const (
	nginxName  = "nginx/1.24.0 (Ubuntu)"
	nginxIndex = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`
)

// Certificate is one address's certificate. It can be replaced while in use,
// by one for the same key.
type Certificate struct {
	cur       atomic.Pointer[tls.Certificate]
	challenge atomic.Pointer[tls.Certificate] // see Obtain
	installed time.Time
}

// ParseCertificate reads what NewCertificate wrote.
func ParseCertificate(blob string) (*Certificate, error) {
	kp, err := parseKeyPair(blob)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(kp.Certificate[0])
	if err != nil {
		return nil, err
	}
	c := &Certificate{installed: leaf.NotBefore}
	c.cur.Store(&kp)
	return c, nil
}

const acmeProto = "acme-tls/1"

func (c *Certificate) config() *tls.Config {
	base := &tls.Config{
		// Strangers may use TLS 1.2, as they may anywhere. Customers may not:
		// it sends the certificate in clear and has no ML-KEM.
		MinVersion:       tls.VersionTLS12,
		NextProtos:       []string{"http/1.1"},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return c.cur.Load(), nil
		},
	}
	base.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if ch := c.challenge.Load(); ch != nil && slices.Equal(h.SupportedProtos, []string{acmeProto}) {
			return &tls.Config{Certificates: []tls.Certificate{*ch}, NextProtos: []string{acmeProto}}, nil
		}
		return nil, nil
	}
	return base
}

// ServeHTTPS answers TCP connections on addr until the listener fails.
// control is where modeControl connections go, "" for nowhere.
func (s *Server) ServeHTTPS(addr string, cert *Certificate, control string) error {
	lc := net.ListenConfig{}
	l, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return fmt.Errorf("obfs: listen: %w", err)
	}
	return s.serveHTTPS(l, cert, control)
}

func (s *Server) serveHTTPS(l net.Listener, cert *Certificate, control string) error {
	s.mu.Lock()
	s.tcp = append(s.tcp, l)
	s.mu.Unlock()
	conf := cert.config()
	sem := make(chan struct{}, maxStreams)
	for {
		sem <- struct{}{}
		c, err := l.Accept()
		if err != nil {
			<-sem
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(50 * time.Millisecond) // out of sockets, for example
			continue
		}
		go func() {
			defer func() { <-sem }()
			defer c.Close()
			s.serveConn(c, conf, cert.installed, control)
		}()
	}
}

const (
	headerWait = 60 * time.Second // nginx's own
	idleWait   = 75 * time.Second
	maxHeader  = 32 << 10
)

func (s *Server) serveConn(raw net.Conn, conf *tls.Config, installed time.Time, control string) {
	raw.SetDeadline(time.Now().Add(headerWait))
	conn := tls.Server(raw, conf)
	if err := conn.Handshake(); err != nil {
		var rec tls.RecordHeaderError
		if errors.As(err, &rec) && rec.Conn != nil && looksLikeHTTP(rec.RecordHeader) {
			nginxError(raw, 400, "The plain HTTP request was sent to HTTPS port", false, false)
		}
		return
	}
	defer conn.Close()
	// The limit is per request, and lifted for customers.
	lim := &io.LimitedReader{R: conn}
	br := bufio.NewReaderSize(lim, 64<<10)
	for first := true; ; first = false {
		lim.N = maxHeader
		wait := idleWait
		if first {
			wait = headerWait
		}
		conn.SetDeadline(time.Now().Add(wait))
		if _, err := br.Peek(1); err != nil {
			return
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			var ne net.Error
			if !errors.As(err, &ne) {
				nginxError(conn, 400, "", false, false)
			}
			return
		}
		mode := req.Header.Get("X-Mode")
		if c, err := req.Cookie(cookieName); err == nil && conn.ConnectionState().Version == tls.VersionTLS13 &&
			(mode == modeDatagrams || mode == modeMax || (mode == modeControl && control != "")) &&
			tokenOK(s.key, mode, c.Value) {
			lim.N = 1 << 62
			if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
				return
			}
			conn.SetDeadline(time.Time{})
			if mode == modeControl {
				spliceControl(conn, br, control)
				return
			}
			tuneTCP(raw)
			s.serveStream(conn, br, mode == modeMax)
			return
		}
		if !decoy(conn, req, installed) {
			return
		}
	}
}

func looksLikeHTTP(h [5]byte) bool {
	for _, m := range []string{"GET /", "HEAD ", "POST ", "PUT /", "OPTIO"} {
		if string(h[:]) == m {
			return true
		}
	}
	return false
}

// decoy answers a stranger, and reports whether the connection stays open.
func decoy(w io.Writer, r *http.Request, installed time.Time) bool {
	body := r.ContentLength != 0
	keep := !r.Close && !body
	head := r.Method == http.MethodHead
	path := r.URL.Path
	if !strings.HasPrefix(path, "/") {
		nginxError(w, 400, "", false, head)
		return false
	}
	switch {
	case r.Host == "" && r.ProtoAtLeast(1, 1):
		nginxError(w, 400, "", false, head)
		return false
	case path != "/" && path != "/index.nginx-debian.html":
		return nginxError(w, 404, "", keep, head)
	case r.Method != http.MethodGet && !head:
		return nginxError(w, 405, "", keep, head)
	}
	_, err := fmt.Fprintf(w, "HTTP/1.1 200 OK\r\nServer: %s\r\nDate: %s\r\nContent-Type: text/html\r\n"+
		"Content-Length: %d\r\nLast-Modified: %s\r\nConnection: %s\r\nETag: \"%x-%x\"\r\nAccept-Ranges: bytes\r\n\r\n%s",
		nginxName, httpDate(time.Now()), len(nginxIndex), httpDate(installed), connHeader(keep),
		installed.Unix(), len(nginxIndex), unless(head, nginxIndex))
	return keep && err == nil
}

func nginxError(w io.Writer, code int, detail string, keep, head bool) bool {
	title := fmt.Sprintf("%d %s", code, map[int]string{
		400: "Bad Request", 404: "Not Found", 405: "Not Allowed"}[code])
	h1 := title
	if detail != "" {
		detail = "<center>" + detail + "</center>\r\n"
		title = "400 The plain HTTP request was sent to HTTPS port"
	}
	page := "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + h1 +
		"</h1></center>\r\n" + detail + "<hr><center>" + nginxName + "</center>\r\n</body>\r\n</html>\r\n"
	_, err := fmt.Fprintf(w, "HTTP/1.1 %s\r\nServer: %s\r\nDate: %s\r\nContent-Type: text/html\r\n"+
		"Content-Length: %d\r\nConnection: %s\r\n\r\n%s",
		h1, nginxName, httpDate(time.Now()), len(page), connHeader(keep), unless(head, page))
	return keep && err == nil
}

func httpDate(t time.Time) string { return t.UTC().Format(http.TimeFormat) }

func connHeader(keep bool) string {
	if keep {
		return "keep-alive"
	}
	return "close"
}

func unless(skip bool, s string) string {
	if skip {
		return ""
	}
	return s
}
