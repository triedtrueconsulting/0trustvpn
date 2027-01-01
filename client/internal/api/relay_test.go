package api

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0trust/cli/internal/obfs"
)

// Which way a request goes: directly shows the network our name.
func TestWhichWayToTheControlPlane(t *testing.T) {
	var served atomic.Int32
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		io.WriteString(w, `{"status":"active"}`)
	}))
	defer site.Close()
	var direct atomic.Int32
	real := site.Listener.Addr().String()
	old := Transport
	defer func() { Transport = old }()
	tr := old.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	blocked := false
	tr.Proxy, tr.DialContext = nil, nil
	tr.Dial = func(_, _ string) (net.Conn, error) { //nolint
		direct.Add(1)
		if blocked {
			return nil, io.ErrUnexpectedEOF
		}
		return net.Dial("tcp", real)
	}
	Transport = tr

	key, _ := obfs.NewKey()
	pin, blob, _ := obfs.NewCertificate("x.example.net")
	cert, err := obfs.ParseCertificate(blob)
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := obfs.NewServer(key, []uint16{51820}, 0, "")
	defer srv.Close()
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	go srv.ServeHTTPS(addr, cert, real)
	for range 50 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	good := obfs.Endpoint{Addr: addr, Key: key, Pin: pin}
	dead := obfs.Endpoint{Addr: "127.0.0.1:1", Key: key, Pin: pin}

	for _, c := range []struct {
		name          string
		relay         []obfs.Endpoint
		first, only   bool
		blocked, want bool
		direct        int32
	}{
		{"tunnel up", []obfs.Endpoint{good}, false, false, false, true, 1},
		{"tunnel up, blocked", []obfs.Endpoint{good}, false, false, true, true, 1},
		{"stealth", []obfs.Endpoint{good}, true, false, false, true, 0},
		{"stealth, that node is gone", []obfs.Endpoint{dead, good}, true, false, false, true, 0},
		{"stealth, all gone", []obfs.Endpoint{dead, dead}, true, false, false, true, 1},
		{"maximum, all gone", []obfs.Endpoint{dead}, true, true, false, false, 0},
		{"maximum, the very first time", nil, true, true, false, true, 1},
	} {
		direct.Store(0)
		served.Store(0)
		blocked = c.blocked
		cl := New("https://service.example", "T", c.relay...)
		if c.first {
			cl.RelaysFirst(c.only)
		}
		_, err := cl.Status()
		if (err == nil) != c.want || direct.Load() != c.direct || (served.Load() == 1) != c.want {
			t.Errorf("%s: err %v, %d direct, served %d", c.name, err, direct.Load(), served.Load())
		}
		if !c.want && !strings.Contains(err.Error(), "maximum stealth") {
			t.Errorf("%s: does not say why: %v", c.name, err)
		}
	}
}
