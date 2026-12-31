package obfs

import (
	"context"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var discardLog = log.New(io.Discard, "", 0)

// The multi-hop entry range, MULTIHOP_PORT_MIN..MAX in api/main.py.
const entryPortMin, entryPortMax = 52000, 59999

// Server is the node half: it opens what a client sealed and hands it to the
// local WireGuard listener, or, for a two-country route, seals it again for
// the exit node.
//
// The allowlist is the whole security argument, and it is not optional. Every
// customer on a node holds the same key, so a relay that forwarded wherever a
// packet asked would be an open proxy with a published password. A packet
// names a port and never an address: this node's own WireGuard port, or an
// entry port, whose destination comes from the control plane.
type Server struct {
	key      []byte
	allowed  map[uint16]bool
	idle     time.Duration
	maxFlows int
	hops     *hopTable
	started  int64      // unix nanoseconds
	self     netip.Addr // this host's outbound address

	hdr cipher.Block

	mu       sync.RWMutex
	sessions map[uint64]*session // UDP, by session id
	flows    map[*flow]struct{}
	past     map[uint64]pastSession // the last packet of sessions now closed
	conns    []*net.UDPConn
	tcp      []net.Listener
	done     chan struct{}
	once     sync.Once

	// Counted, not logged per packet: at the rate this fires, a log line per
	// refusal is the denial of service.
	refused atomic.Uint64
}

// MaxFlows caps how many customers' connections a node carries at once. Each
// costs a socket and a goroutine. Above the cap new ones are refused and
// existing ones keep working: evicting the oldest would let whoever is
// spraying push real customers off the node.
const MaxFlows = 4096

// flow is one client's connection, over either path.
type flow struct {
	sock  *net.UDPConn // to local WireGuard
	reply func(buf []byte, n int)
	seen  atomic.Int64

	mu   sync.Mutex
	link *Link // to the exit node, for a two-country route
	hop  Hop
	port uint16

	srv  *Server
	once sync.Once
}

type session struct {
	*flow
	body cipher.AEAD
	seal *sealer

	mu   sync.Mutex
	max  uint64 // highest counter seen
	addr atomic.Pointer[netip.AddrPort]
	conn *net.UDPConn
}

// NewServer builds a relay server. ports is the exact set of local ports it
// forwards to. hopsFile names the exits for two-country routes, "" for none.
func NewServer(keyB64 string, ports []uint16, idle time.Duration, hopsFile string) (*Server, error) {
	key, err := ParseKey(keyB64)
	if err != nil {
		return nil, err
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("obfs: refusing to run with an empty port allowlist")
	}
	set := make(map[uint16]bool, len(ports))
	for _, p := range ports {
		set[p] = true
	}
	if idle <= 0 {
		idle = 3 * time.Minute
	}
	s := &Server{key: key, started: time.Now().UnixNano(), allowed: set, idle: idle, maxFlows: MaxFlows,
		hops: &hopTable{path: hopsFile}, self: outboundAddr(),
		hdr:      headerCipher(key, toNode),
		sessions: map[uint64]*session{}, flows: map[*flow]struct{}{},
		past: map[uint64]pastSession{}, done: make(chan struct{})}
	go s.reap()
	return s, nil
}

// outboundAddr is the address this host uses towards the internet. Connecting
// a UDP socket picks the route and sends nothing.
func outboundAddr() netip.Addr {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// ListenAndServe serves the UDP path on addr. With readers above one, that
// many sockets share the port and the kernel keeps each client on one of
// them, so a busy node uses all its cores and no client's packets reorder.
func (s *Server) ListenAndServe(addr string, readers int) error {
	lc := net.ListenConfig{Control: reusePort}
	if readers < 1 || !canReusePort {
		readers, lc.Control = 1, nil
	}
	errs := make(chan error, readers)
	for range readers {
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			s.Close()
			return fmt.Errorf("obfs: listen: %w", err)
		}
		c := pc.(*net.UDPConn)
		c.SetReadBuffer(8 << 20)
		c.SetWriteBuffer(8 << 20)
		s.mu.Lock()
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		go func() { errs <- s.read(c) }()
	}
	return <-errs
}

func (s *Server) read(conn *net.UDPConn) error {
	buf := make([]byte, bufSize)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf[:Headroom+65535])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue
		}
		sid, ctr, ok := readHeader(s.hdr, buf[:n])
		if !ok {
			continue
		}
		s.mu.RLock()
		ss := s.sessions[sid]
		s.mu.RUnlock()
		var body cipher.AEAD
		if ss != nil {
			body = ss.body
		} else {
			body = bodyCipher(s.key, sid, toNode)
		}
		typ, port, payload, err := openBody(body, ctr, buf[:n])
		if err != nil {
			// No reply, no log line. Answering noise, even with an error,
			// would tell a prober that something speaks here.
			continue
		}
		if ss == nil {
			if !s.allowed[port] || !s.fresh(sid, ctr) {
				continue
			}
			if ss = s.newSession(sid, body); ss == nil {
				continue
			}
		}
		ss.mu.Lock()
		newer := ctr > ss.max
		if newer {
			// Only a packet never seen before may say where the client is
			// now. Otherwise a recorded one, sent again from elsewhere,
			// would take the replies with it.
			ss.max = ctr
			if a := ss.addr.Load(); a == nil || *a != from || ss.conn != conn {
				ss.addr.Store(&from)
				ss.conn = conn
			}
		}
		ss.mu.Unlock()
		if !newer && ctr+replaySlack < ss.top() {
			continue // far too late to be a packet that was overtaken
		}
		switch typ {
		case typeProbe:
			if newer {
				b := make([]byte, Headroom+fullPacket+tagLen+16)
				conn.WriteToUDPAddrPort(ss.seal.seal(b, 0, typeAck, 0, fullPacket+mrand.IntN(12)), from)
			}
		case typeData:
			s.forward(ss.flow, port, buf, len(payload))
		}
	}
}

const (
	// How far a client's clock may be off. One that is further off gets no
	// answer over UDP and uses HTTPS.
	freshWindow = 5 * time.Minute
	maxPast     = 1 << 16

	// The counter follows the clock in nanoseconds, so this is seconds.
	replaySlack = uint64(10 * time.Second)
)

type pastSession struct {
	ctr   uint64
	until time.Time
}

func (ss *session) top() uint64 {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.max
}

// forget drops a session and keeps what is needed to refuse a replay of it.
// s.mu is held.
func (s *Server) forget(id uint64, ss *session) {
	delete(s.sessions, id)
	if len(s.past) < maxPast {
		s.past[id] = pastSession{ss.top(), time.Now().Add(2*freshWindow + time.Minute)}
	}
}

// fresh decides whether a packet may open a session. Somebody who recorded a
// customer's packets and sends them again must get nothing out of the node:
// no answer, and nothing passed on to WireGuard either, which does answer
// some things when it is busy. So the packet has to be recent, and later than
// anything this session sent before, and than this program's own start, since
// it remembers no session from before that.
func (s *Server) fresh(sid, ctr uint64) bool {
	now := time.Now()
	if d := now.Sub(time.Unix(0, int64(ctr))); d > freshWindow || d < -freshWindow || int64(ctr) < s.started {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, seen := s.past[sid]
	return !seen || ctr > p.ctr
}

func (s *Server) newSession(sid uint64, body cipher.AEAD) *session {
	ss := &session{body: body, seal: newSealer(s.key, sid, toClient)}
	ss.flow = s.newFlow(func(buf []byte, n int) {
		a := ss.addr.Load()
		if a == nil {
			return
		}
		ss.mu.Lock()
		c := ss.conn
		ss.mu.Unlock()
		c.WriteToUDPAddrPort(ss.seal.seal(buf, n, typeData, 0, padFor(buf[Headroom:Headroom+n])), *a)
	})
	if ss.flow == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.sessions[sid]; old != nil { // another reader was first
		go ss.flow.close()
		return old
	}
	s.sessions[sid] = ss
	return ss
}

// newFlow opens a client's socket to WireGuard, or returns nil at the cap.
func (s *Server) newFlow(reply func(buf []byte, n int)) *flow {
	s.mu.RLock()
	full := len(s.flows) >= s.maxFlows
	s.mu.RUnlock()
	if full {
		s.refused.Add(1)
		return nil
	}
	sock, err := net.ListenUDP("udp4", nil)
	if err != nil {
		s.refused.Add(1)
		return nil
	}
	sock.SetReadBuffer(4 << 20)
	sock.SetWriteBuffer(4 << 20)
	f := &flow{sock: sock, reply: reply, srv: s}
	f.seen.Store(time.Now().UnixNano())
	s.mu.Lock()
	s.flows[f] = struct{}{}
	s.mu.Unlock()
	go f.pumpBack()
	return f
}

// pumpBack carries WireGuard's replies out to the client.
func (f *flow) pumpBack() {
	buf := make([]byte, bufSize)
	for {
		n, _, err := f.sock.ReadFromUDPAddrPort(buf[Headroom : Headroom+65535])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		f.seen.Store(time.Now().UnixNano())
		f.reply(buf, n)
	}
}

func (f *flow) close() {
	f.once.Do(func() {
		f.srv.mu.Lock()
		delete(f.srv.flows, f)
		f.srv.mu.Unlock()
		f.sock.Close()
		f.mu.Lock()
		l := f.link
		f.link = nil
		f.port = 0
		f.mu.Unlock()
		if l != nil {
			l.Close()
		}
	})
}

// forward sends one payload on, from buf[Headroom:Headroom+n].
func (s *Server) forward(f *flow, port uint16, buf []byte, n int) {
	if !s.allowed[port] {
		return
	}
	f.seen.Store(time.Now().UnixNano())
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
	if port >= entryPortMin && port <= entryPortMax {
		if hop, ok := s.hops.get(port); ok {
			if l := f.hopLink(port, hop); l != nil {
				l.Send(buf, n)
			}
			return
		}
		// An exit without a relay. The next hop is another machine, and the
		// kernel will not take replies from outside for a loopback address,
		// so this goes to the host's own address for meshd's rules to
		// redirect.
		if s.self.IsValid() {
			dst = netip.AddrPortFrom(s.self, port)
		}
	}
	// Refused means the pair has not reached this node yet. The client
	// retries, and a stranger must not be able to fill the log.
	f.sock.WriteToUDPAddrPort(buf[Headroom:Headroom+n], dst)
}

// hopLink is this flow's link to the exit node, opened on first use.
func (f *flow) hopLink(port uint16, hop Hop) *Link {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.link != nil && f.port == port && f.hop.Endpoint == hop.Endpoint && f.hop.Port == hop.Port {
		return f.link
	}
	select {
	case <-f.srv.done:
		return nil
	default:
	}
	if f.link != nil {
		go f.link.Close()
		f.link = nil
	}
	l, err := NewLink(hop, 0, func(buf []byte, n int) {
		f.seen.Store(time.Now().UnixNano())
		f.reply(buf, n)
	})
	if err != nil {
		return nil
	}
	f.link, f.port, f.hop = l, port, hop
	return l
}

// reap closes what nothing has used recently. HTTPS flows end with their
// connection and are only swept here if the client went silent inside a live
// one.
func (s *Server) reap() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		now := time.Now()
		cutoff := now.Add(-s.idle).UnixNano()
		var old []*session
		s.mu.Lock()
		for id, ss := range s.sessions {
			if ss.seen.Load() < cutoff {
				old = append(old, ss)
				s.forget(id, ss)
			}
		}
		for id, p := range s.past {
			if now.After(p.until) {
				delete(s.past, id)
			}
		}
		live := len(s.flows)
		s.mu.Unlock()
		for _, ss := range old {
			ss.close()
		}
		if r := s.refused.Swap(0); r > 0 {
			// Once per tick. The operator needs to know the node is at its
			// ceiling, without the log itself becoming the load.
			log.Printf("obfs: at capacity, refused %d time(s) in the last "+
				"interval (%d live, cap %d)", r, live, s.maxFlows)
		}
	}
}

// Close stops the server.
func (s *Server) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.mu.Lock()
		conns, tcp := s.conns, s.tcp
		var fl []*flow
		for f := range s.flows {
			fl = append(fl, f)
		}
		s.mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
		for _, l := range tcp {
			l.Close()
		}
		for _, f := range fl {
			f.close()
		}
	})
	return nil
}

// --- two-country routes ---

// Hop is where a Link leads: one node, and WireGuard's port on it.
type Hop struct {
	Endpoint
	Port uint16 `json:"port"`
	// The same node at other addresses, for when this one is blocked. Same
	// key; the certificate is each address's own.
	Others []Endpoint `json:"others,omitempty"`
	// Max is maximum stealth: HTTPS only, and every packet the same size.
	Max bool `json:"max,omitempty"`
}

// hopTable is the file meshd keeps: entry port to exit. It holds no customer:
// a port, and the address and relay key of one of our own nodes.
type hopTable struct {
	path string

	mu      sync.Mutex
	checked time.Time
	stamp   time.Time
	hops    atomic.Pointer[map[uint16]Hop]
}

func (h *hopTable) get(port uint16) (Hop, bool) {
	if h.path == "" {
		return Hop{}, false
	}
	h.refresh()
	m := h.hops.Load()
	if m == nil {
		return Hop{}, false
	}
	hop, ok := (*m)[port]
	return hop, ok
}

func (h *hopTable) refresh() {
	if !h.mu.TryLock() {
		return
	}
	defer h.mu.Unlock()
	if time.Since(h.checked) < time.Second {
		return
	}
	h.checked = time.Now()
	fi, err := os.Stat(h.path)
	if err != nil || fi.ModTime().Equal(h.stamp) {
		return
	}
	raw, err := os.ReadFile(h.path)
	if err != nil {
		return
	}
	m := map[uint16]Hop{}
	if err := json.Unmarshal(raw, &m); err != nil {
		log.Printf("obfs: %s: %v", h.path, err)
		return
	}
	h.stamp = fi.ModTime()
	h.hops.Store(&m)
}
