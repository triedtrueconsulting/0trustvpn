// Package obfs carries WireGuard's datagrams between a client and a node, and
// between two nodes, without looking like WireGuard.
//
// It has two paths and picks between them by itself (see Link):
//
//   - Sealed UDP, the fast one. Every byte on the wire is ciphertext and no
//     field is constant, so there is no signature to match. This file.
//   - HTTPS on TCP, for networks that block or damage UDP. A TLS 1.3
//     connection to a machine that answers strangers like any small web
//     server. https.go.
//
// What this layer is not. It is not authentication: every customer on a node
// holds the same key, so holding it proves nothing about who somebody is, and
// WireGuard inside remains the only thing protecting the traffic. It is not
// protection against traffic analysis: an observer still sees which address a
// customer talks to, how much, and when. Small packets are padded so that the
// handshake has no fixed length, and that is all. And an observer who blocks
// everything it cannot name will block the UDP path; the HTTPS path is the
// answer to that, not this one.
package obfs

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"sync/atomic"
	"time"
)

// KeyLen is the length of a node's relay key.
const KeyLen = 32

const (
	hdrLen   = 16 // session id and counter, encrypted as one AES block
	innerLen = 5  // type, port, payload length
	tagLen   = 16

	// Headroom is what a caller leaves free in front of a payload so that a
	// packet can be sealed where it lies instead of being copied.
	Headroom = hdrLen + innerLen

	// Overhead is what sealing adds to a full-size datagram. The control
	// plane's WG_MTU_OBFUSCATED has to leave room for it.
	Overhead = Headroom + tagLen
)

const (
	typeData  = 0
	typeProbe = 1 // "can you hear me?", and over HTTPS a keepalive
	typeAck   = 2
)

var errPacket = errors.New("obfs: packet does not open")

// NewKey mints a relay key.
func NewKey() (string, error) {
	b := make([]byte, KeyLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// ParseKey decodes a base64 relay key and checks its size.
func ParseKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("obfs: key is not base64: %w", err)
	}
	if len(b) != KeyLen {
		return nil, fmt.Errorf("obfs: key is %d bytes, want %d", len(b), KeyLen)
	}
	return b, nil
}

// The two directions use different keys. With one, the first packet each way
// could carry the same header block, and a repeated block is a signature.
const (
	toNode   = "0trust relay v2 to node"
	toClient = "0trust relay v2 to client"
)

func derive(key, salt []byte, label string) cipher.Block {
	k, err := hkdf.Key(sha256.New, key, salt, label, KeyLen)
	if err != nil {
		panic(err) // only for an impossible output length
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		panic(err)
	}
	return b
}

func headerCipher(key []byte, dir string) cipher.Block { return derive(key, nil, dir+" header") }

func bodyCipher(key []byte, sid uint64, dir string) cipher.AEAD {
	var salt [8]byte
	binary.BigEndian.PutUint64(salt[:], sid)
	g, err := cipher.NewGCM(derive(key, salt[:], dir+" body"))
	if err != nil {
		panic(err)
	}
	return g
}

// sealer is one direction of one session.
//
// The counter is the nonce, so it must never repeat for a session id. It
// starts at the clock in nanoseconds: a node that forgot an idle session and
// meets it again carries on far above every value it used before. A client
// also keeps moving it up to the clock (see touch), so it says when a packet
// was made, and a node can refuse a recorded one.
type sealer struct {
	hdr  cipher.Block
	body cipher.AEAD
	sid  uint64
	ctr  atomic.Uint64
}

func newSealer(key []byte, sid uint64, dir string) *sealer {
	s := &sealer{hdr: headerCipher(key, dir), body: bodyCipher(key, sid, dir), sid: sid}
	s.ctr.Store(uint64(time.Now().UnixNano()))
	return s
}

// touch moves the counter up to the clock.
func (s *sealer) touch() {
	now := uint64(time.Now().UnixNano())
	for c := s.ctr.Load(); c < now && !s.ctr.CompareAndSwap(c, now); c = s.ctr.Load() {
	}
}

func newSessionID() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return binary.BigEndian.Uint64(b[:])
}

func nonce(ctr uint64) (n [12]byte) {
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n
}

// seal turns buf[Headroom:Headroom+n] into a packet, in place. buf needs
// pad+tagLen bytes of room after the payload.
func (s *sealer) seal(buf []byte, n int, typ byte, port uint16, pad int) []byte {
	ctr := s.ctr.Add(1)
	inner := buf[hdrLen : Headroom+n+pad]
	inner[0] = typ
	binary.BigEndian.PutUint16(inner[1:], port)
	binary.BigEndian.PutUint16(inner[3:], uint16(n))
	clear(inner[innerLen+n:])
	nc := nonce(ctr)
	out := s.body.Seal(inner[:0], nc[:], inner, nil)
	binary.BigEndian.PutUint64(buf[0:], s.sid)
	binary.BigEndian.PutUint64(buf[8:], ctr)
	s.hdr.Encrypt(buf[:hdrLen], buf[:hdrLen])
	return buf[:hdrLen+len(out)]
}

// readHeader recovers the session id and counter. Nothing is authenticated
// until openBody succeeds.
func readHeader(hdr cipher.Block, pkt []byte) (sid, ctr uint64, ok bool) {
	if len(pkt) < Overhead {
		return 0, 0, false
	}
	var b [hdrLen]byte
	hdr.Decrypt(b[:], pkt[:hdrLen])
	return binary.BigEndian.Uint64(b[:]), binary.BigEndian.Uint64(b[8:]), true
}

// openBody opens a packet in place. The payload it returns starts Headroom
// bytes into pkt, so it can be sealed again for the next hop without a copy.
func openBody(body cipher.AEAD, ctr uint64, pkt []byte) (typ byte, port uint16, payload []byte, err error) {
	nc := nonce(ctr)
	in, err := body.Open(pkt[hdrLen:hdrLen], nc[:], pkt[hdrLen:], nil)
	if err != nil {
		return 0, 0, nil, errPacket
	}
	n := int(binary.BigEndian.Uint16(in[3:]))
	if innerLen+n > len(in) {
		return 0, 0, nil, errPacket
	}
	return in[0], binary.BigEndian.Uint16(in[1:]), in[innerLen : innerLen+n], nil
}

// padFor is how much random padding a payload gets. WireGuard's handshake
// messages are always 148, 92 and 64 bytes and its keepalive 32, and a fixed
// amount added to a fixed size is still a fixed size. Everything else is the
// customer's own traffic, already varied, and is left alone for speed.
func padFor(payload []byte) int {
	if len(payload) > 0 && (len(payload) == 32 || payload[0] != 4) && len(payload) < 256 {
		return 24 + mrand.IntN(400)
	}
	return 0
}
