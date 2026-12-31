// Package wg manages the 0trust WireGuard tunnel.
//
// Implementation strategy varies by platform:
//   - Linux:   shells out to wg-quick(8) + wg(8)
//   - macOS:   shells out to wg-quick(8) + wg(8) (via Homebrew or
//     the WireGuard for macOS app's CLI tools)
//   - Windows: integrates with WireGuard for Windows via the tunnel
//     service IPC (wireguard.exe /installtunnelservice)
//
// Keys are now generated in pure Go (Curve25519) so the binary does not
// depend on `wg(8)` being in PATH just to mint a keypair — that lets the
// installer create a usable client config the first time it runs without
// requiring the user to have WireGuard already installed.
package wg

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0trust/cli/internal/api"
	"github.com/0trust/cli/internal/obfs"
)

const ifname = "0trust0"

// HandshakeTimeout is how long to wait for a node to answer before saying the
// tunnel does not work.
const HandshakeTimeout = 30 * time.Second

// GenKeypair generates a Curve25519 keypair using crypto/ecdh from the
// Go stdlib (no external deps). Returns (privateKey, publicKey), each
// base64-encoded per WireGuard convention.
func GenKeypair() (string, string, error) {
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("x25519 keygen: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()),
		base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// Option tunes the generated config.
type Option func(*buildOpts)

type buildOpts struct {
	killSwitch bool
	mtu        int
	noIPv6     bool
	relayVia   []netip.Addr
}

// RelayMark is the routing mark the obfuscation relay puts on its packets.
// The config for a relayed tunnel asks wg-quick to use the same one, so the
// relay's packets are treated exactly like WireGuard's own: they take the
// ordinary route instead of the tunnel's, and the kill switch lets them out.
// Linux only.
const RelayMark = obfs.Mark

// WithRelay marks this tunnel as reached through a local relay that talks to
// the node at addr.
//
// The tunnel claims every address, and WireGuard only exempts its own socket.
// The relay is a separate program, so its packets to the node were sent back
// into the tunnel they were supposed to carry, and nothing ever connected.
// On Linux a shared mark exempts them. Elsewhere there are no marks, so the
// node's own address is left out of what the tunnel claims.
func WithRelay(addrs ...netip.Addr) Option { return func(o *buildOpts) { o.relayVia = addrs } }

// allExcept returns the prefixes that cover all of IPv4 apart from addrs.
func allExcept(addrs []netip.Addr) []string {
	var out []string
	var split func(p netip.Prefix)
	split = func(p netip.Prefix) {
		inside := slices.ContainsFunc(addrs, p.Contains)
		switch {
		case !inside:
			out = append(out, p.String())
		case p.Bits() < 32:
			low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
			ip := p.Addr().As4()
			ip[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
			split(low)
			split(netip.PrefixFrom(netip.AddrFrom4(ip), p.Bits()+1))
		}
	}
	split(netip.MustParsePrefix("0.0.0.0/0"))
	return out
}

// WithoutIPv6 leaves every IPv6 address and prefix out of the config.
//
// Only for a machine with no IPv6 at all — see ipv6Unavailable. Everywhere
// else ::/0 has to be claimed even when the tunnel cannot carry it, because
// that is what stops IPv6 leaving around the side.
func WithoutIPv6() Option { return func(o *buildOpts) { o.noIPv6 = true } }

// ipv6Unavailable is a variable so tests can exercise both answers on any
// machine. See the platform files.
var ipv6Unavailable = hostHasNoIPv6

func onlyIPv4(cidrs []string) []string {
	var out []string
	for _, c := range cidrs {
		if !strings.Contains(c, ":") {
			out = append(out, c)
		}
	}
	return out
}

// WithMTU pins the interface MTU instead of letting wg-quick derive one.
//
// This is not a tuning knob. wg-quick's derivation assumes the tunnel's
// packets go straight onto the path, and that stops being true the moment
// the obfuscation relay wraps each datagram in more bytes: the derived
// MTU then produces outer packets larger than the path carries, which the
// network drops. The handshake is small enough to fit either way, so the
// tunnel comes up and looks healthy while full-size packets vanish. The
// control plane publishes the right number per transport; this writes it.
func WithMTU(mtu int) Option { return func(o *buildOpts) { o.mtu = mtu } }

// WithKillSwitch blocks any traffic that is not going through the tunnel, so
// a tunnel that drops takes the connection down with it instead of quietly
// failing open onto the local network.
func WithKillSwitch() Option { return func(o *buildOpts) { o.killSwitch = true } }

// killSwitchLines returns the PostUp/PreDown rules for this platform.
//
// Linux gets the rule from wg-quick(8)'s own documentation: reject anything
// leaving a non-tunnel interface that is not marked as ours and is not
// destined for a local address. Traffic to the LAN is blocked too — that is
// the point of a strict kill switch, and it does mean local printers and
// network shares stop working while it is on.
//
// macOS gets nothing: wg-quick there drives pf, not iptables, and emitting
// rules it cannot run would abort the tunnel rather than protect it. Saying
// so is better than pretending.
//
// Windows gets nothing here either, and needs nothing: WireGuard for Windows
// turns on its own kill switch whenever AllowedIPs covers all of v4 and v6,
// which ours does.
func killSwitchLines() []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	// %i is wg-quick's own placeholder for the interface name; it is passed
	// through to the shell verbatim, not formatted here.
	const rule = "! -o %i -m mark ! --mark $(wg show %i fwmark) " +
		"-m addrtype ! --dst-type LOCAL -j REJECT"
	return []string{
		"PostUp = iptables -I OUTPUT " + rule,
		// Tolerated failure, on purpose. A host with no ip6tables binary
		// would otherwise fail PostUp and take the whole tunnel down, and
		// IPv6 is already fail-closed: AllowedIPs claims ::/0 while the
		// interface has no v6 address, so v6 has nowhere to go.
		"PostUp = ip6tables -I OUTPUT " + rule + " || true",
		// PreDown must never fail: `iptables -D` on a rule that is not there
		// returns non-zero, and wg-quick would then refuse to bring the
		// tunnel down — leaving the user with no way to get back online.
		"PreDown = iptables -D OUTPUT " + rule + " || true",
		"PreDown = ip6tables -D OUTPUT " + rule + " || true",
	}
}

// OptionsFor turns the persisted setting into build options. One place, so a
// code path that forgets it cannot silently ship a config without the kill
// switch the user asked for — which is exactly what rotate used to do.
func OptionsFor(killSwitch bool, mtu ...int) []Option {
	var opts []Option
	if killSwitch {
		opts = append(opts, WithKillSwitch())
	}
	if len(mtu) > 0 && mtu[0] > 0 {
		opts = append(opts, WithMTU(mtu[0]))
	}
	if ipv6Unavailable() {
		opts = append(opts, WithoutIPv6())
	}
	return opts
}

// KillSwitchSupported reports whether WithKillSwitch does anything here.
func KillSwitchSupported() bool { return runtime.GOOS == "linux" || runtime.GOOS == "windows" }

// BuildConfig serializes a wg-quick / WireGuard-for-Windows compatible config.
func BuildConfig(privKey, interfaceIP string, dns []string, peers []api.Peer, opts ...Option) string {
	return buildConfig(privKey, []string{interfaceIP}, dns, peers, opts...)
}

// BuildConfigDual is BuildConfig with an IPv6 address as well. An empty
// interfaceIP6 gives exactly the v4-only config BuildConfig would.
func BuildConfigDual(privKey, interfaceIP, interfaceIP6 string, dns []string,
	peers []api.Peer, opts ...Option) string {
	addrs := []string{interfaceIP}
	if interfaceIP6 != "" {
		addrs = append(addrs, interfaceIP6)
	}
	return buildConfig(privKey, addrs, dns, peers, opts...)
}

func buildConfig(privKey string, addrs []string, dns []string, peers []api.Peer,
	opts ...Option) string {
	var o buildOpts
	for _, fn := range opts {
		fn(&o)
	}
	if o.noIPv6 {
		addrs, dns = onlyIPv4(addrs), onlyIPv4(dns)
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", privKey)
	fmt.Fprintf(&b, "Address = %s\n", strings.Join(addrs, ", "))
	if len(dns) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	}
	if o.mtu > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", o.mtu)
	}
	relayMark := len(o.relayVia) > 0 && runtime.GOOS == "linux"
	if relayMark {
		fmt.Fprintf(&b, "FwMark = %d\n", RelayMark)
	}
	if o.killSwitch {
		for _, line := range killSwitchLines() {
			b.WriteString(line + "\n")
		}
	}
	b.WriteString("\n")
	for _, p := range peers {
		b.WriteString("[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		// Written only when the control plane sent one. A PSK is
		// all-or-nothing: WireGuard refuses the handshake when one side has
		// one and the other does not, so writing an empty line here, or
		// omitting a key the node was told to expect, produces a tunnel
		// that comes up and never handshakes.
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
		fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
		allowed := p.AllowedIPs
		if o.noIPv6 {
			allowed = onlyIPv4(allowed)
		}
		if len(o.relayVia) > 0 && !relayMark {
			var split []string
			for _, c := range allowed {
				if c == "0.0.0.0/0" {
					split = append(split, allExcept(o.relayVia)...)
				} else {
					split = append(split, c)
				}
			}
			allowed = split
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.PersistentKeepalive)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// configPath returns the canonical config file location for this platform.
//
// ZTV_WG_CONFIG_DIR overrides the directory. That exists for the test suite,
// which drives the real binary and must not write into the host's actual
// /etc/wireguard to do it — it had been doing exactly that, and a check that
// "no kill-switch rules are present" passed by reading a file that was not
// where the test thought it was. In normal use the override is unset and
// wg-quick's own lookup by interface name requires the standard location
// anyway.
func configPath() string {
	if dir := os.Getenv("ZTV_WG_CONFIG_DIR"); dir != "" {
		return filepath.Join(dir, ifname+".conf")
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join("/usr/local/etc/wireguard", ifname+".conf")
	case "windows":
		// %ProgramData%\0trust\0trust0.conf — readable by the WireGuard
		// Tunnel Service running as LocalSystem
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return filepath.Join(programData, "0trust", ifname+".conf")
	default:
		return filepath.Join("/etc/wireguard", ifname+".conf")
	}
}

// WriteConfig writes a wg-quick config atomically with mode 0600.
func WriteConfig(content string) (string, error) {
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return path, nil
}

// Apply makes the running tunnel match content, whatever state it is in.
//
// Up() alone does nothing when the interface already exists. So choosing
// another region while connected rewrote the file, reported success on the
// old node's handshake, and then lost the connection seconds later when that
// node was told the device had left.
func Apply(content string) (string, error) {
	if !IsUp() {
		path, err := WriteConfig(content)
		if err != nil {
			return path, err
		}
		return path, Up()
	}
	old, _ := os.ReadFile(configPath())
	if hotSwappable(runtime.GOOS, string(old), content) {
		path, err := WriteConfig(content)
		if err != nil {
			return path, err
		}
		return path, replacePeers(content)
	}
	// Down first, while the OLD file is still there: wg-quick runs the
	// PreDown lines it finds in it. Overwriting it first is how turning the
	// kill switch off left its block rule behind with nothing to remove it.
	if err := Down(); err != nil {
		return configPath(), err
	}
	path, err := WriteConfig(content)
	if err != nil {
		return path, err
	}
	return path, Up()
}

// hotSwappable reports whether only the peers differ, on a platform where
// peers can be changed under a running tunnel. macOS needs a route to the new
// endpoint and Windows reads its config once, so both restart instead.
func hotSwappable(goos, old, updated string) bool {
	head := func(s string) string {
		before, _, _ := strings.Cut(s, "[Peer]")
		return before
	}
	return goos == "linux" && old != "" && head(old) == head(updated)
}

// syncText reduces a wg-quick config to what wg(8) itself accepts. Address,
// DNS, MTU and the hooks are wg-quick's own, and `wg syncconf` rejects the
// whole file over any of them. The mark has to be restated, because leaving it
// out clears it, and then the tunnel's own packets are routed back into the
// tunnel. The port is deliberately a new one: an entry node that hands out the
// same number again would otherwise match the old flow and keep sending to the
// previous exit.
func syncText(content, fwmark string) string {
	var b strings.Builder
	for _, line := range strings.Split(content, "\n") {
		key, _, _ := strings.Cut(line, "=")
		switch strings.TrimSpace(key) {
		case "Address", "DNS", "MTU", "FwMark", "PostUp", "PreDown":
			continue
		}
		b.WriteString(line + "\n")
		if strings.TrimSpace(line) == "[Interface]" {
			b.WriteString("ListenPort = 0\n")
			if fwmark != "" && fwmark != "off" {
				b.WriteString("FwMark = " + fwmark + "\n")
			}
		}
	}
	return b.String()
}

// parseLatestHandshake reads `wg show <iface> latest-handshakes` output —
// one "<pubkey>\t<unix seconds>" line per peer — and returns the most recent
// non-zero timestamp. Peers that have never handshaked report 0.
func parseLatestHandshake(out string) time.Time {
	var newest int64
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		// Exactly two fields, not "at least two". `wg show <iface>
		// latest-handshakes` emits "<pubkey>\t<seconds>" and nothing else,
		// so anything wider is some other output that happens to end in a
		// number — "listening port: 51820" would otherwise be read as a
		// handshake in 1970 and reported as a working tunnel.
		if len(fields) != 2 {
			continue
		}
		ts, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || ts <= 0 {
			continue
		}
		if ts > newest {
			newest = ts
		}
	}
	if newest == 0 {
		return time.Time{}
	}
	return time.Unix(newest, 0)
}

// Live reports whether a node has answered recently enough for the tunnel to
// be carrying traffic. WireGuard renews every two minutes while it is used,
// and keepalives use it, and it abandons a session after three.
func Live() bool {
	hs, err := LatestHandshake()
	return err == nil && !hs.IsZero() && time.Since(hs) < 3*time.Minute
}

// WaitForHandshake polls until a peer handshakes or the deadline passes.
// After Apply changes the peers, only a new handshake can satisfy it.
// A zero time with a nil error means "no handshake yet", not a failure to
// look — the caller decides what to tell the user.
func WaitForHandshake(timeout time.Duration) (time.Time, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		hs, err := LatestHandshake()
		if err == nil && !hs.IsZero() {
			return hs, nil
		}
		if err != nil {
			lastErr = err
		}
		if time.Now().After(deadline) {
			return time.Time{}, lastErr
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// dnsServers reads the resolvers out of a config, literal addresses only.
func dnsServers(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		key, val, _ := strings.Cut(line, "=")
		if strings.TrimSpace(key) != "DNS" {
			continue
		}
		for _, v := range strings.Split(val, ",") {
			if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
				out = append(out, a.String())
			}
		}
	}
	return out
}
