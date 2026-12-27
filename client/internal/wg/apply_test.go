package wg

import (
	"net/netip"
	"runtime"
	"strings"
	"testing"
)

func TestAllExceptCoversEverythingButOneAddress(t *testing.T) {
	// Addresses with zeros and ones in different places: flipping a bit and
	// setting it are the same thing only for zero.
	for _, s := range []string{"0.0.0.0", "203.0.113.11", "255.255.255.255", "128.0.0.1"} {
		addr := netip.MustParseAddr(s)
		var total uint64
		var all []netip.Prefix
		for _, c := range allExcept(addr) {
			p := netip.MustParsePrefix(c)
			if p.Contains(addr) {
				t.Errorf("%s: %s contains it", s, p)
			}
			for _, q := range all {
				if p.Overlaps(q) {
					t.Errorf("%s: %s overlaps %s", s, p, q)
				}
			}
			all = append(all, p)
			total += 1 << (32 - p.Bits())
		}
		if total != 1<<32-1 {
			t.Errorf("%s: %d addresses covered, want all but one", s, total)
		}
	}
}

func TestRelayedTunnelDoesNotCaptureItsOwnRelay(t *testing.T) {
	node := netip.MustParseAddr("203.0.113.11")
	cfg := BuildConfig("P", "10.64.0.5/32", nil, samplePeers(), WithRelay(node))
	if runtime.GOOS == "linux" {
		if !strings.Contains(cfg, "FwMark = 51880") || !strings.Contains(cfg, "0.0.0.0/0") {
			t.Errorf("Linux should share a mark and claim everything:\n%s", cfg)
		}
		return
	}
	if strings.Contains(cfg, "0.0.0.0/0") {
		t.Errorf("the node's own address must be left out:\n%s", cfg)
	}
}

func TestWithoutIPv6(t *testing.T) {
	cfg := BuildConfigDual("P", "10.64.0.5/32", "fd0e:5f7a:c21b::a40:5/128",
		[]string{"10.64.0.1", "fd0e:5f7a:c21b::a40:1"}, samplePeers(), WithoutIPv6())
	for _, line := range strings.Split(cfg, "\n") {
		if strings.HasPrefix(line, "A") || strings.HasPrefix(line, "DNS") {
			if strings.Contains(line, ":") {
				t.Errorf("IPv6 left in %q", line)
			}
		}
	}
}

func TestSyncTextIsWhatWgAccepts(t *testing.T) {
	cfg := BuildConfig("P", "10.64.0.5/32", []string{"10.64.0.1"}, samplePeers(),
		WithMTU(1360), WithKillSwitch())
	got := syncText(cfg, "0xca6c")
	for _, bad := range []string{"Address", "DNS", "MTU", "PostUp", "PreDown"} {
		if strings.Contains(got, bad) {
			t.Errorf("wg syncconf rejects the file over %s:\n%s", bad, got)
		}
	}
	for _, want := range []string{"PrivateKey = P", "FwMark = 0xca6c", "[Peer]", "AllowedIPs"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(syncText(cfg, "off"), "FwMark") {
		t.Error(`"off" is not a mark`)
	}
}

func TestHotSwappable(t *testing.T) {
	a := BuildConfig("P", "10.64.0.5/32", nil, samplePeers())
	peers := samplePeers()
	peers[0].Endpoint = "198.51.100.1:51820"
	b := BuildConfig("P", "10.64.0.5/32", nil, peers)
	if !hotSwappable("linux", a, b) {
		t.Error("only the peer changed")
	}
	if hotSwappable("darwin", a, b) || hotSwappable("windows", a, b) {
		t.Error("only Linux can do it")
	}
	if hotSwappable("linux", a, BuildConfig("P", "10.64.0.5/32", nil, peers, WithMTU(1360))) {
		t.Error("an interface change needs a restart")
	}
	if hotSwappable("linux", "", b) {
		t.Error("with no old file nothing is known about the interface")
	}
}
