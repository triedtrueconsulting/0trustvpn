package wg

import (
	"os"
	"strings"
)

// hostHasNoIPv6 reports whether this machine cannot send IPv6 at all.
//
// wg-quick runs `ip -6 rule add` and `ip -6 route add ::/0` for a config that
// claims ::/0, and treats a failure as fatal. On a kernel booted with
// ipv6.disable=1, or with IPv6 switched off by sysctl, both fail, so the
// tunnel was torn down again and the customer could not connect at all.
//
// The answer has to be conservative, because dropping ::/0 on a machine that
// does have IPv6 is a leak. Any non-loopback IPv6 address anywhere means
// "has it", and so does anything this cannot read.
func hostHasNoIPv6() bool {
	return noIPv6At("/proc")
}

func noIPv6At(proc string) bool {
	if _, err := os.Stat(proc + "/net/dev"); err != nil {
		return false // no usable /proc: assume IPv6 exists
	}
	addrs, err := os.ReadFile(proc + "/net/if_inet6")
	if os.IsNotExist(err) {
		return true // no IPv6 in this kernel
	}
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(addrs), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[len(f)-1] != "lo" {
			return false
		}
	}
	// Nothing has an address right now. That is also true of a machine whose
	// network is still coming up, so require it to be switched off, both for
	// what exists and for interfaces created later.
	for _, scope := range []string{"all", "default"} {
		v, err := os.ReadFile(proc + "/sys/net/ipv6/conf/" + scope + "/disable_ipv6")
		if err != nil || strings.TrimSpace(string(v)) != "1" {
			return false
		}
	}
	return true
}
