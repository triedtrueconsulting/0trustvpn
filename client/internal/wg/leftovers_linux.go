//go:build linux

package wg

import (
	"os/exec"
	"strings"
)

// clearLeftovers undoes what wg-quick set up for an interface that no longer
// exists. `wg-quick down` refuses to run without the interface, so a tunnel
// that vanished (a crashed userspace WireGuard, `ip link del`) left the kill
// switch rejecting everything and `0trust disconnect` answering "not
// connected" to a customer with no way back online. Call it only when the
// interface is gone. Reports whether there was anything to clear.
func clearLeftovers() bool {
	found := false
	for _, t := range []string{"iptables", "ip6tables"} {
		out, _ := exec.Command(t, "-S", "OUTPUT").Output()
		for _, args := range killSwitchDeletes(string(out)) {
			found = exec.Command(t, args...).Run() == nil || found
		}
	}
	for _, fam := range []string{"-4", "-6"} {
		out, _ := exec.Command("ip", fam, "rule", "show").Output()
		stale, others := wgQuickRules(string(out), func(table string) bool {
			routes, err := exec.Command("ip", fam, "route", "show", "table", table).Output()
			return err != nil || strings.TrimSpace(string(routes)) == ""
		})
		for _, table := range stale {
			found = exec.Command("ip", fam, "rule", "del", "table", table).Run() == nil || found
		}
		// This one is shared by every wg-quick tunnel on the machine.
		if len(stale) > 0 && !others {
			_ = exec.Command("ip", fam, "rule", "del", "table", "main", "suppress_prefixlength", "0").Run()
		}
	}
	for _, fam := range []string{"ip", "ip6"} {
		_ = exec.Command("nft", "delete", "table", fam, "wg-quick-"+ifname).Run()
	}
	if found {
		for _, name := range []string{ifname, "tun." + ifname} {
			_ = exec.Command("resolvconf", "-f", "-d", name).Run()
		}
	}
	return found
}

// killSwitchDeletes turns the kill-switch rules in `iptables -S OUTPUT` into
// the arguments that delete them. The rule names our interface, which is what
// makes it ours.
func killSwitchDeletes(rules string) [][]string {
	var out [][]string
	for _, line := range strings.Split(rules, "\n") {
		f := strings.Fields(line)
		if len(f) > 2 && f[0] == "-A" && strings.Contains(line, "! -o "+ifname+" ") && strings.Contains(line, "-j REJECT") {
			f[0] = "-D"
			out = append(out, f)
		}
	}
	return out
}

// wgQuickRules picks out the policy rules wg-quick adds ("not from all fwmark
// 0xca6c lookup 51820"). One whose table is empty belonged to an interface
// that is gone; one with routes in it is somebody's working tunnel.
func wgQuickRules(rules string, empty func(table string) bool) (stale []string, others bool) {
	for _, line := range strings.Split(rules, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || f[1] != "not" || f[4] != "fwmark" || f[6] != "lookup" {
			continue
		}
		if table := f[len(f)-1]; empty(table) {
			stale = append(stale, table)
		} else {
			others = true
		}
	}
	return stale, others
}
