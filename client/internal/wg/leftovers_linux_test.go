package wg

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestKillSwitchDeletesOnlyOurRule(t *testing.T) {
	rules := `-P OUTPUT ACCEPT
-A OUTPUT ! -o wg9 -m mark ! --mark 0xca6c -j REJECT --reject-with icmp-port-unreachable
-A OUTPUT ! -o 0trust0 -m mark ! --mark 0xcaa8 -m addrtype ! --dst-type LOCAL -j REJECT --reject-with icmp-port-unreachable
-A OUTPUT -o eth0 -j ACCEPT`
	got := killSwitchDeletes(rules)
	if len(got) != 1 || got[0][0] != "-D" || got[0][4] != "0trust0" {
		t.Fatalf("got %v", got)
	}
}

func TestWgQuickRulesLeavesOtherTunnelsAlone(t *testing.T) {
	rules := `0:	from all lookup local
32762:	from all lookup main suppress_prefixlength 0
32763:	not from all fwmark 0xca6c lookup 51820
32765:	not from all fwmark 0xcaa8 lookup 51880
32766:	from all lookup main`
	stale, others := wgQuickRules(rules, func(table string) bool { return table == "51880" })
	if !reflect.DeepEqual(stale, []string{"51880"}) || !others {
		t.Fatalf("stale %v, others %v", stale, others)
	}
}

func TestNoIPv6At(t *testing.T) {
	write := func(root, name, body string) {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const lo = "00000000000000000000000000000001 01 80 10 80       lo\n"
	const eth = "fe800000000000000000000000000001 02 40 20 80     eth0\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"unreadable /proc", nil, false},
		{"no IPv6 in the kernel", map[string]string{"net/dev": ""}, true},
		{"an address on a real interface", map[string]string{"net/dev": "", "net/if_inet6": lo + eth}, false},
		{"network still coming up", map[string]string{"net/dev": "", "net/if_inet6": lo,
			"sys/net/ipv6/conf/all/disable_ipv6": "0", "sys/net/ipv6/conf/default/disable_ipv6": "0"}, false},
		{"switched off", map[string]string{"net/dev": "", "net/if_inet6": "",
			"sys/net/ipv6/conf/all/disable_ipv6": "1\n", "sys/net/ipv6/conf/default/disable_ipv6": "1\n"}, true},
	} {
		root := t.TempDir()
		for name, body := range c.files {
			write(root, name, body)
		}
		if got := noIPv6At(root); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
