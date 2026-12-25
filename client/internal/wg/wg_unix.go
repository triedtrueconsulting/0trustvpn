//go:build !windows

// Unix (Linux + macOS) tunnel control via wg-quick(8) and wg(8).
package wg

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Up brings the tunnel up. Requires root.
func Up() error {
	if IsUp() {
		return nil
	}
	clearLeftovers()
	_, err := run("wg-quick", "up", quickName())
	return err
}

// quickName is what wg-quick is told to act on. Linux looks the name up in
// /etc/wireguard, which is where we write. On macOS the directory it searches
// depends on where Homebrew lives, so name the file outright.
func quickName() string {
	if runtime.GOOS == "darwin" {
		return configPath()
	}
	return ifname
}

// device is the interface name the kernel uses. macOS will not let anybody
// name an interface: the tunnel is some utunN, and wg-quick records which in
// a file. Asking `wg` about "0trust0" there finds nothing, so a tunnel that
// was up looked down and `disconnect` left it running.
func device() string {
	if runtime.GOOS != "darwin" {
		return ifname
	}
	return deviceFrom("/var/run/wireguard/" + ifname + ".name")
}

func deviceFrom(nameFile string) string {
	b, err := os.ReadFile(nameFile)
	if name := strings.TrimSpace(string(b)); err == nil && name != "" {
		return name
	}
	return ifname
}

// replacePeers swaps the peers of the running interface in place, keeping its
// addresses, routes and firewall rules, so nothing leaves outside the tunnel
// while it happens. Linux only: see hotSwappable.
func replacePeers(content string) error {
	mark, err := run("wg", "show", device(), "fwmark")
	if err != nil {
		return err
	}
	text := syncText(content, strings.TrimSpace(mark))
	// Clear the peers, then add the new ones. Rotating the entry node keeps
	// the same exit key, and WireGuard would keep that peer's old handshake,
	// so "a node answered" would be true before the new route carried a byte.
	bare, _, _ := strings.Cut(text, "[Peer]")
	if err := syncconf(bare); err != nil {
		return err
	}
	return syncconf(text)
}

func syncconf(text string) error {
	f, err := os.CreateTemp("", "0trust-sync-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	_, err = run("wg", "syncconf", device(), f.Name())
	return err
}

// Down tears the tunnel down, including what a tunnel that died on its own
// left behind. Idempotent.
func Down() error {
	if !IsUp() {
		clearLeftovers()
		return nil
	}
	_, err := run("wg-quick", "down", quickName())
	return err
}

// IsUp reports whether the tunnel interface currently exists.
func IsUp() bool {
	out, err := exec.Command("wg", "show", "interfaces").Output()
	if err != nil {
		return false
	}
	dev := device()
	for _, name := range strings.Fields(string(out)) {
		if name == dev {
			return true
		}
	}
	return false
}

// Show returns the raw `wg show` output for the interface.
func Show() (string, error) {
	return run("wg", "show", device())
}

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), stderr.String())
	}
	return stdout.String(), nil
}

// LatestHandshake returns the most recent successful handshake across all
// peers, or the zero time if none has happened yet.
//
// `wg-quick up` configures an interface; it does not talk to anybody. So it
// succeeds whether or not the node is reachable, and a client that reports
// success on its exit code tells the user they are protected when the tunnel
// may be carrying nothing. With AllowedIPs capturing the default route, the
// visible symptom is "my internet is broken", which is the worst way to find
// out. A handshake is the only proof the tunnel actually works.
func LatestHandshake() (time.Time, error) {
	out, err := run("wg", "show", device(), "latest-handshakes")
	if err != nil {
		return time.Time{}, err
	}
	return parseLatestHandshake(out), nil
}
