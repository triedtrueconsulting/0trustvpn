//go:build windows

// Windows tunnel control via the official WireGuard for Windows tunnel service.
//
// We use the "installtunnelservice" / "uninstalltunnelservice" CLI documented at
// https://git.zx2c4.com/wireguard-windows/about/ to register a Windows service
// that runs the tunnel. This is the same mechanism the official WireGuard UI
// uses internally, so we get the kernel-mode WireGuard NT driver
// (`wireguard.sys`) and all of its performance and stability properties.
//
// Prerequisite for end users: WireGuard for Windows must be installed
// (https://www.wireguard.com/install/). Our MSI installer prompts for this
// during setup and bundles a download link.
package wg

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// wireguardExe locates the official wireguard.exe by checking the standard
// install paths first, then PATH. Returns an empty string if not found
// (caller should surface "install WireGuard first").
func wireguardExe() string {
	for _, candidate := range []string{
		`C:\Program Files\WireGuard\wireguard.exe`,
		`C:\Program Files (x86)\WireGuard\wireguard.exe`,
	} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	if path, err := exec.LookPath("wireguard.exe"); err == nil {
		return path
	}
	return ""
}

// ensureWireguardExe returns the wireguard.exe path or a user-friendly error.
func ensureWireguardExe() (string, error) {
	p := wireguardExe()
	if p == "" {
		return "", fmt.Errorf(`WireGuard for Windows is not installed.

The 0trust client uses the official WireGuard tunnel service for the actual
VPN data plane. Install it from https://www.wireguard.com/install/ and try
again. (The 0trust installer should normally do this for you.)`)
	}
	return p, nil
}

// Up brings the tunnel up by installing the tunnel service for our config.
// The service is named WireGuardTunnel$<ifname> and runs as LocalSystem.
// It survives the user logging out.
func Up() error {
	if IsUp() {
		return nil
	}
	exe, err := ensureWireguardExe()
	if err != nil {
		return err
	}
	cfg := configPath()
	if _, err := os.Stat(cfg); err != nil {
		return fmt.Errorf("config %s not found — run `0trust connect` first", cfg)
	}
	// Before the tunnel, so that no lookup slips out while it comes up.
	if err := claimDNS(cfg); err != nil {
		return err
	}
	if _, err = run(exe, "/installtunnelservice", cfg); err != nil {
		return errors.Join(err, releaseDNS())
	}
	return nil
}

// claimDNS sends every name lookup to the tunnel's resolver.
//
// Setting the resolver on the tunnel's interface is not enough on Windows,
// which asks the resolvers of its other interfaces as well and takes the first
// answer. WireGuard's service prevents that only when the tunnel claims every
// address, and a tunnel with stealth leaves out the node's own. So the local
// network could see each name a customer looked up. A policy rule for "." is
// how Windows is told that one resolver is for everything. With the tunnel
// down but not disconnected, lookups then fail instead of leaking.
func claimDNS(cfg string) error {
	raw, err := os.ReadFile(cfg)
	if err != nil {
		return err
	}
	if strings.Contains(string(raw), "0.0.0.0/0") {
		return nil // the service does it
	}
	servers := dnsServers(string(raw))
	if len(servers) == 0 {
		return nil
	}
	_, err = powershell(dropDNSRule + `Add-DnsClientNrptRule -Namespace '.' -Comment '0trust' -NameServers ` +
		"'" + strings.Join(servers, "','") + "'; Clear-DnsClientCache")
	if err != nil {
		return fmt.Errorf("could not send name lookups through the tunnel: %w", err)
	}
	return nil
}

// releaseDNS takes the rule away again. Without that the machine would have
// no names at all once the tunnel is gone.
func releaseDNS() error {
	if _, err := powershell(dropDNSRule + "Clear-DnsClientCache"); err != nil {
		return fmt.Errorf("could not give name lookups back to Windows: %w", err)
	}
	return nil
}

const dropDNSRule = `$ErrorActionPreference='Stop'; Get-DnsClientNrptRule | ` +
	`Where-Object Comment -eq '0trust' | Remove-DnsClientNrptRule -Force; `

func powershell(script string) (string, error) {
	return run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
}

// replacePeers is never reached on Windows: hotSwappable says no, because the
// tunnel service reads its config once, at start.
func replacePeers(string) error {
	return fmt.Errorf("not supported on Windows")
}

// Down uninstalls the tunnel service.
func Down() error {
	if !IsUp() {
		return releaseDNS() // left behind by a tunnel that died on its own
	}
	exe, err := ensureWireguardExe()
	if err != nil {
		return err
	}
	if _, err = run(exe, "/uninstalltunnelservice", ifname); err != nil {
		return err
	}
	// The service goes away a moment after the command returns, and Up()
	// straight after it would see the old one still there and do nothing.
	for i := 0; i < 40 && serviceExists(); i++ {
		time.Sleep(250 * time.Millisecond)
	}
	return releaseDNS()
}

func serviceExists() bool {
	return exec.Command("sc.exe", "query", "WireGuardTunnel$"+ifname).Run() == nil
}

// IsUp checks whether the Windows service WireGuardTunnel$<ifname> exists
// and is currently running.
func IsUp() bool {
	// sc.exe is in System32, always available
	cmd := exec.Command("sc.exe", "query", "WireGuardTunnel$"+ifname)
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "RUNNING")
}

// Show returns a status summary. WireGuard for Windows doesn't have a `wg show`
// equivalent, so we return service state + the config file location.
func Show() (string, error) {
	state := "STOPPED"
	if IsUp() {
		state = "RUNNING"
	}
	return fmt.Sprintf("Service: WireGuardTunnel$%s  State: %s\nConfig: %s\n",
		ifname, state, configPath()), nil
}

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %s", name, strings.Join(args, " "),
			strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// wgExe locates wg.exe, which WireGuard for Windows installs beside
// wireguard.exe. Unlike wireguard.exe it does speak `wg show`, so the
// handshake check works the same way it does on Unix.
func wgExe() string {
	for _, candidate := range []string{
		`C:\Program Files\WireGuard\wg.exe`,
		`C:\Program Files (x86)\WireGuard\wg.exe`,
	} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	if path, err := exec.LookPath("wg.exe"); err == nil {
		return path
	}
	return ""
}

// LatestHandshake returns the most recent successful handshake across all
// peers, or the zero time if none has happened yet. See the Unix build for
// why "the service started" is not the same question.
func LatestHandshake() (time.Time, error) {
	exe := wgExe()
	if exe == "" {
		return time.Time{}, fmt.Errorf("wg.exe not found beside the WireGuard install")
	}
	out, err := run(exe, "show", ifname, "latest-handshakes")
	if err != nil {
		return time.Time{}, err
	}
	return parseLatestHandshake(out), nil
}
