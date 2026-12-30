// Package transport decides how a tunnel's packets reach the node, and owns
// the relay process when they go the obfuscated way.
//
// It exists as its own package because there are three callers — `0trust
// connect`, `0trust rotate` and the GUI's connect handler — and every one of
// them has to make the same decision. Leaving the logic in the CLI and
// letting the window reimplement it is precisely how rotate came to write
// configs without the kill switch the customer had asked for: a second copy
// of a decision is a second chance to forget half of it.
package transport

import (
	"fmt"
	"net/netip"
	"runtime"

	"github.com/0trust/cli/internal/api"
	"github.com/0trust/cli/internal/config"
	"github.com/0trust/cli/internal/obfs"
	"github.com/0trust/cli/internal/wg"
)

// Result is what Apply decided.
type Result struct {
	// MTU to write into the WireGuard config. Never zero unless the control
	// plane sent nothing, in which case the caller leaves it to wg-quick.
	MTU int
	// Active is whether the tunnel is REALLY going through a relay. It is
	// false whenever the customer asked and could not have it, which is a
	// normal outcome and must be reported as such.
	Active bool
	// Server is the node address the relay talks to, when Active.
	Server netip.Addr
	// Notes are lines to show the user. They exist because every "we could
	// not do what you asked" path here has to be visible: silently
	// connecting directly when someone turned on DPI protection would leave
	// them believing their traffic is unrecognizable when it is not.
	Notes []string
}

// Apply stops any relay left from a previous connection, starts a new one if
// the customer wants obfuscation and this node offers it, and rewrites the
// peer endpoints to point at it.
//
// It always stops the old relay first, even when obfuscation is off. A relay
// from a previous connect is aimed at whichever node that connect chose,
// which after a rotate or a region change is not this one — leaving it
// running holds a loopback port and sends the new tunnel's packets to the
// old node.
//
// The caller must Save() the state afterwards.
func Apply(st *config.State, resp *api.RegisterResp) Result {
	Stop(st)
	st.KeepPSK(resp.PSK, resp.PostQuantum)

	res := Result{MTU: resp.MTU}
	if !st.Obfuscate {
		return res
	}
	if resp.Obfuscation == nil {
		res.Notes = append(res.Notes,
			"stealth is on, but this node does not run a relay",
			"connecting directly — the tunnel is encrypted as always, but on",
			"the wire it is recognizably WireGuard")
		return res
	}

	ob := resp.Obfuscation
	direct := func(why string) Result {
		res.Notes = append(res.Notes, why+" — connecting directly, which is recognizable as WireGuard")
		return res
	}
	if runtime.GOOS == "windows" && st.KillSwitch {
		// WireGuard for Windows only blocks other traffic when the tunnel
		// claims every address, and a relayed tunnel cannot. Somebody who
		// turned the kill switch on chose it; stealth is a default.
		return direct("the kill switch is on, and on Windows it does not work together with stealth")
	}
	if ob.Kind != "relay2" {
		return direct(fmt.Sprintf("this app does not know the node's transport (%q); update it", ob.Kind))
	}
	tgt, err := netip.ParseAddrPort(ob.Target)
	if err != nil {
		return direct(fmt.Sprintf("the node published an unusable relay target (%q)", ob.Target))
	}
	server, err := netip.ParseAddrPort(ob.Addr)
	if err != nil || !server.Addr().Is4() {
		return direct(fmt.Sprintf("the node published an unusable relay address (%q)", ob.Addr))
	}
	port, err := obfs.FreeLoopbackPort()
	if err != nil {
		return direct(fmt.Sprintf("no free loopback port for the relay (%v)", err))
	}
	pid, err := obfs.Spawn(port, obfs.Hop{Endpoint: ob.Endpoint, Port: tgt.Port()})
	if err != nil {
		return direct(fmt.Sprintf("could not start the relay (%v)", err))
	}

	local := fmt.Sprintf("127.0.0.1:%d", port)
	// WireGuard now talks to the relay. The node's real endpoint is what the
	// relay dials; the tunnel never sees it.
	for i := range resp.Peers {
		resp.Peers[i].Endpoint = local
	}
	st.RelayActive, st.RelayPID = true, pid
	st.RelayLocal, st.RelayServer = local, ob.Addr
	if ob.Pin != "" {
		st.KeepRelay(ob.Endpoint)
	}

	res.Active = true
	res.Server = server.Addr()
	res.MTU = ob.MTU
	if res.MTU <= 0 {
		res.MTU = resp.MTU
	}
	res.Notes = append(res.Notes,
		"stealth ON — a filter cannot tell that this is WireGuard",
		"it does not hide that you are talking to "+server.Addr().String()+", or how much")
	if runtime.GOOS == "windows" {
		res.Notes = append(res.Notes,
			"while this is on, Windows does not block traffic if the tunnel drops.",
			"To have that instead: 0trust connect --kill-switch")
	}
	return res
}

// Config renders the WireGuard config for a connection Apply has decided on.
//
// Here for the same reason Apply is: connect, rotate and both GUI handlers
// write this file, and each had forgotten something different — the window
// ignored a pinned MTU, and its rotate dropped the relay as well.
func Config(st *config.State, resp *api.RegisterResp, tr Result) string {
	opts := wg.OptionsFor(st.KillSwitch, EffectiveMTU(tr.MTU, st.MTUOverride))
	if tr.Active {
		opts = append(opts, wg.WithRelay(tr.Server))
	}
	return wg.BuildConfigDual(st.PrivateKey, resp.InterfaceIP, resp.InterfaceIP6,
		resp.DNS, resp.Peers, opts...)
}

// EffectiveMTU picks the MTU the interface gets.
//
// The control plane publishes one per transport and a client must not invent
// its own (bug class #11, and getting it wrong is invisible until full-size
// packets vanish). The override exists for the one case the control plane
// cannot know about: the customer's current network cannot carry that size.
func EffectiveMTU(published, override int) int {
	if override > 0 {
		return override
	}
	return published
}

// Stop ends the recorded relay and clears the state that named it. Safe when
// there is nothing running. The caller must Save().
func Stop(st *config.State) {
	if st.RelayPID > 0 {
		_ = obfs.Stop(st.RelayPID)
	}
	st.RelayActive, st.RelayPID = false, 0
	st.RelayLocal, st.RelayServer = "", ""
}

// Running reports whether the recorded relay process is still alive.
func Running(st *config.State) bool {
	return st.RelayActive && obfs.Running(st.RelayPID)
}

// Path is how the packets are travelling right now: "udp", "https", or ""
// while the relay is still looking for a way through.
func Path(st *config.State) string {
	if !Running(st) {
		return ""
	}
	return obfs.QueryPath(st.RelayLocal)
}

// Describe is the one-line transport summary every surface shows.
//
// It asks the live process, never the setting. "The customer asked for
// stealth" and "the traffic is disguised" are different facts, and showing
// the first where the second belongs is the one mistake this feature must not
// make.
func Describe(st *config.State) string {
	switch {
	case Running(st):
		switch Path(st) {
		case "udp":
			return "stealth, over sealed UDP (" + st.RelayServer + ")"
		case "https":
			return "stealth, over HTTPS because UDP does not get through here (" + st.RelayServer + ")"
		}
		return "stealth, but no way through to " + st.RelayServer + " yet"
	case st.RelayActive:
		return "stealth was ON but the relay is not running — " +
			"the tunnel cannot be carrying traffic"
	case st.Obfuscate:
		return "direct (stealth is on, but this node offers no relay)"
	default:
		return "direct"
	}
}

// Short is Describe in a few words, for a status field with no room.
func Short(st *config.State) string {
	switch {
	case Running(st):
		switch Path(st) {
		case "udp":
			return "stealth"
		case "https":
			return "stealth over HTTPS"
		}
		return "stealth, searching"
	case st.RelayActive:
		return "relay stopped"
	case st.Obfuscate:
		return "direct (no relay on this node)"
	default:
		return "direct"
	}
}
