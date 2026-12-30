package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/0trust/cli/internal/obfs"
	"github.com/0trust/cli/internal/wg"
)

// cmdRelay runs the client half of the stealth transport in the foreground.
// `0trust connect` spawns it; it is not a command anyone should type.
func cmdRelay(args []string) error {
	if len(args) != 2 || args[0] != "--listen" {
		return fmt.Errorf("relay: --listen is required")
	}
	lp, err := netip.ParseAddrPort(args[1])
	if err != nil {
		return fmt.Errorf("relay: --listen %q: %w", args[1], err)
	}
	var hop obfs.Hop
	if err := json.Unmarshal([]byte(os.Getenv(obfs.RelayEnv)), &hop); err != nil {
		return fmt.Errorf("relay: %s: %w", obfs.RelayEnv, err)
	}
	r, err := obfs.NewRelay(hop.Endpoint, hop.Port)
	if err != nil {
		return err
	}
	r.LocalPort = int(lp.Port())
	r.Mark = wg.RelayMark
	if err := r.Start(); err != nil {
		return err
	}
	defer r.Close()

	// Wait to be stopped. `0trust disconnect` sends SIGTERM; anything else
	// that ends this process ends the tunnel's transport, which the tunnel
	// itself will notice as a dead handshake.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	return nil
}
