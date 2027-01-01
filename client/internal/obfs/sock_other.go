//go:build !linux

package obfs

import (
	"net"
	"syscall"
)

const canReusePort = false

type control = func(network, address string, c syscall.RawConn) error

// Only Linux routes by mark. Elsewhere the tunnel leaves the node's address
// out of what it claims instead.
func markControl(int) control { return nil }

func reusePort(_, _ string, _ syscall.RawConn) error { return nil }

func tuneTCP(net.Conn) {}
