//go:build !linux

package obfs

import "net"

// Only Linux routes by mark. Elsewhere the tunnel leaves the node's address
// out of what it claims instead.
func setMark(*net.UDPConn, int) error { return nil }
