//go:build !linux

package wg

// macOS and Windows keep no routing or firewall state of ours once the
// interface is gone.
func clearLeftovers() bool { return false }
