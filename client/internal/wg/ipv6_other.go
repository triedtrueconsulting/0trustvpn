//go:build !linux

package wg

// Only wg-quick on Linux aborts when the kernel has no IPv6.
func hostHasNoIPv6() bool { return false }
