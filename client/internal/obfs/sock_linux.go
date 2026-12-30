package obfs

import (
	"net"
	"syscall"
)

const (
	soReusePort     = 15
	tcpNotSentLowat = 25
	canReusePort    = true
)

type control = func(network, address string, c syscall.RawConn) error

func setInt(c syscall.RawConn, level, opt, v int) error {
	var serr error
	if err := c.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), level, opt, v) }); err != nil {
		return err
	}
	return serr
}

// markControl puts a routing mark on a socket before it sends anything.
func markControl(mark int) control {
	if mark == 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		return setInt(c, syscall.SOL_SOCKET, syscall.SO_MARK, mark)
	}
}

func reusePort(_, _ string, c syscall.RawConn) error {
	return setInt(c, syscall.SOL_SOCKET, soReusePort, 1)
}

// tuneTCP keeps the kernel from queueing seconds of traffic it has not sent
// yet, and asks for BBR, which does not mistake a lossy network for a full
// one. Both are improvements only: failure is ignored.
func tuneTCP(c net.Conn) {
	t, ok := unwrapTCP(c)
	if !ok {
		return
	}
	raw, err := t.SyscallConn()
	if err != nil {
		return
	}
	setInt(raw, syscall.IPPROTO_TCP, tcpNotSentLowat, 128<<10)
	raw.Control(func(fd uintptr) {
		syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, "bbr")
	})
}
