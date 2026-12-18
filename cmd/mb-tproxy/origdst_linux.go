//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

const (
	solIP         = 0  // SOL_IP
	soOriginalDst = 80 // SO_ORIGINAL_DST
)

func getOriginalDst(conn net.Conn) (string, int, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return "", 0, fmt.Errorf("not a TCPConn")
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return "", 0, err
	}
	var sa [16]byte
	saLen := uint32(len(sa))
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			solIP,
			soOriginalDst,
			uintptr(unsafe.Pointer(&sa[0])),
			uintptr(unsafe.Pointer(&saLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	}); err != nil {
		return "", 0, err
	}
	if sockErr != nil {
		return "", 0, sockErr
	}
	family := binary.LittleEndian.Uint16(sa[0:2])
	if family != syscall.AF_INET {
		return "", 0, fmt.Errorf("unsupported address family %d", family)
	}
	port := int(binary.BigEndian.Uint16(sa[2:4]))
	ip := net.IPv4(sa[4], sa[5], sa[6], sa[7]).String()
	return ip, port, nil
}
