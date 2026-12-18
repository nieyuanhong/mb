//go:build !linux

package main

import (
	"fmt"
	"net"
)

func getOriginalDst(conn net.Conn) (string, int, error) {
	return "", 0, fmt.Errorf("SO_ORIGINAL_DST is only supported on Linux")
}
