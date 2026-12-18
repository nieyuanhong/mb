package main

import (
	"crypto/tls"
	"net"
	"testing"
)

func TestExtractTLSSNI(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: "api.trycloudflare.com", InsecureSkipVerify: true})
		_ = tc.Handshake()
	}()

	buf := make([]byte, 4096)
	n, err := c2.Read(buf)
	if err != nil {
		t.Fatalf("read clienthello: %v", err)
	}
	got := extractTLSSNI(buf[:n])
	if got != "api.trycloudflare.com" {
		t.Fatalf("expected api.trycloudflare.com, got %q", got)
	}
	if extractTLSSNI([]byte("GET / HTTP/1.1\r\n\r\n")) != "" {
		t.Fatalf("expected empty SNI for plaintext HTTP")
	}
}
