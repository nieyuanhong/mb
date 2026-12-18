package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:12345", "Local transparent redirect listener address")
	proxyAddr := flag.String("proxy", "172.18.0.1:7890", "Upstream HTTP CONNECT proxy address (host:port)")
	dialTimeout := flag.Duration("timeout", 15*time.Second, "Upstream proxy dial/handshake timeout")
	flag.Parse()

	ln, err := net.Listen("tcp4", *listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", *listenAddr, err)
	}
	log.Printf("mb-tproxy listening on %s -> HTTP CONNECT %s", *listenAddr, *proxyAddr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept error: %v", err)
			continue
		}
		go handleConn(conn, *proxyAddr, *dialTimeout)
	}
}

func handleConn(clientConn net.Conn, proxyAddr string, timeout time.Duration) {
	defer clientConn.Close()

	origIP, origPort, err := getOriginalDst(clientConn)
	if err != nil {
		log.Printf("SO_ORIGINAL_DST failed from %s: %v", clientConn.RemoteAddr(), err)
		return
	}

	// Peek initial bytes to extract TLS SNI so upstream proxy routes by hostname (avoiding DNS issues / matching domain rules)
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	peekBuf := make([]byte, 4096)
	n, readErr := clientConn.Read(peekBuf)
	_ = clientConn.SetReadDeadline(time.Time{})

	var initial []byte
	if n > 0 {
		initial = peekBuf[:n]
	} else if readErr != nil {
		if ne, ok := readErr.(net.Error); !ok || !ne.Timeout() {
			return
		}
	}

	targetHost := origIP
	if sni := extractTLSSNI(initial); sni != "" {
		targetHost = sni
	}
	target := net.JoinHostPort(targetHost, strconv.Itoa(origPort))

	upConn, err := dialHTTPConnect(proxyAddr, target, timeout)
	if err != nil {
		log.Printf("CONNECT %s via %s failed: %v", target, proxyAddr, err)
		return
	}
	defer upConn.Close()

	log.Printf("proxied %s (orig %s:%d) via %s", target, origIP, origPort, proxyAddr)

	if len(initial) > 0 {
		if _, err := upConn.Write(initial); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func dialHTTPConnect(proxyAddr, target string, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", target, target)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy HTTP %s", strings.TrimSpace(resp.Status))
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, br: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}
