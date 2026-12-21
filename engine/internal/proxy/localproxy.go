package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vortuvpn/engine/internal/shield"
)

const (
	relayBufSize     = 65536           // 64 KB pooled slabs for high-speed bidirectional relay
	relayIdleTimeout = 5 * time.Minute // Close idle zombie relays cleanly
	loopbackSockBuf  = 256 << 10       // 256 KB per loopback socket (prevents 8MB/conn explosion)
)

// LocalProxy runs a single-port high-speed SOCKS5 + HTTP CONNECT proxy on loopback.
type LocalProxy struct {
	addr       string
	listener   net.Listener
	bufPool    sync.Pool
	activeConn atomic.Int64
	rxBytes    atomic.Uint64
	txBytes    atomic.Uint64
	closed     atomic.Bool
	allowLan   atomic.Bool
	shield     *shield.Blocklist
}

type ProxyStats struct {
	Addr        string `json:"addr"`
	Port        int    `json:"port"`
	ActiveConns int64  `json:"active_conns"`
	RxBytes     uint64 `json:"rx_bytes"`
	TxBytes     uint64 `json:"tx_bytes"`
}

func StartLocalProxy(addr string, bl *shield.Blocklist) (*LocalProxy, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	p := &LocalProxy{
		addr:     ln.Addr().String(),
		listener: ln,
		shield:   bl,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, relayBufSize)
				return &b
			},
		},
	}
	p.allowLan.Store(true)
	go p.acceptLoop()
	log.Printf("High-speed SOCKS5/HTTP local proxy listening on %s", p.addr)
	return p, nil
}

func (p *LocalProxy) SetAllowLAN(allow bool) {
	p.allowLan.Store(allow)
}

func (p *LocalProxy) Stats() ProxyStats {
	port := 0
	if _, portStr, err := net.SplitHostPort(p.addr); err == nil {
		port, _ = strconv.Atoi(portStr)
	}
	return ProxyStats{
		Addr:        p.addr,
		Port:        port,
		ActiveConns: p.activeConn.Load(),
		RxBytes:     p.rxBytes.Load(),
		TxBytes:     p.txBytes.Load(),
	}
}

func (p *LocalProxy) Close() error {
	p.closed.Store(true)
	if p.listener != nil {
		return p.listener.Close()
	}
	return nil
}

func (p *LocalProxy) acceptLoop() {
	for {
		c, err := p.listener.Accept()
		if err != nil {
			if p.closed.Load() {
				return
			}
			continue
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetReadBuffer(loopbackSockBuf)
			_ = tc.SetWriteBuffer(loopbackSockBuf)
		}
		go p.handleConn(c)
	}
}

func (p *LocalProxy) handleConn(client net.Conn) {
	p.activeConn.Add(1)
	defer func() {
		p.activeConn.Add(-1)
		_ = client.Close()
	}()

	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(client, 8192)
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	if first[0] == 0x05 {
		p.handleSocks5(client, br)
		return
	}
	p.handleHTTP(client, br)
}

func (p *LocalProxy) handleSocks5(client net.Conn, br *bufio.Reader) {
	// Greeting: VER(1) NMETHODS(1) METHODS(n)
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, int(nMethods))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Reply: no authentication required (0x05, 0x00)
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER(1) CMD(1) RSV(1) ATYP(1)
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] != 0x01 { // Only CONNECT (0x01)
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		var ip4 [4]byte
		if _, err := io.ReadFull(br, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03: // Domain name
		dlen, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, int(dlen))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		var ip6 [16]byte
		if _, err := io.ReadFull(br, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	resolvedTarget, blocked := p.resolveAndCheckTarget(host, target)
	if blocked {
		_, _ = client.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	upstream, err := dialUpstream(resolvedTarget)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	// Success reply
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	p.relay(&bufferedConn{Conn: client, r: br}, upstream)
}

func dialUpstream(target string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   6 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	// Prefer IPv4 first so dual-stack CDN hosts do not stall waiting on blackholed IPv6 inside IPv4-only tunnels.
	conn, err := dialer.Dial("tcp4", target)
	if err != nil {
		if conn6, err6 := dialer.Dial("tcp6", target); err6 == nil {
			conn = conn6
			err = nil
		}
	}
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

func (p *LocalProxy) handleHTTP(client net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	target := req.Host
	if req.Method == http.MethodConnect {
		target = ensureHostPort(target, "443")
		resolvedTarget, blocked := p.resolveAndCheckTarget(target, target)
		if blocked {
			_, _ = client.Write([]byte("HTTP/1.1 403 Forbidden\r\nX-VortuVPN-Shield: blocked\r\n\r\n"))
			return
		}
		upstream, err := dialUpstream(resolvedTarget)
		if err != nil {
			_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		defer upstream.Close()
		if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		p.relay(&bufferedConn{Conn: client, r: br}, upstream)
		return
	}

	// Plain HTTP proxy request
	if target == "" && req.URL != nil {
		target = req.URL.Host
	}
	if target == "" {
		_, _ = client.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}
	target = ensureHostPort(target, "80")
	resolvedTarget, blocked := p.resolveAndCheckTarget(target, target)
	if blocked {
		_, _ = client.Write([]byte("HTTP/1.1 403 Forbidden\r\nX-VortuVPN-Shield: blocked\r\n\r\n"))
		return
	}

	upstream, err := dialUpstream(resolvedTarget)
	if err != nil {
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer upstream.Close()

	// Strip RFC 9110 hop-by-hop headers and force single-request close so keep-alive
	// never leaks a subsequent request targeting a different host to this upstream.
	if connHdr := req.Header.Get("Connection"); connHdr != "" {
		for _, h := range strings.Split(connHdr, ",") {
			if name := strings.TrimSpace(h); name != "" {
				req.Header.Del(name)
			}
		}
	}
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Keep-Alive", "TE", "Trailer", "Upgrade"} {
		req.Header.Del(h)
	}
	req.RequestURI = ""
	req.Close = true
	req.Header.Set("Connection", "close")
	if err := req.Write(upstream); err != nil {
		return
	}
	p.relay(&bufferedConn{Conn: client, r: br}, upstream)
}

func ensureHostPort(target, defaultPort string) string {
	trimmed := strings.TrimSpace(target)
	if _, _, err := net.SplitHostPort(trimmed); err == nil {
		return trimmed
	}
	return net.JoinHostPort(strings.Trim(trimmed, "[]"), defaultPort)
}

func isRestrictedLocalIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// resolveAndCheckTarget checks Threat Shield + LAN bypass rules using a single
// bounded DNS lookup and returns the pinned IP:port target to prevent DNS rebinding.
func (p *LocalProxy) resolveAndCheckTarget(rawHost string, target string) (string, bool) {
	if p.isSelfTarget(target) {
		return "", true
	}
	if p.shield != nil && p.shield.CheckHost(rawHost, "Proxy") {
		return "", true
	}
	if !p.allowLan.Load() {
		h, portStr, err := net.SplitHostPort(target)
		if err != nil {
			h = rawHost
			portStr = "80"
		}
		h = strings.Trim(h, "[]")
		if strings.EqualFold(h, "localhost") || strings.HasSuffix(strings.ToLower(h), ".local") {
			return "", true
		}
		if ip := net.ParseIP(h); ip != nil {
			if isRestrictedLocalIP(ip) {
				return "", true
			}
			return target, false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ips, rErr := net.DefaultResolver.LookupIPAddr(ctx, h)
		if rErr != nil || len(ips) == 0 {
			return target, false
		}
		var chosenV4, chosenV6 net.IP
		for _, ia := range ips {
			if isRestrictedLocalIP(ia.IP) {
				return "", true
			}
			if v4 := ia.IP.To4(); v4 != nil && chosenV4 == nil {
				chosenV4 = v4
			} else if chosenV6 == nil {
				chosenV6 = ia.IP
			}
		}
		if chosenV4 != nil {
			return net.JoinHostPort(chosenV4.String(), portStr), false
		}
		if chosenV6 != nil {
			return net.JoinHostPort(chosenV6.String(), portStr), false
		}
	}
	return target, false
}

func (p *LocalProxy) isSelfTarget(target string) bool {
	h, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	_, selfPort, _ := net.SplitHostPort(p.addr)
	if portStr != selfPort {
		return false
	}
	cleanHost := strings.ToLower(strings.Trim(h, "[]"))
	return cleanHost == "127.0.0.1" || cleanHost == "localhost" || cleanHost == "::1"
}

func (p *LocalProxy) relay(client net.Conn, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copySide := func(dst, src net.Conn, counter *atomic.Uint64) {
		defer wg.Done()
		bufPtr := p.bufPool.Get().(*[]byte)
		defer p.bufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			_ = src.SetReadDeadline(time.Now().Add(relayIdleTimeout))
			nr, rErr := src.Read(buf)
			if nr > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(30 * time.Second))
				nw, wErr := dst.Write(buf[:nr])
				if nw > 0 {
					counter.Add(uint64(nw))
				}
				if wErr != nil || nw != nr {
					_ = dst.Close()
					_ = src.Close()
					return
				}
			}
			if rErr != nil {
				if rErr == io.EOF {
					if tc, ok := dst.(interface{ CloseWrite() error }); ok {
						_ = tc.CloseWrite()
					}
					return
				}
				_ = dst.Close()
				_ = src.Close()
				return
			}
		}
	}

	go copySide(upstream, client, &p.txBytes)
	go copySide(client, upstream, &p.rxBytes)
	wg.Wait()
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (bc *bufferedConn) Read(b []byte) (int, error) {
	return bc.r.Read(b)
}

func (bc *bufferedConn) CloseWrite() error {
	if cw, ok := bc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
