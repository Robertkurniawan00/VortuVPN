package shield

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsCacheMaxEntries = 512
	dnsCacheMinTTL     = 15 * time.Second
	dnsCacheMaxTTL     = 5 * time.Minute
)

type dnsCacheEntry struct {
	payload   []byte
	expiresAt time.Time
}

// DnsProxy provides an RFC 1035 loopback UDP+TCP DNS filter with TTL-aware caching
// that answers blocked threat/tracker/telemetry domains immediately with NXDOMAIN
// and forwards clean queries to configured upstream DNS resolvers.
type DnsProxy struct {
	pc        net.PacketConn
	tcpLn     net.Listener
	upstreams []string
	bl        *Blocklist
	sem       chan struct{}
	closed    atomic.Bool

	cacheMu sync.RWMutex
	cache   map[string]dnsCacheEntry
}

func joinHostPortSafe(hostPort string, defaultPort string) string {
	trimmed := strings.TrimSpace(hostPort)
	if _, _, err := net.SplitHostPort(trimmed); err == nil {
		return trimmed
	}
	return net.JoinHostPort(strings.Trim(trimmed, "[]"), defaultPort)
}

func StartDnsProxy(listenAddr string, upstreamHostPort string, bl *Blocklist) (*DnsProxy, error) {
	return StartDnsProxyWithUpstreams(listenAddr, []string{upstreamHostPort}, bl)
}

func StartDnsProxyWithUpstreams(listenAddr string, upstreamHostPorts []string, bl *Blocklist) (*DnsProxy, error) {
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	// Best-effort TCP listener on the same address so large DNSSEC / HTTPS RR queries work without UDP truncation failure.
	tcpLn, _ := net.Listen("tcp", pc.LocalAddr().String())

	seen := make(map[string]bool)
	var upstreams []string
	for _, raw := range upstreamHostPorts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		hp := joinHostPortSafe(trimmed, "53")
		if !seen[hp] {
			seen[hp] = true
			upstreams = append(upstreams, hp)
		}
	}
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	dp := &DnsProxy{
		pc:        pc,
		tcpLn:     tcpLn,
		upstreams: upstreams,
		bl:        bl,
		sem:       make(chan struct{}, 128),
		cache:     make(map[string]dnsCacheEntry),
	}
	go dp.serveLoop()
	if tcpLn != nil {
		go dp.serveTcpLoop()
	}
	return dp, nil
}

func (dp *DnsProxy) Addr() string {
	if dp.pc == nil {
		return ""
	}
	return dp.pc.LocalAddr().String()
}

func (dp *DnsProxy) Close() error {
	dp.closed.Store(true)
	if dp.tcpLn != nil {
		_ = dp.tcpLn.Close()
	}
	if dp.pc != nil {
		return dp.pc.Close()
	}
	return nil
}

func (dp *DnsProxy) serveLoop() {
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := dp.pc.ReadFrom(buf)
		if err != nil {
			if dp.closed.Load() {
				return
			}
			continue
		}
		if n < 12 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case dp.sem <- struct{}{}:
			go func() {
				defer func() { <-dp.sem }()
				resp := dp.resolveQuery(pkt, "DNS")
				_, _ = dp.pc.WriteTo(resp, clientAddr)
			}()
		default:
			_, endOffset, _ := ParseFirstQuestionName(pkt)
			_, _ = dp.pc.WriteTo(BuildServFailResponse(pkt, endOffset), clientAddr)
		}
	}
}

func (dp *DnsProxy) serveTcpLoop() {
	for {
		conn, err := dp.tcpLn.Accept()
		if err != nil {
			if dp.closed.Load() {
				return
			}
			continue
		}
		select {
		case dp.sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() {
					_ = c.Close()
					<-dp.sem
				}()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var lenHdr [2]byte
				if _, err := readFullExact(c, lenHdr[:]); err != nil {
					return
				}
				qLen := int(binary.BigEndian.Uint16(lenHdr[:]))
				if qLen < 12 || qLen > 4096 {
					return
				}
				pkt := make([]byte, qLen)
				if _, err := readFullExact(c, pkt); err != nil {
					return
				}
				resp := dp.resolveQuery(pkt, "DNS-TCP")
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = c.Write(out)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func readFullExact(conn net.Conn, dst []byte) (int, error) {
	total := 0
	for total < len(dst) {
		n, err := conn.Read(dst[total:])
		if n > 0 {
			total += n
		}
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func dnsCacheKey(qname string, pkt []byte, endOffset int) string {
	if endOffset >= 16 && endOffset <= len(pkt) {
		qtype := binary.BigEndian.Uint16(pkt[endOffset-4 : endOffset-2])
		qclass := binary.BigEndian.Uint16(pkt[endOffset-2 : endOffset])
		return qname + "|" + strconv.Itoa(int(qtype)) + "|" + strconv.Itoa(int(qclass))
	}
	return qname
}

func (dp *DnsProxy) cacheLookup(key string, txID []byte) ([]byte, bool) {
	dp.cacheMu.RLock()
	entry, ok := dp.cache[key]
	dp.cacheMu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) || len(entry.payload) < 12 {
		return nil, false
	}
	out := make([]byte, len(entry.payload))
	copy(out, entry.payload)
	out[0] = txID[0]
	out[1] = txID[1]
	return out, true
}

func (dp *DnsProxy) cacheStore(key string, resp []byte) {
	if len(resp) < 12 || (resp[3]&0x0F) != 0 {
		return
	}
	// Only cache when answer count > 0 and TC bit is clear
	if (resp[2]&0x02) != 0 || binary.BigEndian.Uint16(resp[6:8]) == 0 {
		return
	}
	copied := make([]byte, len(resp))
	copy(copied, resp)
	ttl := 60 * time.Second
	if ttl < dnsCacheMinTTL {
		ttl = dnsCacheMinTTL
	} else if ttl > dnsCacheMaxTTL {
		ttl = dnsCacheMaxTTL
	}

	dp.cacheMu.Lock()
	if len(dp.cache) >= dnsCacheMaxEntries {
		now := time.Now()
		for k, v := range dp.cache {
			if now.After(v.expiresAt) {
				delete(dp.cache, k)
			}
		}
		if len(dp.cache) >= dnsCacheMaxEntries {
			for k := range dp.cache {
				delete(dp.cache, k)
				break
			}
		}
	}
	dp.cache[key] = dnsCacheEntry{payload: copied, expiresAt: time.Now().Add(ttl)}
	dp.cacheMu.Unlock()
}

func (dp *DnsProxy) resolveQuery(pkt []byte, source string) []byte {
	qname, endOffset, ok := ParseFirstQuestionName(pkt)
	if ok && dp.bl != nil && dp.bl.CheckHost(qname, source) {
		return BuildNxDomainResponse(pkt, endOffset)
	}

	key := ""
	if ok {
		key = dnsCacheKey(qname, pkt, endOffset)
		if cached, hit := dp.cacheLookup(key, pkt[:2]); hit {
			return cached
		}
	}

	respBuf := make([]byte, 4096)
	for _, upstream := range dp.upstreams {
		conn, err := net.DialTimeout("udp", upstream, 900*time.Millisecond)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))
		_, wErr := conn.Write(pkt)
		if wErr == nil {
			rn, rErr := conn.Read(respBuf)
			if rErr == nil && rn >= 12 {
				_ = conn.Close()
				if (respBuf[2] & 0x02) != 0 {
					if tcpResp := forwardDnsTCP(upstream, pkt); len(tcpResp) >= 12 {
						if key != "" {
							dp.cacheStore(key, tcpResp)
						}
						return tcpResp
					}
				}
				ans := make([]byte, rn)
				copy(ans, respBuf[:rn])
				if key != "" {
					dp.cacheStore(key, ans)
				}
				return ans
			}
		}
		_ = conn.Close()
	}

	return BuildServFailResponse(pkt, endOffset)
}

func forwardDnsTCP(upstream string, pkt []byte) []byte {
	if len(pkt) == 0 || len(pkt) > 65535 {
		return nil
	}
	conn, err := net.DialTimeout("tcp", upstream, 1500*time.Millisecond)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	msg := make([]byte, 2+len(pkt))
	msg[0] = byte(len(pkt) >> 8)
	msg[1] = byte(len(pkt))
	copy(msg[2:], pkt)
	if _, err := conn.Write(msg); err != nil {
		return nil
	}

	var lenHdr [2]byte
	if _, err := readFullExact(conn, lenHdr[:]); err != nil {
		return nil
	}
	respLen := (int(lenHdr[0]) << 8) | int(lenHdr[1])
	if respLen < 12 || respLen > 65535 {
		return nil
	}
	out := make([]byte, respLen)
	if _, err := readFullExact(conn, out); err != nil {
		return nil
	}
	return out
}

// ParseFirstQuestionName parses the QNAME from DNS question #1 (offset 12) and returns
// the dotted domain plus byte offset immediately following QTYPE+QCLASS.
func ParseFirstQuestionName(pkt []byte) (string, int, bool) {
	if len(pkt) < 13 || binary.BigEndian.Uint16(pkt[4:6]) == 0 {
		return "", 0, false
	}
	off := 12
	var labels []string
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			off++
			if off+4 <= len(pkt) {
				return strings.ToLower(strings.Join(labels, ".")), off + 4, true
			}
			return strings.ToLower(strings.Join(labels, ".")), off, true
		}
		if (l & 0xC0) != 0 {
			return "", 0, false
		}
		off++
		if off+l > len(pkt) || len(labels) > 64 {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	return "", 0, false
}

func BuildNxDomainResponse(req []byte, questionEnd int) []byte {
	return buildErrorResponse(req, questionEnd, 3)
}

func BuildServFailResponse(req []byte, questionEnd int) []byte {
	return buildErrorResponse(req, questionEnd, 2)
}

func buildErrorResponse(req []byte, questionEnd int, rcode byte) []byte {
	respLen := len(req)
	if questionEnd >= 12 && questionEnd <= len(req) {
		respLen = questionEnd
	}
	resp := make([]byte, respLen)
	copy(resp, req[:respLen])
	resp[2] = 0x81 | (req[2] & 0x78)
	resp[3] = 0x80 | (rcode & 0x0F)
	if respLen < 12 {
		return resp
	}
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}
