package shield

import (
	"context"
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
	dnsCacheDefaultTTL = 60 * time.Second
	dnsHedgeDelay      = 300 * time.Millisecond
)

type dnsCacheEntry struct {
	payload   []byte
	expiresAt time.Time
}

// DnsProxy provides an RFC 1035 loopback UDP+TCP DNS filter with TTL-aware caching
// that answers blocked threat/tracker/telemetry domains immediately with NXDOMAIN
// and forwards clean queries to configured upstream DNS resolvers with hedged failover.
type DnsProxy struct {
	pc           net.PacketConn
	tcpLn        net.Listener
	upstreams    []string
	bl           *Blocklist
	sem          chan struct{}
	closed       atomic.Bool
	queriesTotal atomic.Uint64
	cacheHits    atomic.Uint64
	cacheMisses  atomic.Uint64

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

func (dp *DnsProxy) CacheStats() (queries, hits, misses uint64) {
	if dp == nil {
		return 0, 0, 0
	}
	return dp.queriesTotal.Load(), dp.cacheHits.Load(), dp.cacheMisses.Load()
}

func (dp *DnsProxy) FlushCache() int {
	if dp == nil {
		return 0
	}
	dp.cacheMu.Lock()
	removed := len(dp.cache)
	clear(dp.cache)
	dp.cacheMu.Unlock()
	return removed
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
	ttl := extractMinAnswerTTL(resp)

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

// skipDnsName skips an RFC 1035 domain name (including compression pointers) and returns the next offset.
func skipDnsName(pkt []byte, off int) (int, bool) {
	for i := 0; i < 64 && off < len(pkt); i++ {
		l := int(pkt[off])
		if l == 0 {
			return off + 1, true
		}
		if (l & 0xC0) == 0xC0 {
			if off+1 >= len(pkt) {
				return 0, false
			}
			return off + 2, true
		}
		if (l & 0xC0) != 0 {
			return 0, false
		}
		off += 1 + l
		if off > len(pkt) {
			return 0, false
		}
	}
	return 0, false
}

// extractMinAnswerTTL returns the smallest TTL across answer RRs in resp, clamped to [dnsCacheMinTTL, dnsCacheMaxTTL].
func extractMinAnswerTTL(resp []byte) time.Duration {
	if len(resp) < 12 {
		return dnsCacheDefaultTTL
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return dnsCacheDefaultTTL
	}
	off := 12
	for i := 0; i < qdCount; i++ {
		next, ok := skipDnsName(resp, off)
		if !ok || next+4 > len(resp) {
			return dnsCacheDefaultTTL
		}
		off = next + 4
	}
	found := false
	minTTL := uint32(0)
	for i := 0; i < anCount; i++ {
		next, ok := skipDnsName(resp, off)
		if !ok || next+10 > len(resp) {
			break
		}
		ttlSec := binary.BigEndian.Uint32(resp[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		off = next + 10 + rdLen
		if off > len(resp) {
			break
		}
		if !found || ttlSec < minTTL {
			minTTL = ttlSec
			found = true
		}
	}
	if !found {
		return dnsCacheDefaultTTL
	}
	d := time.Duration(minTTL) * time.Second
	if d < dnsCacheMinTTL {
		return dnsCacheMinTTL
	}
	if d > dnsCacheMaxTTL {
		return dnsCacheMaxTTL
	}
	return d
}

func (dp *DnsProxy) resolveQuery(pkt []byte, source string) []byte {
	dp.queriesTotal.Add(1)
	qname, endOffset, ok := ParseFirstQuestionName(pkt)
	if ok && dp.bl != nil && dp.bl.CheckHost(qname, source) {
		return BuildNxDomainResponse(pkt, endOffset)
	}

	key := ""
	if ok {
		key = dnsCacheKey(qname, pkt, endOffset)
		if cached, hit := dp.cacheLookup(key, pkt[:2]); hit {
			dp.cacheHits.Add(1)
			return cached
		}
		dp.cacheMisses.Add(1)
	}

	if ans := dp.queryUpstreamsHedged(pkt); len(ans) >= 12 {
		if key != "" {
			dp.cacheStore(key, ans)
		}
		return ans
	}
	return BuildServFailResponse(pkt, endOffset)
}

func (dp *DnsProxy) queryUpstreamOnce(ctx context.Context, upstream string, pkt []byte) []byte {
	d := net.Dialer{Timeout: 900 * time.Millisecond}
	conn, err := d.DialContext(ctx, "udp", upstream)
	if err != nil {
		return nil
	}
	defer conn.Close()

	deadline := time.Now().Add(1200 * time.Millisecond)
	if ctxDeadline, has := ctx.Deadline(); has && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopWatch()

	if _, err := conn.Write(pkt); err != nil {
		return nil
	}
	respBuf := make([]byte, 4096)
	rn, err := conn.Read(respBuf)
	if err != nil || rn < 12 {
		return nil
	}
	if (respBuf[2] & 0x02) != 0 {
		if tcpResp := forwardDnsTCP(upstream, pkt); len(tcpResp) >= 12 {
			return tcpResp
		}
	}
	ans := make([]byte, rn)
	copy(ans, respBuf[:rn])
	return ans
}

// queryUpstreamsHedged starts with the primary upstream and fires secondary upstreams
// after dnsHedgeDelay (or immediately on failure), returning the first valid reply.
func (dp *DnsProxy) queryUpstreamsHedged(pkt []byte) []byte {
	if len(dp.upstreams) == 0 {
		return nil
	}
	if len(dp.upstreams) == 1 {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		return dp.queryUpstreamOnce(ctx, dp.upstreams[0], pkt)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()

	resCh := make(chan []byte, len(dp.upstreams))
	launched := 0
	launch := func(idx int) {
		launched++
		go func(u string) {
			resCh <- dp.queryUpstreamOnce(ctx, u, pkt)
		}(dp.upstreams[idx])
	}

	launch(0)
	failures := 0
	timer := time.NewTimer(dnsHedgeDelay)
	defer timer.Stop()

	for failures < len(dp.upstreams) {
		if launched < len(dp.upstreams) {
			select {
			case resp := <-resCh:
				if len(resp) >= 12 {
					return resp
				}
				failures++
				// Immediately hedge to next upstream on fast failure
				launch(launched)
			case <-timer.C:
				launch(launched)
				if launched < len(dp.upstreams) {
					timer.Reset(dnsHedgeDelay)
				}
			case <-ctx.Done():
				return nil
			}
		} else {
			select {
			case resp := <-resCh:
				if len(resp) >= 12 {
					return resp
				}
				failures++
			case <-ctx.Done():
				return nil
			}
		}
	}
	return nil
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
