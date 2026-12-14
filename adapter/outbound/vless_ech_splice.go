package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/component/resolver"
	tlsC "github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/vless/vision"
	singcommon "github.com/metacubex/sing/common"
	"github.com/metacubex/sing/common/network"
)

const (
	echNonTLS13TTL              = 10 * time.Minute
	echSkipSpliceBaseTTL        = 30 * time.Second
	echSkipSpliceMaxTTL         = 10 * time.Minute
	echNonTLS13MaxEntries       = 4096
	echSpliceProbeTimeout       = 10 * time.Second
	echServerFirstFallbackDelay = 200 * time.Millisecond
	echMaxFirstClientHelloSize  = 16384 + 5
	echBreakerWindow            = 30 * time.Second
	echBreakerThreshold         = 2
	echBreakerBaseOpen          = 30 * time.Second
	echBreakerMaxOpen           = 5 * time.Minute
)

var echSkipSpliceTTL = echSkipSpliceBaseTTL

func isKnownNonTLSPort(port uint16) bool {
	switch port {
	case 21, 22, 23, 25, 80, 110, 143, 587, 3306, 5432, 6379, 11211, 27017:
		return true
	default:
		return false
	}
}

type echNonTLS13Key struct {
	atyp byte
	addr string
	port uint16
}

func (k echNonTLS13Key) String() string {
	return fmt.Sprintf("%d:%s:%d", k.atyp, k.addr, k.port)
}

type echCacheEntry struct {
	expUnix int64
	backoff time.Duration
}

type echNonTLS13Cache struct {
	count   atomic.Int32
	mu      sync.RWMutex
	ttl     time.Duration
	maxTTL  time.Duration
	entries map[echNonTLS13Key]echCacheEntry
}

func newECHNonTLS13Cache(ttl time.Duration) *echNonTLS13Cache {
	if ttl <= 0 {
		ttl = echNonTLS13TTL
	}
	return &echNonTLS13Cache{
		ttl:     ttl,
		maxTTL:  echSkipSpliceMaxTTL,
		entries: make(map[echNonTLS13Key]echCacheEntry),
	}
}

func echTargetCacheKey(target tlsC.ECHSpliceTarget) echNonTLS13Key {
	var addr string
	switch target.AddrType {
	case tlsC.ECHAtypDomain:
		addr = strings.ToLower(strings.TrimSuffix(target.Domain, "."))
	default:
		addr = target.IP.String()
	}
	return echNonTLS13Key{
		atyp: target.AddrType,
		addr: addr,
		port: target.Port,
	}
}

func (c *echNonTLS13Cache) has(key echNonTLS13Key, now time.Time) bool {
	if c == nil || c.count.Load() == 0 {
		return false
	}
	nowNano := now.UnixNano()
	c.mu.RLock()
	ent, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return false
	}
	if nowNano >= ent.expUnix {
		c.mu.Lock()
		if curEnt, stillOK := c.entries[key]; stillOK && nowNano >= curEnt.expUnix {
			delete(c.entries, key)
			c.count.Store(int32(len(c.entries)))
		}
		c.mu.Unlock()
		return false
	}
	return true
}

func (c *echNonTLS13Cache) mark(key echNonTLS13Key, now time.Time) {
	c.markWithBackoff(key, now, false)
}

func (c *echNonTLS13Cache) markBackoff(key echNonTLS13Key, now time.Time) {
	c.markWithBackoff(key, now, true)
}

func (c *echNonTLS13Cache) markWithBackoff(key echNonTLS13Key, now time.Time, useBackoff bool) {
	if c == nil {
		return
	}
	nowNano := now.UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= echNonTLS13MaxEntries {
		for k, ent := range c.entries {
			if nowNano >= ent.expUnix {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= echNonTLS13MaxEntries {
			for k := range c.entries {
				delete(c.entries, k)
				if len(c.entries) < echNonTLS13MaxEntries {
					break
				}
			}
		}
	}
	ttl := c.ttl
	if ttl <= 0 {
		ttl = echNonTLS13TTL
	}
	if useBackoff {
		if prev, ok := c.entries[key]; ok && prev.backoff > 0 {
			ttl = prev.backoff * 2
		}
		if c.maxTTL > 0 && ttl > c.maxTTL {
			ttl = c.maxTTL
		}
	}
	c.entries[key] = echCacheEntry{
		expUnix: nowNano + ttl.Nanoseconds(),
		backoff: ttl,
	}
	c.count.Store(int32(len(c.entries)))
}

func (c *echNonTLS13Cache) clear(key echNonTLS13Key) {
	if c == nil || c.count.Load() == 0 {
		return
	}
	c.mu.Lock()
	if _, ok := c.entries[key]; ok {
		delete(c.entries, key)
		c.count.Store(int32(len(c.entries)))
	}
	c.mu.Unlock()
}

type echCircuitBreaker struct {
	mu               sync.Mutex
	consecutiveFails int
	firstFailAt      time.Time
	openUntil        time.Time
	backoff          time.Duration
}

func newECHCircuitBreaker() *echCircuitBreaker {
	return &echCircuitBreaker{}
}

func (b *echCircuitBreaker) isOpen(now time.Time) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.openUntil.IsZero() && now.Before(b.openUntil)
}

func (b *echCircuitBreaker) recordSuccess() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.consecutiveFails = 0
	b.firstFailAt = time.Time{}
	b.openUntil = time.Time{}
	b.backoff = 0
	b.mu.Unlock()
}

func (b *echCircuitBreaker) recordFailure(now time.Time) (bool, time.Duration) {
	if b == nil {
		return false, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.openUntil.IsZero() && now.Before(b.openUntil) {
		return false, time.Until(b.openUntil)
	}
	if b.firstFailAt.IsZero() || now.Sub(b.firstFailAt) > echBreakerWindow {
		b.consecutiveFails = 1
		b.firstFailAt = now
		return false, 0
	}
	b.consecutiveFails++
	if b.consecutiveFails >= echBreakerThreshold {
		if b.backoff <= 0 {
			b.backoff = echBreakerBaseOpen
		} else {
			b.backoff *= 2
			if b.backoff > echBreakerMaxOpen {
				b.backoff = echBreakerMaxOpen
			}
		}
		b.openUntil = now.Add(b.backoff)
		b.consecutiveFails = 0
		b.firstFailAt = time.Time{}
		return true, b.backoff
	}
	return false, 0
}

type postSHTracker struct {
	settled     bool
	shDelivered bool
	uplinkBytes int
	appRecords  int
	skipBytes   int
	pending     []byte
	splicedAt   time.Time
}

func (t *postSHTracker) feed(p []byte) (settledNow bool, isFailure bool) {
	if t.settled || len(p) == 0 {
		return false, false
	}
	t.uplinkBytes += len(p)
	b := p
	if len(t.pending) > 0 {
		merged := make([]byte, len(t.pending)+len(p))
		copy(merged, t.pending)
		copy(merged[len(t.pending):], p)
		t.pending = nil
		b = merged
	}
	for len(b) > 0 {
		if t.skipBytes > 0 {
			n := t.skipBytes
			if n > len(b) {
				n = len(b)
			}
			t.skipBytes -= n
			b = b[n:]
			continue
		}
		ct := b[0]
		if ct != 0x14 && ct != 0x15 && ct != 0x17 {
			t.settled = true
			return true, false
		}
		if len(b) < 5 {
			t.pending = append([]byte(nil), b...)
			break
		}
		if b[1] != 0x03 || b[2] < 0x01 || b[2] > 0x04 {
			t.settled = true
			return true, false
		}
		recLen := int(b[3])<<8 | int(b[4])
		if ct == 0x14 {
			if recLen != 1 {
				t.settled = true
				return true, false
			}
			if len(b) < 6 {
				t.pending = append([]byte(nil), b...)
				break
			}
			b = b[6:]
			continue
		}
		if ct == 0x15 {
			if recLen != 2 {
				t.settled = true
				return true, false
			}
			if len(b) < 7 {
				t.pending = append([]byte(nil), b...)
				break
			}
			t.settled = true
			if b[5] == 0x02 && b[6] != 0x00 {
				return true, true
			}
			return true, false
		}
		// ct == 0x17: ApplicationData / encrypted TLS 1.3 handshake or alert.
		t.appRecords++
		if t.appRecords == 1 && recLen >= 17 && recLen <= 24 {
			t.settled = true
			return true, true
		}
		if t.appRecords >= 2 || t.uplinkBytes > 128 {
			t.settled = true
			return true, false
		}
		totalRec := 5 + recLen
		if len(b) >= totalRec {
			b = b[totalRec:]
		} else {
			t.skipBytes = totalRec - len(b)
			b = nil
		}
	}
	if t.uplinkBytes > 128 {
		t.settled = true
		return true, false
	}
	return false, false
}

func (t *postSHTracker) onTeardown(now time.Time) bool {
	if t.settled {
		return false
	}
	t.settled = true
	// A complete TLS 1.3 Client Finished record is at least 58B (64B with CCS).
	// Clean preconnect/short-handshake sockets that finished TLS and closed idle
	// must not trip the circuit breaker; only abort before a complete Client
	// Finished (uplinkBytes < 40) counts as an early teardown failure.
	return t.shDelivered && t.uplinkBytes > 0 && t.appRecords <= 1 && t.uplinkBytes < 40 && now.Sub(t.splicedAt) < 5*time.Second
}

func isValidECHCoverSNI(coverSNI string) bool {
	if len(coverSNI) == 0 || len(coverSNI) > 255 || strings.ContainsAny(coverSNI, "\r\n\t /\\[]%") {
		return false
	}
	if _, err := netip.ParseAddr(coverSNI); err == nil {
		return false
	}
	return true
}

func (v *Vless) resolveECHSpliceTarget(metadata *C.Metadata) (target tlsC.ECHSpliceTarget, ok bool, hardBlock bool, reason string) {
	if metadata == nil || metadata.DstPort == 0 {
		return tlsC.ECHSpliceTarget{}, false, false, "missing destination port"
	}
	mapper := resolver.DefaultHostMapper
	if mapper == nil || !mapper.FakeIPEnabled() {
		return tlsC.ECHSpliceTarget{}, false, false, "ECH-Splice requires dns.enhanced-mode: fake-ip"
	}

	if metadata.Host != "" {
		if addr, err := netip.ParseAddr(metadata.Host); err == nil {
			if addr.Zone() != "" {
				return tlsC.ECHSpliceTarget{}, false, false, "zoned IP address"
			}
			addr = addr.Unmap()
			if mapper.IsFakeIP(addr) || mapper.IsFakeBroadcastIP(addr) {
				return tlsC.ECHSpliceTarget{}, false, true, "unresolved FakeIP host"
			}
			if metadata.DNSMode == C.DNSMapping {
				return tlsC.ECHSpliceTarget{}, false, false, "ECH-Splice requires fake-ip (refusing redir-host)"
			}
			if addr.Is4() {
				return tlsC.ECHSpliceTarget{
					AddrType: tlsC.ECHAtypIPv4,
					IP:       addr,
					Port:     metadata.DstPort,
				}, true, false, ""
			}
			return tlsC.ECHSpliceTarget{
				AddrType: tlsC.ECHAtypIPv6,
				IP:       addr,
				Port:     metadata.DstPort,
			}, true, false, ""
		}
		if metadata.DNSMode == C.DNSMapping {
			return tlsC.ECHSpliceTarget{}, false, false, "ECH-Splice requires fake-ip (refusing redir-host)"
		}
		return tlsC.ECHSpliceTarget{
			AddrType: tlsC.ECHAtypDomain,
			Domain:   metadata.Host,
			Port:     metadata.DstPort,
		}, true, false, ""
	}

	if !metadata.DstIP.IsValid() {
		return tlsC.ECHSpliceTarget{}, false, false, "missing destination address"
	}
	if metadata.DstIP.Zone() != "" {
		return tlsC.ECHSpliceTarget{}, false, false, "zoned IP address"
	}
	ip := metadata.DstIP.Unmap()
	if mapper.IsFakeIP(ip) || mapper.IsFakeBroadcastIP(ip) {
		return tlsC.ECHSpliceTarget{}, false, true, "unresolved FakeIP without domain"
	}
	if metadata.DNSMode == C.DNSMapping {
		return tlsC.ECHSpliceTarget{}, false, false, "ECH-Splice requires fake-ip (refusing redir-host)"
	}
	if ip.Is4() {
		return tlsC.ECHSpliceTarget{
			AddrType: tlsC.ECHAtypIPv4,
			IP:       ip,
			Port:     metadata.DstPort,
		}, true, false, ""
	}
	return tlsC.ECHSpliceTarget{
		AddrType: tlsC.ECHAtypIPv6,
		IP:       ip,
		Port:     metadata.DstPort,
	}, true, false, ""
}

func disableVisionXTLS(conn net.Conn) {
	cur := any(conn)
	for i := 0; i < 16 && cur != nil; i++ {
		if vc, ok := cur.(*vision.Conn); ok {
			vc.DisableXTLS()
			return
		}
		switch u := cur.(type) {
		case interface{ Upstream() any }:
			cur = u.Upstream()
		case interface{ Upstream() net.Conn }:
			cur = u.Upstream()
		default:
			return
		}
	}
}

func (v *Vless) dialStandardRealityFallback(ctx context.Context, metadata *C.Metadata, disableXTLS bool) (net.Conn, error) {
	rawConn, err := v.dialContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	c, err := v.StreamConnContext(ctx, rawConn, metadata)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	if disableXTLS {
		disableVisionXTLS(c)
	}
	return c, nil
}

func (v *Vless) dialECHSplice(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	target, ok, hardBlock, reason := v.resolveECHSpliceTarget(metadata)
	if hardBlock {
		return nil, fmt.Errorf("REALITY ECH-Splice blocked unresolved FakeIP: %s", reason)
	}
	if !ok {
		c, err := v.dialStandardRealityFallback(ctx, metadata, false)
		if err != nil {
			return nil, err
		}
		return NewConn(c, v), nil
	}

	if isKnownNonTLSPort(target.Port) {
		c, err := v.dialStandardRealityFallback(ctx, metadata, false)
		if err != nil {
			return nil, err
		}
		return NewConn(c, v), nil
	}

	now := time.Now()
	key := echTargetCacheKey(target)
	if v.echCB.isOpen(now) || v.skipSplice.has(key, now) {
		c, err := v.dialStandardRealityFallback(ctx, metadata, false)
		if err != nil {
			return nil, err
		}
		return NewConn(c, v), nil
	}
	if v.nonTLS13.has(key, now) {
		c, err := v.dialStandardRealityFallback(ctx, metadata, true)
		if err != nil {
			return nil, err
		}
		return NewConn(c, v), nil
	}

	coverSNI := v.option.ServerName
	if !isValidECHCoverSNI(coverSNI) {
		c, err := v.dialStandardRealityFallback(ctx, metadata, false)
		if err != nil {
			return nil, err
		}
		return NewConn(c, v), nil
	}

	sc := newECHSpliceConn(v, metadata.Clone(), target, key, coverSNI)
	return NewConn(sc, v), nil
}

type echSpliceMode uint8

const (
	echModePending echSpliceMode = iota
	echModeActivating
	echModeSpliced
	echModeFallback
	echModeClosed
)

type echSpliceConn struct {
	v         *Vless
	metadata  *C.Metadata
	target    tlsC.ECHSpliceTarget
	targetKey echNonTLS13Key
	coverSNI  string

	closeCtx    context.Context
	closeCancel context.CancelFunc
	closedCh    chan struct{}
	closeOnce   sync.Once

	initDone chan struct{}
	initOnce sync.Once

	writeMu sync.Mutex

	mu            sync.Mutex
	mode          echSpliceMode
	active        net.Conn
	probingConn   net.Conn
	initErr       error
	firstBuf      []byte
	pendingRead   []byte
	pendingOff    int
	postSH        postSHTracker
	readDeadline  time.Time
	writeDeadline time.Time
	deadlineCh    chan struct{}
	closed        bool
}

func newECHSpliceConn(
	v *Vless,
	metadata *C.Metadata,
	target tlsC.ECHSpliceTarget,
	targetKey echNonTLS13Key,
	coverSNI string,
) *echSpliceConn {
	closeCtx, closeCancel := context.WithCancel(context.Background())
	return &echSpliceConn{
		v:           v,
		metadata:    metadata,
		target:      target,
		targetKey:   targetKey,
		coverSNI:    coverSNI,
		closeCtx:    closeCtx,
		closeCancel: closeCancel,
		closedCh:    make(chan struct{}),
		initDone:    make(chan struct{}),
		deadlineCh:  make(chan struct{}),
	}
}

func (c *echSpliceConn) finishInit(conn net.Conn, newMode echSpliceMode, err error) {
	c.mu.Lock()
	var closeLater net.Conn
	if err == nil && !c.closed {
		if !c.readDeadline.IsZero() {
			_ = conn.SetReadDeadline(c.readDeadline)
		}
		if !c.writeDeadline.IsZero() {
			_ = conn.SetWriteDeadline(c.writeDeadline)
		}
		c.active = conn
		c.mode = newMode
	} else {
		if err == nil {
			err = net.ErrClosed
			closeLater = conn
		} else if conn != nil {
			closeLater = conn
		}
		c.initErr = err
		if !c.closed {
			c.mode = echModeClosed
		}
	}
	c.probingConn = nil
	c.initOnce.Do(func() {
		close(c.initDone)
	})
	c.mu.Unlock()

	if closeLater != nil {
		_ = closeLater.Close()
	}
}

func (c *echSpliceConn) inspectPostSHBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	c.mu.Lock()
	if c.mode != echModeSpliced || c.postSH.settled {
		c.mu.Unlock()
		return
	}
	settledNow, isFailure := c.postSH.feed(b)
	c.mu.Unlock()

	if settledNow && c.v != nil && c.v.echCB != nil {
		if isFailure {
			if opened, openFor := c.v.echCB.recordFailure(time.Now()); opened {
				log.Warnln("[REALITY ECH-Splice] post-ServerHello fatal TLS alert (possible config/secret mismatch or cover-site hijack); opening circuit breaker for %v", openFor)
			}
		} else {
			c.v.echCB.recordSuccess()
		}
	}
}

func (c *echSpliceConn) NeedHandshake() bool {
	return false
}

func (c *echSpliceConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if (c.mode == echModeSpliced || c.mode == echModeFallback) && c.active != nil {
		active := c.active
		initErr := c.initErr
		shouldInspect := c.mode == echModeSpliced && !c.postSH.settled
		c.mu.Unlock()
		if initErr != nil {
			return 0, initErr
		}
		if shouldInspect {
			c.inspectPostSHBytes(p)
		}
		return active.Write(p)
	}
	c.mu.Unlock()

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if (c.mode == echModeSpliced || c.mode == echModeFallback) && c.active != nil {
		active := c.active
		initErr := c.initErr
		shouldInspect := c.mode == echModeSpliced && !c.postSH.settled
		c.mu.Unlock()
		if initErr != nil {
			return 0, initErr
		}
		if shouldInspect {
			c.inspectPostSHBytes(p)
		}
		return active.Write(p)
	}
	if c.mode != echModePending {
		initErr := c.initErr
		c.mu.Unlock()
		if initErr != nil {
			return 0, initErr
		}
		return 0, net.ErrClosed
	}

	c.firstBuf = append(c.firstBuf, p...)
	verdict, recLen, parsed, _ := tlsC.InspectFirstWriteParsed(c.firstBuf)
	if verdict == tlsC.ECHFirstWriteNeedMore && len(c.firstBuf) < echMaxFirstClientHelloSize {
		c.mu.Unlock()
		return len(p), nil
	}

	c.mode = echModeActivating
	buffered := c.firstBuf
	c.firstBuf = nil
	c.mu.Unlock()

	if verdict == tlsC.ECHFirstWriteTLS13 && parsed != nil && recLen > 0 && recLen <= len(buffered) {
		if err := c.activate(parsed, buffered[:recLen], buffered[recLen:]); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if verdict == tlsC.ECHFirstWriteNonTLS {
		c.v.skipSplice.markBackoff(c.targetKey, time.Now())
	}

	disableXTLS := verdict == tlsC.ECHFirstWriteTLSNon13
	if err := c.fallbackToStandard(buffered, disableXTLS); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *echSpliceConn) setProbingConn(conn net.Conn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.probingConn = conn
	return true
}

func (c *echSpliceConn) clearProbingConn() {
	c.mu.Lock()
	c.probingConn = nil
	c.mu.Unlock()
}

func (c *echSpliceConn) getSalt() []byte {
	var zero [32]byte
	if c.v.realityConfig.ECHSpliceSalt != zero {
		return c.v.realityConfig.ECHSpliceSalt[:]
	}
	s := tlsC.DeriveECHSpliceSalt(c.v.realityConfig.ECHSpliceSecret)
	return s[:]
}

func writeAllBytes(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (c *echSpliceConn) activate(parsed *tlsC.ParsedECHClientHello, origCH, trailing []byte) error {
	origAll := origCH
	if len(trailing) > 0 {
		origAll = make([]byte, len(origCH)+len(trailing))
		copy(origAll, origCH)
		copy(origAll[len(origCH):], trailing)
	}

	sess, err := tlsC.MaskECHClientHelloSession(
		parsed,
		c.v.realityConfig.PublicKey,
		c.getSalt(),
		c.coverSNI,
		c.target,
		c.v.client.UUID(),
		time.Now(),
	)
	if err != nil {
		return c.fallbackToStandard(origAll, false)
	}
	masked := sess.MaskedCH

	dialCtx, dialCancel := context.WithTimeout(c.closeCtx, C.DefaultTCPTimeout)
	rawConn, err := c.v.dialContext(dialCtx)
	dialCancel()
	if err != nil {
		c.finishInit(nil, echModeClosed, err)
		return err
	}
	if !c.setProbingConn(rawConn) {
		_ = rawConn.Close()
		c.finishInit(nil, echModeClosed, net.ErrClosed)
		return net.ErrClosed
	}

	_ = rawConn.SetWriteDeadline(time.Now().Add(echSpliceProbeTimeout))
	// Hold trailing bytes until ServerHello confirms whether we splice directly or upgrade in-place.
	wErr := writeAllBytes(rawConn, masked)
	if wErr != nil {
		_ = rawConn.Close()
		c.clearProbingConn()
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			c.finishInit(nil, echModeClosed, net.ErrClosed)
			return net.ErrClosed
		}
		return c.fallbackToStandard(origAll, false)
	}

	_ = rawConn.SetReadDeadline(time.Now().Add(echSpliceProbeTimeout))
	shPool := pool.Get(16384 + 5)
	shBuf := shPool[:16384+5]
	total := 0
	var kind tlsC.ServerHelloKind
	var rerr error
	for total < len(shBuf) {
		var n int
		n, rerr = rawConn.Read(shBuf[total:])
		if n > 0 {
			total += n
			kind = tlsC.ClassifyServerHello(shBuf[:total])
			if kind != tlsC.SHIncomplete {
				break
			}
		}
		if rerr != nil {
			break
		}
	}

	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		_ = pool.Put(shPool)
		_ = rawConn.Close()
		c.clearProbingConn()
		c.finishInit(nil, echModeClosed, net.ErrClosed)
		return net.ErrClosed
	}

	switch kind {
	case tlsC.SHTLS13:
		_ = rawConn.SetDeadline(time.Time{})
		shCopy := make([]byte, total)
		copy(shCopy, shBuf[:total])
		_ = pool.Put(shPool)

		if matched, shRecLen := tlsC.MatchInPlaceUpgradeTag(shCopy, sess.UpgradeTag); matched {
			tlsConn, upErr := tlsC.UpgradeClientInPlaceREALITY(rawConn, shCopy[shRecLen:], sess, shCopy[:shRecLen], echSpliceProbeTimeout)
			if upErr != nil {
				_ = rawConn.Close()
				c.clearProbingConn()
				c.mu.Lock()
				wasClosed := c.closed
				c.mu.Unlock()
				if wasClosed {
					c.finishInit(nil, echModeClosed, net.ErrClosed)
					return net.ErrClosed
				}
				return c.fallbackToStandard(origAll, true)
			}
			visionConn := vision.NewConnNoXTLS(tlsConn, uuid.FromBytesOrNil(sess.VisionUUID[:]))
			if len(trailing) > 0 {
				_ = visionConn.SetWriteDeadline(time.Now().Add(echSpliceProbeTimeout))
				err := writeAllBytes(visionConn, trailing)
				_ = visionConn.SetWriteDeadline(time.Time{})
				if err != nil {
					_ = visionConn.Close()
					c.clearProbingConn()
					c.mu.Lock()
					wasClosed := c.closed
					c.mu.Unlock()
					if wasClosed {
						c.finishInit(nil, echModeClosed, net.ErrClosed)
						return net.ErrClosed
					}
					c.finishInit(nil, echModeClosed, err)
					return err
				}
			}
			c.v.echCB.recordSuccess()
			c.v.skipSplice.clear(c.targetKey)
			c.finishInit(visionConn, echModeFallback, nil)
			if log.Level() == log.DEBUG {
				log.Debugln("[REALITY ECH-Splice] %s -> in-place upgraded to REALITY+Vision", c.metadata.RemoteAddress())
			}
			return nil
		}

		if len(trailing) > 0 {
			_ = rawConn.SetWriteDeadline(time.Now().Add(echSpliceProbeTimeout))
			wErr := writeAllBytes(rawConn, trailing)
			_ = rawConn.SetWriteDeadline(time.Time{})
			if wErr != nil {
				_ = rawConn.Close()
				c.clearProbingConn()
				c.mu.Lock()
				wasClosed := c.closed
				c.mu.Unlock()
				if wasClosed {
					c.finishInit(nil, echModeClosed, net.ErrClosed)
					return net.ErrClosed
				}
				return c.fallbackToStandard(origAll, false)
			}
		}
		c.v.skipSplice.clear(c.targetKey)
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			_ = rawConn.Close()
			c.clearProbingConn()
			c.finishInit(nil, echModeClosed, net.ErrClosed)
			return net.ErrClosed
		}
		c.pendingRead = shCopy
		c.pendingOff = 0
		c.postSH.splicedAt = time.Now()
		c.mu.Unlock()
		c.finishInit(rawConn, echModeSpliced, nil)
		if log.Level() == log.DEBUG {
			log.Debugln("[REALITY ECH-Splice] %s -> TLS 1.3 direct splice active", c.metadata.RemoteAddress())
		}
		return nil
	case tlsC.SHHRR, tlsC.SHAlert:
		_ = pool.Put(shPool)
		_ = rawConn.Close()
		c.clearProbingConn()
		return c.fallbackToStandard(origAll, false)
	case tlsC.SHNonTLS13:
		_ = pool.Put(shPool)
		_ = rawConn.Close()
		c.clearProbingConn()
		c.v.nonTLS13.mark(c.targetKey, time.Now())
		return c.fallbackToStandard(origAll, true)
	default:
		_ = pool.Put(shPool)
		_ = rawConn.Close()
		c.clearProbingConn()
		if total == 0 && errors.Is(rerr, io.EOF) {
			// Ambiguous 0-byte close: brief skipSplice cooldown with backoff without disabling Vision XTLS or poisoning nonTLS13.
			c.v.skipSplice.markBackoff(c.targetKey, time.Now())
			return c.fallbackToStandard(origAll, false)
		}
		// Timeout or transient error before ServerHello: fallback without tainting cache.
		return c.fallbackToStandard(origAll, false)
	}
}

func (c *echSpliceConn) fallbackToStandard(buffered []byte, disableXTLS bool) error {
	dialCtx, dialCancel := context.WithTimeout(c.closeCtx, C.DefaultTCPTimeout)
	rawConn, err := c.v.dialContext(dialCtx)
	dialCancel()
	if err != nil {
		c.finishInit(nil, echModeClosed, err)
		return err
	}
	if !c.setProbingConn(rawConn) {
		_ = rawConn.Close()
		c.finishInit(nil, echModeClosed, net.ErrClosed)
		return net.ErrClosed
	}

	hsCtx, hsCancel := context.WithTimeout(c.closeCtx, C.DefaultTCPTimeout)
	streamConn, err := c.v.StreamConnContext(hsCtx, rawConn, c.metadata)
	hsCancel()
	if err != nil {
		_ = rawConn.Close()
		c.clearProbingConn()
		c.finishInit(nil, echModeClosed, err)
		return err
	}
	if !c.setProbingConn(streamConn) {
		_ = streamConn.Close()
		c.finishInit(nil, echModeClosed, net.ErrClosed)
		return net.ErrClosed
	}
	if disableXTLS {
		disableVisionXTLS(streamConn)
	}
	c.mu.Lock()
	wd := c.writeDeadline
	c.mu.Unlock()
	if !wd.IsZero() {
		_ = streamConn.SetWriteDeadline(wd)
	}
	if len(buffered) > 0 {
		if err := writeAllBytes(streamConn, buffered); err != nil {
			_ = streamConn.Close()
			c.clearProbingConn()
			c.finishInit(nil, echModeClosed, err)
			return err
		}
	} else if N.NeedHandshake(streamConn) {
		if _, err := streamConn.Write(nil); err != nil {
			_ = streamConn.Close()
			c.clearProbingConn()
			c.finishInit(nil, echModeClosed, err)
			return err
		}
	}

	if !wd.IsZero() {
		_ = streamConn.SetWriteDeadline(time.Time{})
	}
	c.finishInit(streamConn, echModeFallback, nil)
	return nil
}

func (c *echSpliceConn) triggerServerFirstFallback() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if c.mode != echModePending {
		initErr := c.initErr
		c.mu.Unlock()
		return initErr
	}
	c.mu.Unlock()

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if c.mode != echModePending {
		initErr := c.initErr
		c.mu.Unlock()
		return initErr
	}
	c.mode = echModeActivating
	buffered := c.firstBuf
	c.firstBuf = nil
	c.mu.Unlock()
	if len(buffered) == 0 {
		c.v.skipSplice.markBackoff(c.targetKey, time.Now())
	}

	return c.fallbackToStandard(buffered, false)
}

func (c *echSpliceConn) Read(b []byte) (int, error) {
	serverFirstDeadline := time.Now().Add(echServerFirstFallbackDelay)
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		if c.pendingOff < len(c.pendingRead) {
			n := copy(b, c.pendingRead[c.pendingOff:])
			c.pendingOff += n
			if c.pendingOff >= len(c.pendingRead) {
				c.pendingRead = nil
				c.pendingOff = 0
				c.postSH.shDelivered = true
			}
			c.mu.Unlock()
			return n, nil
		}
		if c.mode == echModeSpliced || c.mode == echModeFallback {
			active := c.active
			initErr := c.initErr
			c.mu.Unlock()
			if initErr != nil {
				return 0, initErr
			}
			if active == nil {
				return 0, net.ErrClosed
			}
			return active.Read(b)
		}
		if !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline) {
			c.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		mode := c.mode
		dCh := c.deadlineCh
		rd := c.readDeadline
		initErr := c.initErr
		c.mu.Unlock()

		if initErr != nil {
			return 0, initErr
		}

		var rdTimer *time.Timer
		var rdC <-chan time.Time
		if !rd.IsZero() {
			rdTimer = time.NewTimer(time.Until(rd))
			rdC = rdTimer.C
		}

		var serverFirstTimer *time.Timer
		var serverFirstC <-chan time.Time
		if mode == echModePending {
			rem := time.Until(serverFirstDeadline)
			if rem <= 0 {
				if rdTimer != nil {
					rdTimer.Stop()
				}
				if err := c.triggerServerFirstFallback(); err != nil {
					return 0, err
				}
				continue
			}
			serverFirstTimer = time.NewTimer(rem)
			serverFirstC = serverFirstTimer.C
		}

		stopTimers := func() {
			if rdTimer != nil {
				rdTimer.Stop()
			}
			if serverFirstTimer != nil {
				serverFirstTimer.Stop()
			}
		}

		select {
		case <-c.initDone:
			stopTimers()
		case <-c.closedCh:
			stopTimers()
			return 0, net.ErrClosed
		case <-dCh:
			stopTimers()
		case <-rdC:
			stopTimers()
		case <-serverFirstC:
			stopTimers()
			if err := c.triggerServerFirstFallback(); err != nil {
				return 0, err
			}
		}
	}
}

func (c *echSpliceConn) Upstream() any {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil {
		return c.active
	}
	return nil
}

func (c *echSpliceConn) ReaderPossiblyReplaceable() bool {
	return true
}

func (c *echSpliceConn) WriterPossiblyReplaceable() bool {
	return true
}

func (c *echSpliceConn) ReaderReplaceable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return (c.mode == echModeSpliced || c.mode == echModeFallback) &&
		c.pendingOff >= len(c.pendingRead) &&
		c.initErr == nil &&
		!c.closed &&
		c.active != nil
}

func (c *echSpliceConn) WriterReplaceable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return (c.mode == echModeFallback || (c.mode == echModeSpliced && c.postSH.settled)) &&
		c.initErr == nil &&
		!c.closed &&
		c.active != nil
}

func (c *echSpliceConn) CloseWrite() error {
	for {
		c.mu.Lock()
		closed := c.closed
		mode := c.mode
		active := c.active
		initErr := c.initErr
		hasFirstBuf := len(c.firstBuf) > 0
		c.mu.Unlock()

		if closed {
			return net.ErrClosed
		}
		if mode == echModePending {
			if !hasFirstBuf {
				return c.Close()
			}
			if err := c.triggerServerFirstFallback(); err != nil {
				return err
			}
			continue
		}
		if mode == echModeActivating {
			select {
			case <-c.initDone:
				continue
			case <-c.closedCh:
				return net.ErrClosed
			}
		}
		if active == nil {
			return initErr
		}
		if wc, ok := singcommon.Cast[network.WriteCloser](active); ok {
			return wc.CloseWrite()
		}
		return active.Close()
	}
}

func (c *echSpliceConn) ReadBuffer(buffer *buf.Buffer) error {
	c.mu.Lock()
	if !c.closed && c.pendingOff < len(c.pendingRead) {
		avail := buffer.FreeLen()
		rem := len(c.pendingRead) - c.pendingOff
		if avail > rem {
			avail = rem
		}
		n, _ := buffer.Write(c.pendingRead[c.pendingOff : c.pendingOff+avail])
		c.pendingOff += n
		if c.pendingOff >= len(c.pendingRead) {
			c.pendingRead = nil
			c.pendingOff = 0
			c.postSH.shDelivered = true
		}
		c.mu.Unlock()
		return nil
	}
	var er N.ExtendedReader
	if (c.mode == echModeSpliced || c.mode == echModeFallback) && c.initErr == nil && !c.closed && c.active != nil {
		er, _ = c.active.(N.ExtendedReader)
	}
	c.mu.Unlock()

	if er != nil {
		return er.ReadBuffer(buffer)
	}
	n, err := c.Read(buffer.FreeBytes())
	if n > 0 {
		buffer.Truncate(buffer.Len() + n)
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
	return err
}

func (c *echSpliceConn) WriteBuffer(buffer *buf.Buffer) error {
	c.mu.Lock()
	var ew N.ExtendedWriter
	shouldInspect := false
	if (c.mode == echModeSpliced || c.mode == echModeFallback) && c.initErr == nil && !c.closed && c.active != nil {
		ew, _ = c.active.(N.ExtendedWriter)
		shouldInspect = c.mode == echModeSpliced && !c.postSH.settled
	}
	c.mu.Unlock()

	if ew != nil {
		if shouldInspect {
			c.inspectPostSHBytes(buffer.Bytes())
		}
		_, err := N.WriteBuffer(ew, buffer)
		return err
	}
	defer buffer.Release()
	_, err := c.Write(buffer.Bytes())
	return err
}

func (c *echSpliceConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closedCh)
	})
	c.closeCancel()

	c.mu.Lock()
	var recordTeardownFail bool
	if c.mode == echModeSpliced {
		recordTeardownFail = c.postSH.onTeardown(time.Now())
	}
	c.closed = true
	c.mode = echModeClosed
	c.pendingRead = nil
	c.pendingOff = 0
	c.firstBuf = nil
	active := c.active
	probing := c.probingConn
	c.probingConn = nil
	c.initOnce.Do(func() {
		close(c.initDone)
	})
	c.mu.Unlock()

	if recordTeardownFail && c.v != nil && c.v.echCB != nil {
		if opened, openFor := c.v.echCB.recordFailure(time.Now()); opened {
			log.Warnln("[REALITY ECH-Splice] post-ServerHello early teardown (possible config/secret mismatch or cover-site hijack); opening circuit breaker for %v", openFor)
		}
	}

	var err error
	if probing != nil && probing != active {
		err = probing.Close()
	}
	if active != nil {
		if aErr := active.Close(); aErr != nil && err == nil {
			err = aErr
		}
	}
	return err
}

func (c *echSpliceConn) LocalAddr() net.Addr {
	c.mu.Lock()
	active := c.active
	c.mu.Unlock()
	if active != nil {
		return active.LocalAddr()
	}
	return &net.TCPAddr{}
}

func (c *echSpliceConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	active := c.active
	c.mu.Unlock()
	if active != nil {
		return active.RemoteAddr()
	}
	return &net.TCPAddr{}
}

func (c *echSpliceConn) bumpDeadlineLocked() {
	if c.deadlineCh != nil {
		close(c.deadlineCh)
	}
	c.deadlineCh = make(chan struct{})
}

func (c *echSpliceConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.bumpDeadlineLocked()
	active := c.active
	c.mu.Unlock()
	if active != nil {
		return active.SetDeadline(t)
	}
	return nil
}

func (c *echSpliceConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.bumpDeadlineLocked()
	active := c.active
	c.mu.Unlock()
	if active != nil {
		return active.SetReadDeadline(t)
	}
	return nil
}

func (c *echSpliceConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	active := c.active
	c.mu.Unlock()
	if active != nil {
		return active.SetWriteDeadline(t)
	}
	return nil
}
