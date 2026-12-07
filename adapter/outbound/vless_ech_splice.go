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
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	tlsC "github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/vless/vision"
)

const (
	echNonTLS13TTL              = 10 * time.Minute
	echNonTLS13MaxEntries       = 4096
	echSpliceProbeTimeout       = 10 * time.Second
	echServerFirstFallbackDelay = 200 * time.Millisecond
	echMaxFirstClientHelloSize  = 16384 + 5
)

type echNonTLS13Key struct {
	atyp byte
	addr string
	port uint16
}

func (k echNonTLS13Key) String() string {
	return fmt.Sprintf("%d:%s:%d", k.atyp, k.addr, k.port)
}

type echNonTLS13Cache struct {
	mu      sync.RWMutex
	entries map[echNonTLS13Key]time.Time
}

func newECHNonTLS13Cache() *echNonTLS13Cache {
	return &echNonTLS13Cache{
		entries: make(map[echNonTLS13Key]time.Time),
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
	if c == nil {
		return false
	}
	c.mu.RLock()
	exp, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return false
	}
	if !now.Before(exp) {
		c.mu.Lock()
		if curExp, stillOK := c.entries[key]; stillOK && !now.Before(curExp) {
			delete(c.entries, key)
		}
		c.mu.Unlock()
		return false
	}
	return true
}

func (c *echNonTLS13Cache) mark(key echNonTLS13Key, now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= echNonTLS13MaxEntries {
		for k, exp := range c.entries {
			if !now.Before(exp) {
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
	c.entries[key] = now.Add(echNonTLS13TTL)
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
			addr = addr.Unmap()
			if mapper.IsFakeIP(addr) {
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
	ip := metadata.DstIP.Unmap()
	if mapper.IsFakeIP(ip) {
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
	c, err := v.dialContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	c, err = v.StreamConnContext(ctx, c, metadata)
	if err != nil {
		_ = c.Close()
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

	key := echTargetCacheKey(target)
	if v.nonTLS13.has(key, time.Now()) {
		c, err := v.dialStandardRealityFallback(ctx, metadata, true)
		if err != nil {
			return nil, err
		}
		return NewConn(c, v), nil
	}

	coverSNI, _, _ := net.SplitHostPort(v.addr)
	if v.option.ServerName != "" {
		coverSNI = v.option.ServerName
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
		c.mu.Unlock()
		if initErr != nil {
			return 0, initErr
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
		c.mu.Unlock()
		if initErr != nil {
			return 0, initErr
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

func (c *echSpliceConn) applyStoredDeadlines(conn net.Conn) {
	c.mu.Lock()
	rd := c.readDeadline
	wd := c.writeDeadline
	c.mu.Unlock()
	_ = conn.SetReadDeadline(rd)
	_ = conn.SetWriteDeadline(wd)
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

	masked, err := tlsC.MaskECHClientHelloParsed(
		parsed,
		c.v.realityConfig.PublicKey,
		c.getSalt(),
		c.coverSNI,
		c.target,
		time.Now(),
	)
	if err != nil {
		return c.fallbackToStandard(origAll, false)
	}

	rawConn, err := c.v.dialContext(c.closeCtx)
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
	if err := writeAllBytes(rawConn, masked); err != nil {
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
	if len(trailing) > 0 {
		if err := writeAllBytes(rawConn, trailing); err != nil {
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
	}

	_ = rawConn.SetReadDeadline(time.Now().Add(echSpliceProbeTimeout))
	var shBuf [4096]byte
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
		_ = rawConn.Close()
		c.clearProbingConn()
		c.finishInit(nil, echModeClosed, net.ErrClosed)
		return net.ErrClosed
	}

	switch kind {
	case tlsC.SHTLS13:
		c.applyStoredDeadlines(rawConn)
		c.mu.Lock()
		c.pendingRead = append([]byte(nil), shBuf[:total]...)
		c.pendingOff = 0
		c.mu.Unlock()
		c.finishInit(rawConn, echModeSpliced, nil)
		log.Debugln("[REALITY ECH-Splice] %s -> TLS 1.3 direct splice active", c.metadata.RemoteAddress())
		return nil
	case tlsC.SHHRR:
		_ = rawConn.Close()
		c.clearProbingConn()
		return c.fallbackToStandard(origAll, false)
	case tlsC.SHNonTLS13:
		_ = rawConn.Close()
		c.clearProbingConn()
		c.v.nonTLS13.mark(c.targetKey, time.Now())
		return c.fallbackToStandard(origAll, true)
	default:
		_ = rawConn.Close()
		c.clearProbingConn()
		if total == 0 && errors.Is(rerr, io.EOF) {
			// Server closed cleanly with 0 bytes to signal non-TLS1.3 splice abort.
			c.v.nonTLS13.mark(c.targetKey, time.Now())
			return c.fallbackToStandard(origAll, true)
		}
		// Timeout or transient error before ServerHello: fallback without tainting cache.
		return c.fallbackToStandard(origAll, false)
	}
}

func (c *echSpliceConn) fallbackToStandard(buffered []byte, disableXTLS bool) error {
	rawConn, err := c.v.dialContext(c.closeCtx)
	if err != nil {
		c.finishInit(nil, echModeClosed, err)
		return err
	}
	if !c.setProbingConn(rawConn) {
		_ = rawConn.Close()
		c.finishInit(nil, echModeClosed, net.ErrClosed)
		return net.ErrClosed
	}

	streamConn, err := c.v.StreamConnContext(c.closeCtx, rawConn, c.metadata)
	if err != nil {
		_ = rawConn.Close()
		c.clearProbingConn()
		c.finishInit(nil, echModeClosed, err)
		return err
	}
	c.setProbingConn(streamConn)
	if disableXTLS {
		disableVisionXTLS(streamConn)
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

	c.applyStoredDeadlines(streamConn)
	c.finishInit(streamConn, echModeFallback, nil)
	return nil
}

func (c *echSpliceConn) triggerServerFirstFallback() error {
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

	return c.fallbackToStandard(buffered, false)
}

func (c *echSpliceConn) Read(b []byte) (int, error) {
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
			serverFirstTimer = time.NewTimer(echServerFirstFallbackDelay)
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
			return 0, os.ErrDeadlineExceeded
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
	if (c.mode == echModeSpliced || c.mode == echModeFallback) &&
		c.initErr == nil &&
		!c.closed &&
		c.active != nil {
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
	return (c.mode == echModeSpliced || c.mode == echModeFallback) &&
		c.initErr == nil &&
		!c.closed &&
		c.active != nil
}

func (c *echSpliceConn) CloseWrite() error {
	c.mu.Lock()
	active := c.active
	mode := c.mode
	c.mu.Unlock()
	if (mode == echModeSpliced || mode == echModeFallback) && active != nil {
		if cw, ok := active.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite()
		}
	}
	return nil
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
	if (c.mode == echModeSpliced || c.mode == echModeFallback) && c.initErr == nil && !c.closed && c.active != nil {
		ew, _ = c.active.(N.ExtendedWriter)
	}
	c.mu.Unlock()

	if ew != nil {
		return ew.WriteBuffer(buffer)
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
