package outbound

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	tlsC "github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/ntp"
)

const (
	echNonTLS13TTL        = 10 * time.Minute
	echNonTLS13MaxEntries = 4096
	echSpliceProbeTimeout = 10 * time.Second
)

type echNonTLS13Cache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func newECHNonTLS13Cache() *echNonTLS13Cache {
	return &echNonTLS13Cache{
		entries: make(map[string]time.Time),
	}
}

func echTargetCacheKey(target tlsC.ECHSpliceTarget) string {
	var host string
	switch target.AddrType {
	case tlsC.ECHAtypDomain:
		host = strings.ToLower(strings.TrimSuffix(target.Domain, "."))
	default:
		if target.IP.IsValid() {
			host = target.IP.Unmap().String()
		}
	}
	if host == "" || target.Port == 0 {
		return ""
	}
	return fmt.Sprintf("%s:%d", host, target.Port)
}

func (c *echNonTLS13Cache) has(key string, now time.Time) bool {
	if c == nil || key == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.entries[key]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(c.entries, key)
		return false
	}
	return true
}

func (c *echNonTLS13Cache) mark(key string, now time.Time) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= echNonTLS13MaxEntries {
		for k, exp := range c.entries {
			if now.After(exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= echNonTLS13MaxEntries {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[key] = now.Add(echNonTLS13TTL)
}

func (v *Vless) resolveECHSpliceTarget(metadata *C.Metadata) (tlsC.ECHSpliceTarget, bool, string) {
	if metadata == nil || metadata.DstPort == 0 {
		return tlsC.ECHSpliceTarget{}, false, "missing destination port"
	}
	if !resolver.FakeIPEnabled() {
		return tlsC.ECHSpliceTarget{}, false, "ECH-Splice requires dns.enhanced-mode: fake-ip"
	}
	if metadata.DNSMode == C.DNSMapping {
		return tlsC.ECHSpliceTarget{}, false, "ECH-Splice requires fake-ip (refusing redir-host)"
	}
	if metadata.Host != "" {
		return tlsC.ECHSpliceTarget{
			AddrType: tlsC.ECHAtypDomain,
			Domain:   metadata.Host,
			Port:     metadata.DstPort,
		}, true, ""
	}
	if !metadata.DstIP.IsValid() {
		return tlsC.ECHSpliceTarget{}, false, "missing destination address"
	}
	ip := metadata.DstIP.Unmap()
	if resolver.IsFakeIP(ip) {
		return tlsC.ECHSpliceTarget{}, false, "unresolved FakeIP without domain"
	}
	if ip.Is4() {
		return tlsC.ECHSpliceTarget{
			AddrType: tlsC.ECHAtypIPv4,
			IP:       ip,
			Port:     metadata.DstPort,
		}, true, ""
	}
	return tlsC.ECHSpliceTarget{
		AddrType: tlsC.ECHAtypIPv6,
		IP:       ip,
		Port:     metadata.DstPort,
	}, true, ""
}

func (v *Vless) echCoverSNI() string {
	if v.option.ServerName != "" {
		return v.option.ServerName
	}
	host, _, _ := net.SplitHostPort(v.addr)
	return host
}

func (v *Vless) dialStandardVless(ctx context.Context, metadata *C.Metadata, disableXTLS bool) (_ net.Conn, err error) {
	c, err := v.dialContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	defer func(conn net.Conn) {
		safeConnClose(conn, err)
	}(c)

	c, err = v.streamTLSConn(ctx, c, false)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, c)
		defer done(&err)
	}
	if v.encryption != nil {
		c, err = v.encryption.Handshake(c)
		if err != nil {
			return nil, err
		}
	}
	conn, err := v.client.StreamConnWithOptions(c, parseVlessAddr(metadata, false), disableXTLS)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	return conn, nil
}

func (v *Vless) dialECHSplice(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	target, ok, reason := v.resolveECHSpliceTarget(metadata)
	if !ok {
		log.Warnln("REALITY ECH-Splice [%s]: bypassing splice (%s), using standard REALITY", v.Name(), reason)
		return v.dialStandardWrapped(ctx, metadata, false)
	}
	targetKey := echTargetCacheKey(target)
	if v.nonTLS13.has(targetKey, ntp.Now()) {
		log.Debugln("REALITY ECH-Splice [%s]: target %s cached non-TLS1.3, using standard REALITY (enableXTLS=false)", v.Name(), targetKey)
		return v.dialStandardWrapped(ctx, metadata, true)
	}

	sc := newECHSpliceConn(ctx, v, metadata.Clone(), target, targetKey)
	return NewConn(sc, v), nil
}

func (v *Vless) dialStandardWrapped(ctx context.Context, metadata *C.Metadata, disableXTLS bool) (C.Conn, error) {
	c, err := v.dialStandardVless(ctx, metadata, disableXTLS)
	if err != nil {
		return nil, err
	}
	return NewConn(c, v), nil
}

type echSpliceMode uint8

const (
	echModePending echSpliceMode = iota
	echModeSpliced
	echModeFallback
	echModeClosed
)

type echSpliceConn struct {
	v         *Vless
	metadata  *C.Metadata
	target    tlsC.ECHSpliceTarget
	targetKey string

	dialCtx    context.Context
	dialCancel context.CancelFunc

	mu            sync.Mutex
	mode          echSpliceMode
	buf           bytes.Buffer
	active        net.Conn
	pendingRead   []byte
	initDone      chan struct{}
	initDoneOnce  sync.Once
	closedCh      chan struct{}
	closeOnce     sync.Once
	initErr       error
	readDeadline  time.Time
	writeDeadline time.Time
}

func newECHSpliceConn(ctx context.Context, v *Vless, metadata *C.Metadata, target tlsC.ECHSpliceTarget, targetKey string) *echSpliceConn {
	// Detach from short dial timeout once connected, but keep cancelable on Close.
	dialCtx, dialCancel := context.WithCancel(context.Background())
	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				dialCancel()
			case <-dialCtx.Done():
			}
		}()
	}
	return &echSpliceConn{
		v:          v,
		metadata:   metadata,
		target:     target,
		targetKey:  targetKey,
		dialCtx:    dialCtx,
		dialCancel: dialCancel,
		mode:       echModePending,
		initDone:   make(chan struct{}),
		closedCh:   make(chan struct{}),
	}
}

func (c *echSpliceConn) finishInit(err error) {
	if err != nil {
		c.initErr = err
	}
	c.initDoneOnce.Do(func() {
		close(c.initDone)
	})
}

func (c *echSpliceConn) NeedHandshake() bool {
	return false
}

func (c *echSpliceConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.mode == echModeClosed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if c.mode == echModeSpliced || c.mode == echModeFallback {
		active := c.active
		c.mu.Unlock()
		return active.Write(p)
	}

	c.buf.Write(p)
	verdict, recLen, _ := tlsC.InspectFirstWrite(c.buf.Bytes())
	if verdict == tlsC.ECHFirstWriteNeedMore {
		c.mu.Unlock()
		return len(p), nil
	}
	buffered := append([]byte(nil), c.buf.Bytes()...)
	c.buf.Reset()
	rd := c.readDeadline
	wd := c.writeDeadline
	c.mu.Unlock()

	if err := c.activate(verdict, recLen, buffered, rd, wd); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *echSpliceConn) activate(verdict, recLen int, buffered []byte, rd, wd time.Time) error {
	dialCtx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
	defer cancel()

	// Non-TLS1.3 ClientHello or non-TLS traffic immediately takes standard REALITY path with enableXTLS=false.
	if verdict != tlsC.ECHFirstWriteTLS13 {
		conn, err := c.fallbackToStandard(buffered, rd, wd, true)
		c.finishInit(err)
		if err != nil {
			return err
		}
		log.Debugln("REALITY ECH-Splice [%s]: non-TLS1.3 client payload (%d), routed via standard REALITY (enableXTLS=false)", c.v.Name(), verdict)
		_ = conn
		return nil
	}

	firstRec := buffered[:recLen]
	extraTail := buffered[recLen:]

	maskedCH, err := tlsC.MaskECHClientHello(
		firstRec,
		c.v.realityConfig.PublicKey,
		c.v.realityConfig.ECHSpliceSecret,
		c.v.echCoverSNI(),
		c.target,
		ntp.Now(),
	)
	if err != nil {
		log.Warnln("REALITY ECH-Splice [%s]: mask error (%v), falling back to standard REALITY", c.v.Name(), err)
		_, fbErr := c.fallbackToStandard(buffered, rd, wd, false)
		c.finishInit(fbErr)
		return fbErr
	}

	rawConn, err := c.v.dialer.DialContext(dialCtx, "tcp", c.v.addr)
	if err != nil {
		c.finishInit(err)
		return fmt.Errorf("%s connect error: %w", c.v.addr, err)
	}

	if _, err := writeAllSlice(rawConn, maskedCH); err != nil {
		_ = rawConn.Close()
		_, fbErr := c.fallbackToStandard(buffered, rd, wd, false)
		c.finishInit(fbErr)
		return fbErr
	}

	_ = rawConn.SetReadDeadline(time.Now().Add(echSpliceProbeTimeout))
	probeBuf := make([]byte, 4096)
	n, readErr := rawConn.Read(probeBuf)
	_ = rawConn.SetReadDeadline(time.Time{})

	if n == 0 || (readErr != nil && !errors.Is(readErr, io.EOF)) {
		// Server rejected TLS 1.3 splice (target only supports TLS 1.2 / unreachable) and closed with 0 bytes.
		_ = rawConn.Close()
		c.v.nonTLS13.mark(c.targetKey, ntp.Now())
		log.Infoln("REALITY ECH-Splice [%s]: target %s aborted splice (non-TLS1.3), falling back to REALITY (enableXTLS=false)", c.v.Name(), c.targetKey)
		_, fbErr := c.fallbackToStandard(buffered, rd, wd, true)
		if fbErr != nil {
			log.Warnln("REALITY ECH-Splice [%s]: fallback error for %s: %v", c.v.Name(), c.targetKey, fbErr)
		}
		c.finishInit(fbErr)
		return fbErr
	}

	if len(extraTail) > 0 {
		if _, err := writeAllSlice(rawConn, extraTail); err != nil {
			_ = rawConn.Close()
			c.finishInit(err)
			return err
		}
	}

	if !rd.IsZero() {
		_ = rawConn.SetReadDeadline(rd)
	}
	if !wd.IsZero() {
		_ = rawConn.SetWriteDeadline(wd)
	}

	c.mu.Lock()
	if c.mode == echModeClosed {
		c.mu.Unlock()
		_ = rawConn.Close()
		c.finishInit(net.ErrClosed)
		return net.ErrClosed
	}
	c.active = rawConn
	c.pendingRead = append([]byte(nil), probeBuf[:n]...)
	c.mode = echModeSpliced
	c.mu.Unlock()

	log.Infoln("REALITY ECH-Splice [%s]: TLS 1.3 direct splice active for %s", c.v.Name(), c.targetKey)
	c.finishInit(nil)
	return nil
}

func (c *echSpliceConn) fallbackToStandard(buffered []byte, rd, wd time.Time, disableXTLS bool) (net.Conn, error) {
	// Always allocate a fresh dial context so prior ECH-Splice probe wait cannot starve fallback.
	dialCtx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
	defer cancel()

	stdConn, err := c.v.dialStandardVless(dialCtx, c.metadata, disableXTLS)
	if err != nil {
		return nil, err
	}
	if len(buffered) > 0 {
		if _, err := writeAllSlice(stdConn, buffered); err != nil {
			_ = stdConn.Close()
			return nil, err
		}
	}
	if !rd.IsZero() {
		_ = stdConn.SetReadDeadline(rd)
	}
	if !wd.IsZero() {
		_ = stdConn.SetWriteDeadline(wd)
	}

	c.mu.Lock()
	if c.mode == echModeClosed {
		c.mu.Unlock()
		_ = stdConn.Close()
		return nil, net.ErrClosed
	}
	c.active = stdConn
	c.mode = echModeFallback
	c.mu.Unlock()
	return stdConn, nil
}

func (c *echSpliceConn) Read(b []byte) (int, error) {
	select {
	case <-c.initDone:
	case <-c.closedCh:
		return 0, net.ErrClosed
	}

	c.mu.Lock()
	if c.mode == echModeClosed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if c.initErr != nil {
		err := c.initErr
		c.mu.Unlock()
		return 0, err
	}
	if len(c.pendingRead) > 0 {
		n := copy(b, c.pendingRead)
		c.pendingRead = c.pendingRead[n:]
		c.mu.Unlock()
		return n, nil
	}
	active := c.active
	c.mu.Unlock()

	return active.Read(b)
}

func (c *echSpliceConn) ReadBuffer(buffer *buf.Buffer) error {
	n, err := c.Read(buffer.FreeBytes())
	buffer.Truncate(n)
	return err
}

func (c *echSpliceConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	_, err := c.Write(buffer.Bytes())
	return err
}

func (c *echSpliceConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closedCh)
	})
	c.dialCancel()

	c.mu.Lock()
	c.mode = echModeClosed
	active := c.active
	c.active = nil
	c.mu.Unlock()

	c.finishInit(net.ErrClosed)
	if active != nil {
		return active.Close()
	}
	return nil
}

func (c *echSpliceConn) LocalAddr() net.Addr {
	c.mu.Lock()
	active := c.active
	c.mu.Unlock()
	if active != nil {
		return active.LocalAddr()
	}
	return &net.TCPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *echSpliceConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	active := c.active
	c.mu.Unlock()
	if active != nil {
		return active.RemoteAddr()
	}
	host, portStr, err := net.SplitHostPort(c.v.addr)
	if err == nil {
		if p, pErr := strconv.Atoi(portStr); pErr == nil {
			if ip := net.ParseIP(host); ip != nil {
				return &net.TCPAddr{IP: ip, Port: p}
			}
		}
	}
	return &net.TCPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *echSpliceConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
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

func writeAllSlice(w io.Writer, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := w.Write(b[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
