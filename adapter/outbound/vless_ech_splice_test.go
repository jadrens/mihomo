package outbound

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/common/buf"
	"github.com/metacubex/mihomo/component/resolver"
	tlsC "github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/vless/vision"
	"golang.org/x/crypto/hkdf"
)

type mockFakeIPEnhancer struct {
	fakeIP bool
	prefix netip.Prefix
}

func (m *mockFakeIPEnhancer) FakeIPEnabled() bool  { return m.fakeIP }
func (m *mockFakeIPEnhancer) MappingEnabled() bool { return m.fakeIP }
func (m *mockFakeIPEnhancer) IsFakeIP(ip netip.Addr) bool {
	return m.fakeIP && m.prefix.Contains(ip.Unmap())
}
func (m *mockFakeIPEnhancer) IsFakeBroadcastIP(ip netip.Addr) bool   { return false }
func (m *mockFakeIPEnhancer) IsExistFakeIP(ip netip.Addr) bool       { return m.IsFakeIP(ip) }
func (m *mockFakeIPEnhancer) FindHostByIP(netip.Addr) (string, bool) { return "", false }
func (m *mockFakeIPEnhancer) FlushFakeIP() error                     { return nil }
func (m *mockFakeIPEnhancer) InsertHostByIP(netip.Addr, string)      {}
func (m *mockFakeIPEnhancer) StoreFakePoolState()                    {}

func withMockEnhancer(t *testing.T, e resolver.Enhancer) {
	t.Helper()
	prev := resolver.DefaultHostMapper
	resolver.DefaultHostMapper = e
	t.Cleanup(func() {
		resolver.DefaultHostMapper = prev
	})
}

func buildUnitTLSClientHello(sni string, tls13 bool) []byte {
	cfg := &gotls.Config{
		ServerName: sni,
		MinVersion: gotls.VersionTLS12,
		MaxVersion: gotls.VersionTLS13,
	}
	if !tls13 {
		cfg.MaxVersion = gotls.VersionTLS12
	}
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	chCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := s.Read(buf)
		chCh <- append([]byte(nil), buf[:n]...)
		_ = s.Close()
	}()
	tc := gotls.Client(c, cfg)
	_ = tc.Handshake()
	return <-chCh
}

func makeUnitServerHelloTLS13() []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32))
	body.WriteByte(32)
	body.Write(make([]byte, 32))
	body.Write([]byte{0x13, 0x01, 0x00})
	body.Write([]byte{0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04})

	hsLen := body.Len()
	recLen := 4 + hsLen
	out := make([]byte, 5+recLen)
	out[0] = 0x16
	out[1], out[2] = 0x03, 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))
	out[5] = 0x02
	out[6], out[7], out[8] = byte(hsLen>>16), byte(hsLen>>8), byte(hsLen)
	copy(out[9:], body.Bytes())
	return out
}

func verifyOuterECHExtension(t *testing.T, rec []byte, priv *ecdh.PrivateKey, secret, expectedCoverSNI string) {
	t.Helper()
	if len(rec) < 5+4+2+32+1 || rec[0] != 0x16 || rec[5] != 0x01 {
		t.Fatalf("not a TLS ClientHello record")
	}
	if !bytes.Contains(rec, []byte(expectedCoverSNI)) {
		t.Fatalf("wire ClientHello missing cover SNI %q", expectedCoverSNI)
	}
	p := rec[9:]
	off := 2 + 32
	sidLen := int(p[off])
	off += 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2 + csLen
	compLen := int(p[off])
	off += 1 + compLen + 2
	extBytes := p[off:]
	recordPos := 9 + off
	for len(extBytes) >= 4 {
		typ := binary.BigEndian.Uint16(extBytes[0:2])
		dLen := int(binary.BigEndian.Uint16(extBytes[2:4]))
		dataOffset := recordPos + 4
		data := extBytes[4 : 4+dLen]
		if typ == 0xfe0d {
			if binary.BigEndian.Uint16(data[1:3]) != 0x0001 || binary.BigEndian.Uint16(data[3:5]) != 0x0001 {
				t.Fatalf("unexpected ECH ciphersuite kdf=0x%04x aead=0x%04x",
					binary.BigEndian.Uint16(data[1:3]), binary.BigEndian.Uint16(data[3:5]))
			}
			pLen := int(binary.BigEndian.Uint16(data[40:42]))
			if pLen < 144 || (pLen-16)%32 != 0 {
				t.Fatalf("RFC 9849 length check failed: pLen=%d", pLen)
			}
			ephPub, err := ecdh.X25519().NewPublicKey(data[8:40])
			if err != nil {
				t.Fatal(err)
			}
			shared, err := priv.ECDH(ephPub)
			if err != nil {
				t.Fatal(err)
			}
			salt := tlsC.DeriveECHSpliceSalt(secret)
			info := make([]byte, 0, 30+32+32+1)
			info = append(info, "xray-reality-ech-splice-v4-etm"...)
			info = append(info, data[8:40]...)
			info = append(info, priv.PublicKey().Bytes()...)
			info = append(info, data[5])
			r := hkdf.New(sha256.New, shared, salt[:], info)
			var km [64]byte
			if _, err := io.ReadFull(r, km[:]); err != nil {
				t.Fatal(err)
			}
			aad := append([]byte(nil), rec...)
			for i := dataOffset + 42; i < dataOffset+42+pLen; i++ {
				aad[i] = 0
			}
			ct := data[42 : 42+pLen-8]
			tag := data[42+pLen-8 : 42+pLen]
			mac := hmac.New(sha256.New, km[32:64])
			mac.Write(aad)
			mac.Write(ct)
			if !hmac.Equal(tag, mac.Sum(nil)[:8]) {
				t.Fatalf("failed to authenticate outer Wire v4 ECH EtM payload")
			}
			block, _ := aes.NewCipher(km[:16])
			pt := make([]byte, len(ct))
			cipher.NewCTR(block, km[16:32]).XORKeyStream(pt, ct)
			if (pt[0] & 0xc0) != 0x40 {
				t.Fatalf("unexpected Wire v4 version byte 0x%02x", pt[0])
			}
			return
		}
		extBytes = extBytes[4+dLen:]
		recordPos += 4 + dLen
	}
	t.Fatal("wire ClientHello missing 0xfe0d ECH extension")
}

func newTestVlessWithECH(t *testing.T, serverAddr, secret string) (*Vless, *ecdh.PrivateKey) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	for i := 0; i < len(portStr); i++ {
		port = port*10 + int(portStr[i]-'0')
	}
	v, err := NewVless(VlessOption{
		Name:              "test-ech-splice",
		Server:            host,
		Port:              port,
		UUID:              "11111111-1111-1111-1111-111111111111",
		Flow:              "xtls-rprx-vision",
		TLS:               true,
		ServerName:        "cover.example.com",
		ClientFingerprint: "chrome",
		RealityOpts: RealityOptions{
			PublicKey:       base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
			ShortID:         "01020304",
			EnableECHSplice: true,
			ECHSpliceSecret: secret,
		},
	})
	if err != nil {
		t.Fatalf("NewVless: %v", err)
	}
	return v, priv
}

func TestVlessRealityEnableECHSpliceFlag(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())

	// 1. enable-ech-splice: true without valid secret must fail.
	for _, badSecret := range []string{"", "short"} {
		if _, err := NewVless(VlessOption{
			Name:       "bad-ech",
			Server:     "127.0.0.1",
			Port:       443,
			UUID:       "11111111-1111-1111-1111-111111111111",
			Flow:       "xtls-rprx-vision",
			TLS:        true,
			ServerName: "cover.example.com",
			RealityOpts: RealityOptions{
				PublicKey:       pubB64,
				EnableECHSplice: true,
				ECHSpliceSecret: badSecret,
			},
		}); err == nil {
			t.Fatalf("expected error for EnableECHSplice=true with secret %q", badSecret)
		}
	}

	// 2. Omitted enable-ech-splice with valid secret defaults to false.
	vOmitted, err := NewVless(VlessOption{
		Name:       "omitted-ech",
		Server:     "127.0.0.1",
		Port:       443,
		UUID:       "11111111-1111-1111-1111-111111111111",
		Flow:       "xtls-rprx-vision",
		TLS:        true,
		ServerName: "cover.example.com",
		RealityOpts: RealityOptions{
			PublicKey:       pubB64,
			ECHSpliceSecret: "valid-secret-123",
		},
	})
	if err != nil {
		t.Fatalf("NewVless omitted: %v", err)
	}
	if vOmitted.realityConfig.EnableECHSplice {
		t.Fatal("expected EnableECHSplice to default to false when omitted")
	}

	// 3. Explicit enable-ech-splice: false with valid secret stays disabled and bypasses dialECHSplice.
	withMockEnhancer(t, &mockFakeIPEnhancer{fakeIP: true, prefix: netip.MustParsePrefix("28.0.0.0/24")})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	for i := 0; i < len(portStr); i++ {
		port = port*10 + int(portStr[i]-'0')
	}
	sawWireCh := make(chan []byte, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		sawWireCh <- append([]byte(nil), buf[:n]...)
	}()
	vDisabled, err := NewVless(VlessOption{
		Name:              "disabled-ech",
		Server:            host,
		Port:              port,
		UUID:              "11111111-1111-1111-1111-111111111111",
		Flow:              "xtls-rprx-vision",
		TLS:               true,
		ServerName:        "cover.example.com",
		ClientFingerprint: "chrome",
		RealityOpts: RealityOptions{
			PublicKey:       pubB64,
			ShortID:         "01020304",
			EnableECHSplice: false,
			ECHSpliceSecret: "valid-secret-123",
		},
	})
	if err != nil {
		t.Fatalf("NewVless disabled: %v", err)
	}
	if vDisabled.realityConfig.EnableECHSplice {
		t.Fatal("expected EnableECHSplice == false")
	}
	// DialContext goes straight into standard REALITY handshake rather than returning lazy echSpliceConn.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, _ = vDisabled.DialContext(ctx, &C.Metadata{
		NetWork: C.TCP,
		Host:    "www.google.com",
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	})
	wire := <-sawWireCh
	if len(wire) < 9 || wire[0] != 0x16 {
		t.Fatalf("expected standard REALITY ClientHello on wire when EnableECHSplice=false")
	}
}

func TestVlessECHSpliceRequiresFakeIP(t *testing.T) {
	v, _ := newTestVlessWithECH(t, "127.0.0.1:12345", "splice-secret-01")

	withMockEnhancer(t, &mockFakeIPEnhancer{fakeIP: false})
	if _, ok, _, _ := v.resolveECHSpliceTarget(&C.Metadata{Host: "example.com", DstPort: 443}); ok {
		t.Fatal("expected FakeIP disabled to reject ECH splice")
	}

	withMockEnhancer(t, &mockFakeIPEnhancer{fakeIP: true, prefix: netip.MustParsePrefix("28.0.0.0/24")})
	if _, ok, _, _ := v.resolveECHSpliceTarget(&C.Metadata{
		Host:    "example.com",
		DstPort: 443,
		DNSMode: C.DNSMapping,
	}); ok {
		t.Fatal("expected redir-host DNSMapping to reject ECH splice")
	}
	if _, ok, hardBlock, _ := v.resolveECHSpliceTarget(&C.Metadata{
		DstIP:   netip.MustParseAddr("28.0.0.5"),
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	}); ok || !hardBlock {
		t.Fatalf("expected unresolved FakeIP DstIP to hard-block: ok=%v hardBlock=%v", ok, hardBlock)
	}
	if _, ok, hardBlock, _ := v.resolveECHSpliceTarget(&C.Metadata{
		Host:    "28.0.0.5",
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	}); ok || !hardBlock {
		t.Fatalf("expected unresolved FakeIP Host string to hard-block: ok=%v hardBlock=%v", ok, hardBlock)
	}

	// Verify DialContext fails closed without touching network on unresolved FakeIP.
	if _, err := v.DialContext(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		Host:    "28.0.0.5",
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	}); err == nil {
		t.Fatal("expected DialContext to fail-closed on unresolved FakeIP")
	}

	target, ok, hardBlock, reason := v.resolveECHSpliceTarget(&C.Metadata{
		Host:    "www.google.com",
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	})
	if !ok || hardBlock || target.AddrType != tlsC.ECHAtypDomain || target.Domain != "www.google.com" {
		t.Fatalf("unexpected resolve result ok=%v hardBlock=%v target=%+v reason=%s", ok, hardBlock, target, reason)
	}
}

func TestVlessECHSpliceFlowAndDowngradeFallback(t *testing.T) {
	withMockEnhancer(t, &mockFakeIPEnhancer{fakeIP: true, prefix: netip.MustParsePrefix("198.18.0.0/15")})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	secret := "splice-flow-secret"
	v, priv := newTestVlessWithECH(t, ln.Addr().String(), secret)

	var (
		mu       sync.Mutex
		attempts [][]byte
		mode     = "splice-ok"
	)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				mu.Lock()
				curMode := mode
				mu.Unlock()

				if curMode == "stall-probe" {
					buf := make([]byte, 8192)
					_, _ = conn.Read(buf)
					time.Sleep(2 * time.Second)
					return
				}

				buf := make([]byte, 8192)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				rec := append([]byte(nil), buf[:n]...)
				mu.Lock()
				attempts = append(attempts, rec)
				mu.Unlock()

				switch curMode {
				case "splice-ok":
					_, _ = conn.Write(makeUnitServerHelloTLS13())
					echoBuf := make([]byte, 256)
					m, _ := conn.Read(echoBuf)
					if m > 0 {
						_, _ = conn.Write(append([]byte("ECHO:"), echoBuf[:m]...))
					}
				case "abort-tls12":
					return
				}
			}(c)
		}
	}()

	// 1. Successful TLS 1.3 ECH-Splice connection + N.Relay Replaceable verification.
	ctx := context.Background()
	meta13 := &C.Metadata{
		NetWork: C.TCP,
		Host:    "tls13.example.com",
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	}
	conn13, err := v.DialContext(ctx, meta13)
	if err != nil {
		t.Fatalf("DialContext tls13: %v", err)
	}
	ch13 := buildUnitTLSClientHello("tls13.example.com", true)
	if _, err := conn13.Write(ch13); err != nil {
		t.Fatalf("Write CH13: %v", err)
	}
	// Before pendingRead (ServerHello) is drained, WriterReplaceable+Upstream must already work
	// while ReaderReplaceable stays false.
	var sc *echSpliceConn
	cur := any(conn13)
	for i := 0; i < 8 && cur != nil; i++ {
		if c, ok := cur.(*echSpliceConn); ok {
			sc = c
			break
		}
		if u, ok := cur.(interface{ Upstream() any }); ok {
			cur = u.Upstream()
		} else {
			break
		}
	}
	if sc == nil {
		t.Fatal("failed to unwrap *echSpliceConn")
	}
	if sc.WriterReplaceable() || sc.Upstream() == nil || sc.ReaderReplaceable() {
		t.Fatalf("pendingRead/postSH invariant failed: WriterReplaceable=%v Upstream=%v ReaderReplaceable=%v",
			sc.WriterReplaceable(), sc.Upstream() != nil, sc.ReaderReplaceable())
	}

	resp := make([]byte, 128)
	n, err := conn13.Read(resp)
	if err != nil || n == 0 {
		t.Fatalf("Read ServerHello: %v", err)
	}
	if !sc.ReaderReplaceable() || sc.WriterReplaceable() || sc.Upstream() == nil {
		t.Fatalf("expected ReaderReplaceable true, WriterReplaceable still awaiting postSH check")
	}

	_, _ = conn13.Write([]byte("app-data"))
	if !sc.WriterReplaceable() {
		t.Fatal("expected WriterReplaceable true after first post-SH uplink write")
	}
	n, err = conn13.Read(resp)
	if err != nil || string(resp[:n]) != "ECHO:app-data" {
		t.Fatalf("Read app-data got %q err=%v", string(resp[:n]), err)
	}
	_ = conn13.Close()

	mu.Lock()
	if len(attempts) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 attempt for TLS 1.3 splice, got %d", len(attempts))
	}
	firstWire := attempts[0]
	attempts = nil
	mode = "abort-tls12"
	mu.Unlock()
	verifyOuterECHExtension(t, firstWire, priv, secret, "cover.example.com")

	// 2. Downgrade abort on TLS 1.2 target: client gets fallback attempt & caches non-TLS1.3 target.
	meta12 := &C.Metadata{
		NetWork: C.TCP,
		Host:    "tls12only.example.com",
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	}
	conn12, err := v.DialContext(ctx, meta12)
	if err != nil {
		t.Fatalf("DialContext tls12: %v", err)
	}
	_, _ = conn12.Write(ch13)
	_ = conn12.Close()

	key12 := echTargetCacheKey(tlsC.ECHSpliceTarget{AddrType: tlsC.ECHAtypDomain, Domain: "tls12only.example.com", Port: 443})
	if !v.skipSplice.has(key12, time.Now()) {
		t.Fatalf("expected %s to be cached in skipSplice after 0-byte splice abort", key12)
	}
	if v.nonTLS13.has(key12, time.Now()) {
		t.Fatalf("0-byte splice abort MUST NOT poison %s in nonTLS13", key12)
	}

	mu.Lock()
	numAttempts := len(attempts)
	mode = "stall-probe"
	mu.Unlock()
	if numAttempts < 2 {
		t.Fatalf("expected at least 2 wire attempts (splice + REALITY fallback), got %d", numAttempts)
	}

	// 3. Close() during stalled probe aborts quickly without poisoning nonTLS13 cache.
	metaStall := &C.Metadata{
		NetWork: C.TCP,
		Host:    "stall.example.com",
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	}
	connStall, err := v.DialContext(ctx, metaStall)
	if err != nil {
		t.Fatalf("DialContext stall: %v", err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, wErr := connStall.Write(ch13)
		writeDone <- wErr
	}()
	time.Sleep(50 * time.Millisecond)
	closeStart := time.Now()
	_ = connStall.Close()
	<-writeDone
	if time.Since(closeStart) > 500*time.Millisecond {
		t.Fatalf("Close() did not abort stalled probe promptly (%v)", time.Since(closeStart))
	}
	keyStall := echTargetCacheKey(tlsC.ECHSpliceTarget{AddrType: tlsC.ECHAtypDomain, Domain: "stall.example.com", Port: 443})
	if v.nonTLS13.has(keyStall, time.Now()) {
		t.Fatalf("aborted probe MUST NOT mark %s as nonTLS13", keyStall)
	}
}

func TestVlessECHSpliceServerFirstNoDeadlock(t *testing.T) {
	withMockEnhancer(t, &mockFakeIPEnhancer{fakeIP: true, prefix: netip.MustParsePrefix("198.18.0.0/15")})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		accepted.Add(1)
		_ = c.Close()
	}()

	v, _ := newTestVlessWithECH(t, ln.Addr().String(), "server-first-secret")
	conn, err := v.DialContext(context.Background(), &C.Metadata{
		NetWork: C.TCP,
		Host:    "smtp.example.com",
		DstPort: 2525,
		DNSMode: C.DNSFakeIP,
	})
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()

	// Calling Read() before any Write() must trigger server-first fallback (~200ms) instead of deadlocking forever.
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	_, err = conn.Read(buf)
	if err == nil {
		t.Fatal("expected fallback error when mock listener closed instead of serving REALITY")
	}
	if time.Since(start) >= 1500*time.Millisecond {
		t.Fatalf("Read() deadlocked past server-first timer: elapsed=%v", time.Since(start))
	}
	if accepted.Load() == 0 {
		t.Fatal("expected server-first fallback to initiate REALITY dial")
	}
}

func TestVisionDisableXTLS(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vision.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	srv := gotls.Server(c2, &gotls.Config{
		Certificates: []gotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   gotls.VersionTLS13,
	})
	cli := gotls.Client(c1, &gotls.Config{
		ServerName:         "vision.test",
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
	})
	go func() { _ = srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	uid := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	vc, err := vision.NewConn(cli, cli, uid)
	if err != nil {
		t.Fatalf("vision.NewConn: %v", err)
	}
	vc.DisableXTLS()

	sh := makeUnitServerHelloTLS13()
	vc.FilterTLS(sh)
	if vc.WriterReplaceable() || vc.ReaderReplaceable() {
		t.Fatal("Vision direct copy must stay disabled when DisableXTLS is called")
	}
}

func TestMihomoECHSpliceRegressions(t *testing.T) {
	// 1. WriteBuffer onto *vision.Conn with a 0-headroom buf.New() MUST NOT panic during echModeFallback.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vision-wb.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	srv := gotls.Server(c2, &gotls.Config{
		Certificates: []gotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   gotls.VersionTLS13,
	})
	cli := gotls.Client(c1, &gotls.Config{
		ServerName:         "vision-wb.test",
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
	})
	go func() {
		if err := srv.Handshake(); err != nil {
			return
		}
		tmp := make([]byte, 256)
		_, _ = srv.Read(tmp)
	}()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	uid := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	vc, err := vision.NewConn(cli, cli, uid)
	if err != nil {
		t.Fatalf("vision.NewConn: %v", err)
	}
	v, _ := newTestVlessWithECH(t, "127.0.0.1:443", "wb-secret")
	sc := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "wb.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	sc.finishInit(vc, echModeFallback, nil)
	zeroHeadroom := buf.New()
	_, _ = zeroHeadroom.Write([]byte("payload-0-headroom"))
	if err := sc.WriteBuffer(zeroHeadroom); err != nil {
		t.Fatalf("WriteBuffer with 0-headroom on Vision fallback failed: %v", err)
	}
	_ = sc.Close()

	// 2. Concurrent Close() + Upstream()/Replaceable() race test: Upstream() must stay non-nil once active != nil.
	p1, p2 := net.Pipe()
	defer p2.Close()
	sc2 := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "race.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	sc2.finishInit(p1, echModeSpliced, nil)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if sc2.Upstream() == nil {
				t.Errorf("Upstream() returned nil after active was installed")
				return
			}
			_ = sc2.ReaderReplaceable()
			_ = sc2.WriterReplaceable()
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		_ = sc2.Close()
	}()
	wg.Wait()

	// 3. Post-SH fatal alert circuit breaker test.
	scCB := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "cb.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	b1, b2 := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, b2) }()
	scCB.finishInit(b1, echModeSpliced, nil)
	_, _ = scCB.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 20})
	_ = scCB.Close()
	_ = b2.Close()

	scCB2 := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "cb2.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	c3, c4 := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, c4) }()
	scCB2.finishInit(c3, echModeSpliced, nil)
	_, _ = scCB2.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 20})
	_ = scCB2.Close()
	_ = c4.Close()

	if !v.echCB.isOpen(time.Now()) {
		t.Fatal("expected circuit breaker to open after 2 consecutive post-SH fatal alerts")
	}
	v.echCB.recordSuccess()
	if v.echCB.isOpen(time.Now()) {
		t.Fatal("expected recordSuccess to reset circuit breaker")
	}

	// Encrypted 19B alert + early teardown trips circuit breaker, while 2-record HTTP GET resets it.
	encAlert := append([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 19}, make([]byte, 19)...)
	for i := 0; i < 2; i++ {
		scE := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "enc-cb.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
		e1, e2 := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, e2) }()
		scE.finishInit(e1, echModeSpliced, nil)
		_, _ = scE.Write(encAlert)
		_ = scE.Close()
		_ = e2.Close()
	}
	if !v.echCB.isOpen(time.Now()) {
		t.Fatal("expected circuit breaker to open after 2 encrypted 19B TLS 1.3 alerts")
	}
	v.echCB.recordSuccess()

	finOnly := append([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 69}, make([]byte, 69)...)
	for i := 0; i < 2; i++ {
		scT := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "td-clean.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
		scT.mu.Lock()
		scT.pendingRead = []byte{0x01}
		scT.postSH.splicedAt = time.Now()
		scT.mu.Unlock()
		t1, t2 := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, t2) }()
		scT.finishInit(t1, echModeSpliced, nil)
		_, _ = scT.Read(make([]byte, 1))
		_, _ = scT.Write(finOnly)
		_ = scT.Close()
		_ = t2.Close()
	}
	if v.echCB.isOpen(time.Now()) {
		t.Fatal("clean TLS 1.3 Finished-only preconnect teardown must NOT open circuit breaker")
	}

	// Incomplete post-SH teardown before Client Finished (<40B uplink, e.g. CCS-only abort) trips circuit breaker.
	ccsOnly := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
	for i := 0; i < 2; i++ {
		scT := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "td-cb.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
		scT.mu.Lock()
		scT.pendingRead = []byte{0x01}
		scT.postSH.splicedAt = time.Now()
		scT.mu.Unlock()
		t1, t2 := net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, t2) }()
		scT.finishInit(t1, echModeSpliced, nil)
		_, _ = scT.Read(make([]byte, 1))
		_, _ = scT.Write(ccsOnly)
		_ = scT.Close()
		_ = t2.Close()
	}
	if !v.echCB.isOpen(time.Now()) {
		t.Fatal("expected circuit breaker to open after 2 incomplete post-SH teardowns (<40B)")
	}
	v.echCB.recordSuccess()

	httpGetRec := append([]byte{0x17, 0x03, 0x03, 0x00, 60}, make([]byte, 60)...)
	scOK := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "ok-cb.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	o1, o2 := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, o2) }()
	scOK.finishInit(o1, echModeSpliced, nil)
	_, _ = scOK.Write(finOnly)
	_, _ = scOK.Write(httpGetRec)
	if !scOK.WriterReplaceable() {
		t.Fatal("expected WriterReplaceable true after 2nd 0x17 HTTP GET record settled")
	}
	_ = scOK.Close()
	_ = o2.Close()

	// 4. CloseWrite() in echModePending, echModeSpliced, and echModeFallback.
	scPendingCW := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "cw-pending.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	if err := scPendingCW.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite in echModePending failed: %v", err)
	}
	if _, rErr := scPendingCW.Read(make([]byte, 1)); rErr == nil {
		t.Fatal("expected closed error after CloseWrite on empty pending conn")
	}

	splicedInner1, splicedInner2 := net.Pipe()
	defer splicedInner2.Close()
	cwWrap := &testCloseWriteConn{Conn: splicedInner1}
	scSplicedCW := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "cw-spliced.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	scSplicedCW.finishInit(cwWrap, echModeSpliced, nil)
	if err := scSplicedCW.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite in echModeSpliced failed: %v", err)
	}
	if !cwWrap.cwCalled {
		t.Fatal("expected CloseWrite in echModeSpliced to call underlying CloseWrite()")
	}
	_ = scSplicedCW.Close()

	fb1, fb2 := net.Pipe()
	defer fb2.Close()
	scFallbackCW := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "cw-fb.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	scFallbackCW.finishInit(fb1, echModeFallback, nil)
	if err := scFallbackCW.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite in echModeFallback failed: %v", err)
	}
	if _, err := fb2.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected fallback active conn to be closed on CloseWrite")
	}
}

type testCloseWriteConn struct {
	net.Conn
	cwCalled bool
}

func (c *testCloseWriteConn) CloseWrite() error {
	c.cwCalled = true
	return nil
}

func TestMihomoKnownNonTLSPortAndBackoff(t *testing.T) {
	for _, port := range []uint16{22, 80, 587, 3306, 6379} {
		if !isKnownNonTLSPort(port) {
			t.Fatalf("expected port %d in non-TLS bypass set", port)
		}
	}
	for _, port := range []uint16{443, 8443, 2525} {
		if isKnownNonTLSPort(port) {
			t.Fatalf("did not expect port %d in non-TLS bypass set", port)
		}
	}

	c := newECHNonTLS13Cache(30 * time.Second)
	k := echNonTLS13Key{atyp: tlsC.ECHAtypDomain, addr: "backoff.test", port: 443}
	now := time.Now()
	if c.has(k, now) {
		t.Fatal("expected empty cache to return false")
	}
	c.markBackoff(k, now)
	if !c.has(k, now.Add(29*time.Second)) {
		t.Fatal("expected 1st backoff TTL = 30s")
	}
	c.markBackoff(k, now.Add(31*time.Second))
	if !c.has(k, now.Add(90*time.Second)) {
		t.Fatal("expected 2nd backoff TTL = 60s")
	}
	c.clear(k)
	if c.has(k, now.Add(40*time.Second)) {
		t.Fatal("expected clear() to reset cache entry")
	}
}

func TestMihomoVisionNewConnNoXTLS(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uid := uuid.Must(uuid.FromString("22222222-2222-2222-2222-222222222222"))
	vc := vision.NewConnNoXTLS(c1, uid)
	if vc.WriterReplaceable() || vc.ReaderReplaceable() {
		t.Fatal("expected Vision filtering active before CommandPaddingEnd")
	}

	readErr := make(chan error, 1)
	go func() {
		b := make([]byte, 64)
		n, rErr := vc.Read(b)
		if rErr != nil {
			readErr <- rErr
			return
		}
		if string(b[:n]) != "origin-sh-0.5rtt" {
			readErr <- bytes.ErrTooLarge
			return
		}
		readErr <- nil
	}()

	// Server writes Vision header: 16B UUID + cmd=0x01(CommandPaddingEnd) + len=16 + pad=4 + data + pad + raw tail.
	payload := []byte("origin-sh-0.5rtt")
	frame := make([]byte, 0, 16+5+len(payload)+4+2)
	frame = append(frame, uid.Bytes()...)
	frame = append(frame, 0x01, 0, byte(len(payload)), 0, 4)
	frame = append(frame, payload...)
	frame = append(frame, 0, 0, 0, 0)
	frame = append(frame, []byte("ok")...)
	writeDone := make(chan error, 1)
	go func() {
		_, wErr := c2.Write(frame)
		writeDone <- wErr
	}()
	if err := <-readErr; err != nil {
		t.Fatalf("Vision NewConnNoXTLS Read: %v", err)
	}
	b2 := make([]byte, 8)
	n, rErr := vc.Read(b2)
	if rErr != nil || string(b2[:n]) != "ok" {
		t.Fatalf("Vision NewConnNoXTLS post-padding Read: %q err=%v", string(b2[:n]), rErr)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("Vision pipe write: %v", err)
	}

	// Reject commandPaddingDirect (0x02) when NewConnNoXTLS is used.
	d1, d2 := net.Pipe()
	defer d1.Close()
	defer d2.Close()
	vcDir := vision.NewConnNoXTLS(d1, uid)
	dirFrame := append([]byte(nil), uid.Bytes()...)
	dirFrame = append(dirFrame, 0x02, 0, 0, 0, 0)
	go func() { _, _ = d2.Write(dirFrame) }()
	if _, dErr := vcDir.Read(make([]byte, 16)); dErr == nil {
		t.Fatal("expected NewConnNoXTLS to reject commandPaddingDirect")
	}

	// Unwrap padding (CommandPaddingEnd) on TLS 1.0, coalesced CCS+AppData, and non-TLS writes.
	for _, sample := range [][]byte{
		{0x17, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5},
		{0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5},
		[]byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
	} {
		p1, p2 := net.Pipe()
		vcW := vision.NewConnNoXTLS(p1, uid)
		go func() { _, _ = io.Copy(io.Discard, p2) }()
		if _, wErr := vcW.Write(sample); wErr != nil {
			t.Fatalf("Write sample: %v", wErr)
		}
		if !vcW.WriterReplaceable() {
			t.Fatalf("expected WriterReplaceable() true after sample %x", sample[:minInt6(len(sample), 8)])
		}
		_ = p1.Close()
		_ = p2.Close()
	}

	// Half-close (CloseWrite) on in-place upgraded fallback MUST call WriteCloser.CloseWrite(), NOT active.Close().
	v, _ := newTestVlessWithECH(t, "127.0.0.1:12345", "closewrite-secret")
	hc1, hc2 := net.Pipe()
	defer hc2.Close()
	cwActive := &testCloseWriteConn{Conn: hc1}
	scInPlace := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "cw-inplace.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	scInPlace.finishInit(cwActive, echModeFallback, nil)
	if err := scInPlace.CloseWrite(); err != nil {
		t.Fatalf("echSpliceConn CloseWrite on upgraded fallback failed: %v", err)
	}
	if !cwActive.cwCalled {
		t.Fatal("expected echSpliceConn.CloseWrite to propagate CloseWrite() instead of hard closing")
	}

	// First SetReadDeadline() call on echSpliceConn MUST unblock Read() immediately.
	scDL := newECHSpliceConn(v, &C.Metadata{NetWork: C.TCP, Host: "dl.test", DstPort: 443}, tlsC.ECHSpliceTarget{}, echNonTLS13Key{}, "cover.example.com")
	scDL.mu.Lock()
	scDL.mode = echModeActivating // avoid triggering server-first fallback timer
	scDL.mu.Unlock()
	rDone := make(chan error, 1)
	go func() {
		_, rErr := scDL.Read(make([]byte, 8))
		rDone <- rErr
	}()
	time.Sleep(20 * time.Millisecond)
	_ = scDL.SetReadDeadline(time.Unix(1, 0))
	select {
	case rErr := <-rDone:
		if rErr == nil {
			t.Fatal("expected deadline error")
		}
	case <-time.After(400 * time.Millisecond):
		t.Fatal("Read() ignored first SetReadDeadline() call")
	}
	_ = scDL.Close()
}

func minInt6(a, b int) int {
	if a < b {
		return a
	}
	return b
}
