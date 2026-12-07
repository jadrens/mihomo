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
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/component/resolver"
	tlsC "github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/vless/vision"
)

type mockFakeIPEnhancer struct {
	fakeIP bool
	prefix netip.Prefix
}

func (m *mockFakeIPEnhancer) FakeIPEnabled() bool                    { return m.fakeIP }
func (m *mockFakeIPEnhancer) MappingEnabled() bool                   { return m.fakeIP }
func (m *mockFakeIPEnhancer) IsFakeIP(ip netip.Addr) bool            { return m.fakeIP && m.prefix.Contains(ip.Unmap()) }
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
	// Minimal well-formed ServerHello + SupportedVersions(0x0304) so ECH server simulation returns >0 bytes.
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32))
	body.WriteByte(32)
	body.Write(make([]byte, 32))
	body.Write([]byte{0x13, 0x01, 0x00})
	// Extensions: supported_versions (0x002b, len 2, 0x0304)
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
	// Quick scan for ECH extension 0xfe0d after cipher suites + compression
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
	for len(extBytes) >= 4 {
		typ := binary.BigEndian.Uint16(extBytes[0:2])
		dLen := int(binary.BigEndian.Uint16(extBytes[2:4]))
		data := extBytes[4 : 4+dLen]
		if typ == 0xfe0d {
			ephPub, err := ecdh.X25519().NewPublicKey(data[8:40])
			if err != nil {
				t.Fatal(err)
			}
			shared, err := priv.ECDH(ephPub)
			if err != nil {
				t.Fatal(err)
			}
			sh := sha256.New()
			sh.Write([]byte("reality-ech-splice-v1"))
			sh.Write([]byte(secret))
			salt := sh.Sum(nil)
			prkMac := hmac.New(sha256.New, salt)
			prkMac.Write(shared)
			prk := prkMac.Sum(nil)
			var info bytes.Buffer
			info.WriteString("reality-ech-splice-v1")
			info.Write(data[8:40])
			info.Write(priv.PublicKey().Bytes())
			info.Write(data[0:8])
			t1Mac := hmac.New(sha256.New, prk)
			t1Mac.Write(info.Bytes())
			t1Mac.Write([]byte{0x01})
			t1 := t1Mac.Sum(nil)
			t2Mac := hmac.New(sha256.New, prk)
			t2Mac.Write(t1)
			t2Mac.Write(info.Bytes())
			t2Mac.Write([]byte{0x02})
			t2 := t2Mac.Sum(nil)
			block, _ := aes.NewCipher(t1)
			gcm, _ := cipher.NewGCM(block)
			aad := append([]byte(expectedCoverSNI), 0x00)
			aad = append(aad, data[0:8]...)
			pLen := int(binary.BigEndian.Uint16(data[40:42]))
			if _, err := gcm.Open(nil, t2[:12], data[42:42+pLen], aad); err != nil {
				t.Fatalf("failed to decrypt outer ECH payload: %v", err)
			}
			return
		}
		extBytes = extBytes[4+dLen:]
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
			ECHSpliceSecret: secret,
		},
	})
	if err != nil {
		t.Fatalf("NewVless: %v", err)
	}
	return v, priv
}

func TestVlessECHSpliceRequiresFakeIP(t *testing.T) {
	v, _ := newTestVlessWithECH(t, "127.0.0.1:12345", "sec-1")

	withMockEnhancer(t, &mockFakeIPEnhancer{fakeIP: false})
	if _, ok, _ := v.resolveECHSpliceTarget(&C.Metadata{Host: "example.com", DstPort: 443}); ok {
		t.Fatal("expected FakeIP disabled to reject ECH splice")
	}

	withMockEnhancer(t, &mockFakeIPEnhancer{fakeIP: true, prefix: netip.MustParsePrefix("198.18.0.0/15")})
	if _, ok, _ := v.resolveECHSpliceTarget(&C.Metadata{
		Host:    "example.com",
		DstPort: 443,
		DNSMode: C.DNSMapping,
	}); ok {
		t.Fatal("expected redir-host DNSMapping to reject ECH splice")
	}
	if _, ok, _ := v.resolveECHSpliceTarget(&C.Metadata{
		DstIP:   netip.MustParseAddr("198.18.0.5"),
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	}); ok {
		t.Fatal("expected unresolved FakeIP without Host to be rejected")
	}
	target, ok, reason := v.resolveECHSpliceTarget(&C.Metadata{
		Host:    "www.google.com",
		DstPort: 443,
		DNSMode: C.DNSFakeIP,
	})
	if !ok || target.AddrType != tlsC.ECHAtypDomain || target.Domain != "www.google.com" {
		t.Fatalf("unexpected resolve result ok=%v target=%+v reason=%s", ok, target, reason)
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
				buf := make([]byte, 8192)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				rec := append([]byte(nil), buf[:n]...)
				mu.Lock()
				curMode := mode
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
					// Simulate target non-TLS1.3: return 0 downstream bytes and close.
					return
				}
			}(c)
		}
	}()

	// 1. Successful TLS 1.3 ECH-Splice connection.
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
	resp := make([]byte, 128)
	n, err := conn13.Read(resp)
	if err != nil || n == 0 {
		t.Fatalf("Read ServerHello: %v", err)
	}
	_, _ = conn13.Write([]byte("app-data"))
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
	if !v.nonTLS13.has(key12, time.Now()) {
		t.Fatalf("expected %s to be cached in nonTLS13 after 0-byte splice abort", key12)
	}

	mu.Lock()
	numAttempts := len(attempts)
	mu.Unlock()
	// Attempt 1 = masked ECH splice, Attempt 2 = fallback REALITY handshake!
	if numAttempts < 2 {
		t.Fatalf("expected at least 2 wire attempts (splice + REALITY fallback), got %d", numAttempts)
	}
}

func TestVisionDisableXTLS(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Create a minimal TLS 1.3 *gotls.Conn so vision.NewConn inspects it cleanly.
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

	// Calling FilterTLS with a TLS 1.3 ServerHello must NOT enable XTLS once disabled.
	sh := makeUnitServerHelloTLS13()
	vc.FilterTLS(sh)
	if vc.WriterReplaceable() || vc.ReaderReplaceable() {
		t.Fatal("Vision direct copy must stay disabled when DisableXTLS is called")
	}
}
