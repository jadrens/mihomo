package outbound

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/quicvarint"
	"github.com/metacubex/tls"
)

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

type testHy2ZeroRTTServer struct {
	auth         string
	ln           *quic.EarlyListener
	tr           *quic.Transport
	pc           net.PacketConn
	zeroRTTCount atomic.Int32
}

func startTestHy2ZeroRTTServer(t *testing.T, auth string) *testHy2ZeroRTTServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{generateSelfSignedCert(t)},
		NextProtos:   []string{http3.NextProtoH3},
	}
	_, _ = tlsConf.DecryptTicket(nil, tls.ConnectionState{})
	quicConf := &quic.Config{
		Allow0RTT:       true,
		EnableDatagrams: true,
		MaxIdleTimeout:  30 * time.Second,
	}
	tr := &quic.Transport{Conn: pc}
	ln, err := tr.ListenEarly(tlsConf, quicConf)
	if err != nil {
		_ = pc.Close()
		t.Fatal(err)
	}
	s := &testHy2ZeroRTTServer{
		auth: auth,
		ln:   ln,
		tr:   tr,
		pc:   pc,
	}
	go s.acceptLoop()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = tr.Close()
		_ = pc.Close()
	})
	return s
}

func (s *testHy2ZeroRTTServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *testHy2ZeroRTTServer) handleConn(conn *quic.Conn) {
	defer conn.CloseWithError(0, "")
	var authOK atomic.Bool
	authReady := make(chan struct{})
	var authOnce sync.Once

	go func() {
		<-conn.HandshakeComplete()
		if conn.ConnectionState().Used0RTT {
			s.zeroRTTCount.Add(1)
		}
	}()

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/auth" && r.Header.Get("Hysteria-Auth") == s.auth {
			authOK.Store(true)
			authOnce.Do(func() { close(authReady) })
			w.Header().Set("Hysteria-UDP", "true")
			w.Header().Set("Hysteria-CC-RX", "0")
			w.WriteHeader(233)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	h3s := http3.Server{
		Handler: mux,
		StreamDispatcher: func(ft http3.FrameType, stream *quic.Stream, err error) (bool, error) {
			if err != nil || ft != 0x401 {
				return false, nil
			}
			go func() {
				defer stream.Close()
				if !authOK.Load() {
					select {
					case <-authReady:
					case <-conn.Context().Done():
						return
					case <-time.After(5 * time.Second):
						return
					}
				}
				// StreamDispatcher only peeks frame type 0x401; consume frame type, addr, and padding, then echo payload.
				r := quicvarint.NewReader(stream)
				if _, err := quicvarint.Read(r); err != nil {
					return
				}
				addrLen, err := quicvarint.Read(r)
				if err != nil {
					return
				}
				if _, err := io.ReadFull(stream, make([]byte, addrLen)); err != nil {
					return
				}
				padLen, err := quicvarint.Read(r)
				if err != nil {
					return
				}
				if padLen > 0 {
					if _, err := io.ReadFull(stream, make([]byte, padLen)); err != nil {
						return
					}
				}
				// Send Hysteria2 TCP response: status=0x00, msgLen=0, padLen=0
				_, _ = stream.Write([]byte{0x00, 0x00, 0x00})
				buf := make([]byte, 256)
				n, _ := stream.Read(buf)
				if n > 0 {
					_, _ = stream.Write(buf[:n])
				}
			}()
			return true, nil
		},
	}
	_ = h3s.ServeQUICConn(conn)
}

func TestHysteria2EnableZeroRTT(t *testing.T) {
	const pass = "mihomo-0rtt-pass"
	srv := startTestHy2ZeroRTTServer(t, pass)
	addr := srv.ln.Addr().(*net.UDPAddr)

	meta := &C.Metadata{
		Host:    "example.com",
		DstPort: 443,
	}

	t.Run("EnableZeroRTTTrue", func(t *testing.T) {
		hy2, err := NewHysteria2(Hysteria2Option{
			Name:           "hy2-0rtt",
			Server:         "127.0.0.1",
			Port:           addr.Port,
			Password:       pass,
			SNI:            "localhost",
			SkipCertVerify: true,
			EnableZeroRTT:  true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer hy2.Close()

		// 1st connection: cold 1-RTT handshake, caches TLS 1.3 session ticket.
		c1, err := hy2.DialContext(context.Background(), meta)
		if err != nil {
			t.Fatalf("cold dial failed: %v", err)
		}
		if _, err := c1.Write([]byte("hello-1")); err != nil {
			t.Fatalf("cold write failed: %v", err)
		}
		buf := make([]byte, 64)
		n, err := c1.Read(buf)
		if err != nil && !(err == io.EOF && n > 0) {
			t.Fatalf("cold read failed: %v", err)
		}
		if string(buf[:n]) != "hello-1" {
			t.Fatalf("cold echo mismatch: got %q", string(buf[:n]))
		}
		_ = c1.Close()

		time.Sleep(50 * time.Millisecond)

		// Force close active QUIC connection so next DialContext reconnects using cached session ticket.
		_ = hy2.client.CloseWithError(context.Canceled)

		c2, err := hy2.DialContext(context.Background(), meta)
		if err != nil {
			t.Fatalf("0-RTT dial failed: %v", err)
		}
		if _, err := c2.Write([]byte("hello-0rtt")); err != nil {
			t.Fatalf("0-RTT write failed: %v", err)
		}
		n, err = c2.Read(buf)
		if err != nil && !(err == io.EOF && n > 0) {
			t.Fatalf("0-RTT read failed: %v", err)
		}
		if string(buf[:n]) != "hello-0rtt" {
			t.Fatalf("0-RTT echo mismatch: got %q", string(buf[:n]))
		}
		_ = c2.Close()

		time.Sleep(50 * time.Millisecond)
		if srv.zeroRTTCount.Load() < 1 {
			t.Fatalf("expected server to observe at least one Used0RTT=true connection, got %d", srv.zeroRTTCount.Load())
		}
	})

	t.Run("EnableZeroRTTFalse", func(t *testing.T) {
		before := srv.zeroRTTCount.Load()
		hy2, err := NewHysteria2(Hysteria2Option{
			Name:           "hy2-std",
			Server:         "127.0.0.1",
			Port:           addr.Port,
			Password:       pass,
			SNI:            "localhost",
			SkipCertVerify: true,
			EnableZeroRTT:  false,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer hy2.Close()

		c1, err := hy2.DialContext(context.Background(), meta)
		if err != nil {
			t.Fatalf("std dial 1 failed: %v", err)
		}
		if _, err := c1.Write([]byte("std-1")); err != nil {
			t.Fatalf("std write 1 failed: %v", err)
		}
		buf := make([]byte, 64)
		n, err := c1.Read(buf)
		if err != nil && !(err == io.EOF && n > 0) {
			t.Fatalf("std read 1 failed: %v", err)
		}
		if string(buf[:n]) != "std-1" {
			t.Fatalf("std echo 1 mismatch: got %q", string(buf[:n]))
		}
		_ = c1.Close()

		time.Sleep(50 * time.Millisecond)
		_ = hy2.client.CloseWithError(context.Canceled)

		c2, err := hy2.DialContext(context.Background(), meta)
		if err != nil {
			t.Fatalf("std dial 2 failed: %v", err)
		}
		if _, err := c2.Write([]byte("std-2")); err != nil {
			t.Fatalf("std write 2 failed: %v", err)
		}
		n, err = c2.Read(buf)
		if err != nil && !(err == io.EOF && n > 0) {
			t.Fatalf("std read 2 failed: %v", err)
		}
		if string(buf[:n]) != "std-2" {
			t.Fatalf("std echo 2 mismatch: got %q", string(buf[:n]))
		}
		_ = c2.Close()

		time.Sleep(50 * time.Millisecond)
		if srv.zeroRTTCount.Load() != before {
			t.Fatalf("expected no 0-RTT connection when enable-zero-rtt=false, got delta=%d", srv.zeroRTTCount.Load()-before)
		}
	})
}
