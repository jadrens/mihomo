package vless

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	M "github.com/metacubex/sing/common/metadata"
)

func TestXUDPConnRoundTripAndFirstWriteRelease(t *testing.T) {
	// Verify vless.Conn.WriteBuffer releases initial caller buffer even when !vc.sent.
	c1, c2 := net.Pipe()
	go func() {
		_, _ = io.Copy(io.Discard, c2)
	}()
	vc := &Conn{
		ExtendedConn: N.NewExtendedConn(c1),
		id:           uuid.Must(uuid.NewV4()),
		dst:          &DstAddr{AddrType: AtypIPv4, Addr: []byte{127, 0, 0, 1}, Port: 443},
	}
	firstBuf := buf.NewPacket()
	firstBuf.Write([]byte("hello"))
	if err := vc.WriteBuffer(firstBuf); err != nil {
		t.Fatalf("first WriteBuffer failed: %v", err)
	}
	if firstBuf.Len() != 0 {
		t.Fatalf("expected consumed first buffer to be released/reset, len=%d", firstBuf.Len())
	}
	_ = c1.Close()
	_ = c2.Close()

	// Verify XUDPConn frame wire format matches StatusNew + StatusKeep + Pool WaitReadFrom.
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	globalID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	defaultDst := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	xu := NewXUDPConn(clientConn, globalID, defaultDst)

	errCh := make(chan error, 1)
	go func() {
		hdr := make([]byte, 256)
		// Read StatusNew frame sent by WriteTo.
		if _, err := io.ReadFull(serverConn, hdr[:2]); err != nil {
			errCh <- err
			return
		}
		metaLen := int(hdr[0])<<8 | int(hdr[1])
		if _, err := io.ReadFull(serverConn, hdr[2:2+metaLen+2]); err != nil {
			errCh <- err
			return
		}
		if hdr[4] != xudpStatusNew || hdr[5] != xudpOptionData {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		payLen := int(hdr[2+metaLen])<<8 | int(hdr[2+metaLen+1])
		payload := make([]byte, payLen)
		if _, err := io.ReadFull(serverConn, payload); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(payload, []byte("dns-query")) {
			errCh <- io.ErrShortWrite
			return
		}

		// Send StatusKeepAlive followed by StatusKeep response back to client.
		keepAlive := []byte{0x00, 0x04, 0x00, 0x00, xudpStatusKeepAlive, 0x00}
		if _, err := serverConn.Write(keepAlive); err != nil {
			errCh <- err
			return
		}
		reply := []byte{
			0x00, 0x0c, // metaLen = 12 (4 base + 1 net + 2 port + 1 atyp + 4 ipv4)
			0x00, 0x00, xudpStatusKeep, xudpOptionData,
			xudpNetworkUDP,
			0x00, 53, 0x01, 1, 1, 1, 1,
			0x00, 0x04, 'p', 'o', 'n', 'g',
		}
		_, err := serverConn.Write(reply)
		errCh <- err
	}()

	if _, err := xu.WriteTo([]byte("dns-query"), M.Socksaddr{Fqdn: "dns.google", Port: 53}); err != nil {
		t.Fatalf("XUDP WriteTo: %v", err)
	}
	data, put, addr, err := xu.WaitReadFrom()
	if err != nil {
		t.Fatalf("XUDP WaitReadFrom: %v", err)
	}
	if string(data) != "pong" {
		t.Fatalf("expected pong, got %q", string(data))
	}
	if put != nil {
		put()
	}
	if ua, ok := addr.(*net.UDPAddr); !ok || ua.String() != "1.1.1.1:53" {
		t.Fatalf("unexpected addr %v", addr)
	}
	if srvErr := <-errCh; srvErr != nil {
		t.Fatalf("server goroutine error: %v", srvErr)
	}
}

func BenchmarkMihomoXUDPPacketWrite(b *testing.B) {
	xu := &XUDPConn{
		Conn:        ioDiscardConn{},
		rAddr:       &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53},
		globalID:    [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		hasGlobalID: true,
	}
	payload := []byte("benchmark-udp-payload-123456")
	dst := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := xu.WriteTo(payload, dst); err != nil {
			b.Fatal(err)
		}
	}
}

type ioDiscardConn struct{ net.Conn }

func (ioDiscardConn) Write(p []byte) (int, error) { return len(p), nil }
