package deadline

import (
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func TestPipeDeadlineTimerReuseAndExpiry(t *testing.T) {
	pd := MakePipeDeadline()

	// Refresh multiple times in future without creating leaks or closing prematurely.
	for i := 0; i < 5; i++ {
		pd.Set(time.Now().Add(200 * time.Millisecond))
		select {
		case <-pd.Wait():
			t.Fatalf("unexpected early expiry at iter %d", i)
		default:
		}
	}

	// Disarm with zero time.
	pd.Set(time.Time{})
	time.Sleep(30 * time.Millisecond)
	select {
	case <-pd.Wait():
		t.Fatal("disarmed deadline fired")
	default:
	}

	// Set short future deadline and confirm expiry closes Wait().
	pd.Set(time.Now().Add(20 * time.Millisecond))
	select {
	case <-pd.Wait():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected deadline to expire")
	}

	// Refresh after expiry creates fresh open channel cleanly.
	pd.Set(time.Now().Add(200 * time.Millisecond))
	select {
	case <-pd.Wait():
		t.Fatal("refreshed deadline already closed")
	default:
	}
	pd.Set(time.Now().Add(-time.Second))
	select {
	case <-pd.Wait():
	default:
		t.Fatal("past deadline did not close immediately")
	}
}

type fakeEnhancePacketConn struct {
	ch     chan []byte
	closed chan struct{}
	once   sync.Once
}

func (f *fakeEnhancePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	data, put, addr, err := f.WaitReadFrom()
	if err != nil {
		return 0, nil, err
	}
	n := copy(p, data)
	if put != nil {
		put()
	}
	return n, addr, nil
}

func (f *fakeEnhancePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return len(p), nil
}

func (f *fakeEnhancePacketConn) Close() error {
	f.once.Do(func() {
		close(f.closed)
	})
	return nil
}

func (f *fakeEnhancePacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (f *fakeEnhancePacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeEnhancePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeEnhancePacketConn) SetWriteDeadline(time.Time) error { return nil }

func (f *fakeEnhancePacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	select {
	case <-f.closed:
		return nil, nil, nil, net.ErrClosed
	case b := <-f.ch:
		return b, func() {}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}, nil
	}
}

func TestEnhancePacketConnSingleWorkerTimeoutAndClose(t *testing.T) {
	raw := &fakeEnhancePacketConn{
		ch:     make(chan []byte, 4),
		closed: make(chan struct{}),
	}
	epc := NewEnhancePacketConn(raw)
	defer epc.Close()

	// Deadline expires cleanly on first WaitReadFrom while worker stays alive for later packet.
	_ = epc.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	_, _, _, err := epc.WaitReadFrom()
	if err != os.ErrDeadlineExceeded {
		t.Fatalf("expected ErrDeadlineExceeded, got %v", err)
	}

	raw.ch <- []byte("pong")
	_ = epc.SetReadDeadline(time.Now().Add(time.Second))
	data, put, _, err := epc.WaitReadFrom()
	if err != nil {
		t.Fatalf("WaitReadFrom after timeout: %v", err)
	}
	if string(data) != "pong" {
		t.Fatalf("payload mismatch: %q", string(data))
	}
	if put != nil {
		put()
	}

	if err := epc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
