package vision

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
)

func TestVisionDirectWritePreservesTLSRecordBoundary(t *testing.T) {
	largeRecord := testTLSRecord(23, 16401)
	smallRecord := testTLSRecord(23, 50)
	mediumRecord := testTLSRecord(23, 5000)
	secondLargeRecord := testTLSRecord(23, 15000)
	coalescedFirst := testTLSRecord(23, 3000)
	coalescedSecond := testTLSRecord(23, 3000)
	coalescedThird := testTLSRecord(23, 14000)

	for _, tc := range []struct {
		name        string
		writes      [][]byte
		wantWrapped []byte
		wantRaw     []byte
	}{
		{
			name:        "large buffer",
			writes:      [][]byte{concatBytes(largeRecord, smallRecord)},
			wantWrapped: largeRecord,
			wantRaw:     smallRecord,
		},
		{
			name:        "multiple reshaped records after switch",
			writes:      [][]byte{concatBytes(mediumRecord, secondLargeRecord)},
			wantWrapped: mediumRecord,
			wantRaw:     secondLargeRecord,
		},
		{
			name:        "coalesced small records before large record",
			writes:      [][]byte{concatBytes(coalescedFirst, coalescedSecond, coalescedThird)},
			wantWrapped: coalescedFirst,
			wantRaw:     concatBytes(coalescedSecond, coalescedThird),
		},
		{
			name: "fragmented header and body",
			writes: func() [][]byte {
				stream := concatBytes(largeRecord, smallRecord)
				return [][]byte{stream[:3], stream[3:4096], stream[4096:]}
			}(),
			wantWrapped: largeRecord,
			wantRaw:     smallRecord,
		},
		{
			name:        "later write starts on record boundary",
			writes:      [][]byte{largeRecord, smallRecord},
			wantWrapped: largeRecord,
			wantRaw:     smallRecord,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outer, raw := new(visionTestConn), new(visionTestConn)
			vc := newTestVisionConn(outer, raw)
			for _, write := range tc.writes {
				writeTestVisionBuffer(t, vc, write)
			}

			wrapped, commands := unpackVisionWire(t, outer.output.Bytes())
			if len(commands) == 0 || commands[len(commands)-1] != commandPaddingDirect {
				t.Fatalf("commands = %v, want trailing commandPaddingDirect", commands)
			}
			for _, cmd := range commands[:len(commands)-1] {
				if cmd != commandPaddingContinue {
					t.Fatalf("unexpected intermediate command %d in %v", cmd, commands)
				}
			}
			if !bytes.Equal(wrapped, tc.wantWrapped) {
				t.Fatalf("wrapped %d bytes, want %d", len(wrapped), len(tc.wantWrapped))
			}
			if !bytes.Equal(raw.output.Bytes(), tc.wantRaw) {
				t.Fatalf("raw writer got %d bytes, want %d", raw.output.Len(), len(tc.wantRaw))
			}
		})
	}
}

func TestTLSRecordBoundaryUsesRecordLengths(t *testing.T) {
	handshake := testTLSRecord(22, 50)
	handshake[2] = 1 // TLS 1.0 legacy record version in ClientHello.
	record := testTLSRecord(23, 500)
	copy(record[200:], testTLSRecord(23, 20)) // Header-shaped bytes inside a record.

	var boundary tlsRecordBoundary
	allowDirect := true
	if got := boundary.consume(handshake, &allowDirect); got != 0 {
		t.Fatalf("cut inside the handshake at %d", got)
	}
	if allowDirect {
		t.Fatal("handshake record allowed direct switch in the same write")
	}
	allowDirect = true
	if got := boundary.consume(record[:200], &allowDirect); got != 0 {
		t.Fatalf("cut inside an incomplete record at %d", got)
	}
	if got := boundary.consume(record[200:], &allowDirect); got != len(record)-200 {
		t.Fatalf("cut at %d, want %d", got, len(record)-200)
	}
}

func TestVisionHandshakeFlightStaysPadded(t *testing.T) {
	serverHello := testTLSRecord(22, 128)
	ccs := testTLSRecord(20, 1)
	encryptedExtensions := testTLSRecord(23, 128)
	certificate := testTLSRecord(23, 9000)
	finished := testTLSRecord(23, 64)

	appData1 := testTLSRecord(23, 5000)
	appData2 := testTLSRecord(23, 50)

	for _, tc := range []struct {
		name   string
		flight []byte
	}{
		{
			name:   "server handshake flight across reshaped buffers",
			flight: concatBytes(serverHello, ccs, encryptedExtensions, certificate, finished),
		},
		{
			name:   "client ccs and finished",
			flight: concatBytes(ccs, finished),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outer, raw := new(visionTestConn), new(visionTestConn)
			vc := newTestVisionConn(outer, raw)

			writeTestVisionBuffer(t, vc, tc.flight)
			if vc.writeDirect.Load() || !vc.writeFilterApplicationData.Load() {
				t.Fatalf("handshake flight triggered premature switch: writeDirect=%v writeFilterApplicationData=%v",
					vc.writeDirect.Load(), vc.writeFilterApplicationData.Load())
			}
			if raw.output.Len() != 0 {
				t.Fatalf("raw writer received %d bytes during handshake flight", raw.output.Len())
			}

			writeTestVisionBuffer(t, vc, concatBytes(appData1, appData2))

			wrapped, commands := unpackVisionWire(t, outer.output.Bytes())
			if len(commands) < 2 || commands[len(commands)-1] != commandPaddingDirect {
				t.Fatalf("commands = %v, want continue(s) followed by commandPaddingDirect", commands)
			}
			for _, cmd := range commands[:len(commands)-1] {
				if cmd != commandPaddingContinue {
					t.Fatalf("unexpected pre-direct command %d in %v", cmd, commands)
				}
			}
			wantWrapped := concatBytes(tc.flight, appData1)
			if !bytes.Equal(wrapped, wantWrapped) {
				t.Fatalf("wrapped %d bytes, want %d", len(wrapped), len(wantWrapped))
			}
			if !bytes.Equal(raw.output.Bytes(), appData2) {
				t.Fatalf("raw writer got %d bytes, want %d", raw.output.Len(), len(appData2))
			}
		})
	}
}

func TestVisionInvalidInnerStreamEndsPaddingWithoutDirect(t *testing.T) {
	outer, raw := new(visionTestConn), new(visionTestConn)
	vc := newTestVisionConn(outer, raw)

	first := []byte("not a valid tls record payload")
	second := []byte("following unpadded outer payload")
	writeTestVisionBuffer(t, vc, first)
	if vc.writeDirect.Load() || vc.writeFilterApplicationData.Load() {
		t.Fatalf("unexpected state after invalid stream: writeDirect=%v writeFilterApplicationData=%v",
			vc.writeDirect.Load(), vc.writeFilterApplicationData.Load())
	}
	writeTestVisionBuffer(t, vc, second)

	wire := outer.output.Bytes()
	if len(wire) < 5 {
		t.Fatal("missing Vision header")
	}
	contentSize := int(binary.BigEndian.Uint16(wire[1:3]))
	paddingSize := int(binary.BigEndian.Uint16(wire[3:5]))
	blockSize := 5 + contentSize + paddingSize
	if wire[0] != commandPaddingEnd || blockSize > len(wire) {
		t.Fatalf("first block command=%d blockSize=%d total=%d", wire[0], blockSize, len(wire))
	}
	if !bytes.Equal(wire[5:5+contentSize], first) {
		t.Fatalf("first payload = %q, want %q", wire[5:5+contentSize], first)
	}
	if !bytes.Equal(wire[blockSize:], second) {
		t.Fatalf("trailing outer payload = %q, want %q", wire[blockSize:], second)
	}
	if raw.output.Len() != 0 {
		t.Fatalf("raw writer unexpectedly received %d bytes", raw.output.Len())
	}
}

func newTestVisionConn(outer, raw net.Conn) *Conn {
	vc := &Conn{
		Conn:           outer,
		ExtendedWriter: N.NewExtendedWriter(outer),
		netConn:        raw,
		closeCh:        make(chan struct{}),
	}
	vc.isTLS.Store(true)
	vc.isTLS12orAbove.Store(true)
	vc.enableXTLS.Store(true)
	vc.writeFilterApplicationData.Store(true)
	return vc
}

func writeTestVisionBuffer(t *testing.T, vc *Conn, data []byte) {
	t.Helper()
	buffer := N.NewReadWaitOptions(nil, vc).NewBuffer()
	if _, err := buffer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := vc.WriteBuffer(buffer); err != nil {
		t.Fatal(err)
	}
}

func unpackVisionWire(t *testing.T, wire []byte) (wrapped []byte, commands []byte) {
	t.Helper()
	for len(wire) > 0 {
		if len(wire) < 5 {
			t.Fatal("truncated Vision header")
		}
		cmd := wire[0]
		contentSize := int(binary.BigEndian.Uint16(wire[1:3]))
		paddingSize := int(binary.BigEndian.Uint16(wire[3:5]))
		blockSize := 5 + contentSize + paddingSize
		if blockSize > len(wire) {
			t.Fatal("truncated Vision block")
		}
		wrapped = append(wrapped, wire[5:5+contentSize]...)
		commands = append(commands, cmd)
		if cmd == commandPaddingDirect && blockSize != len(wire) {
			t.Fatal("outer write followed the direct command")
		}
		wire = wire[blockSize:]
	}
	return wrapped, commands
}

func concatBytes(slices ...[]byte) []byte {
	var out []byte
	for _, s := range slices {
		out = append(out, s...)
	}
	return out
}

func testTLSRecord(recordType byte, payloadSize int) []byte {
	record := bytes.Repeat([]byte{0x41}, 5+payloadSize)
	record[0], record[1], record[2] = recordType, 3, 3
	binary.BigEndian.PutUint16(record[3:5], uint16(payloadSize))
	return record
}

type visionTestConn struct {
	net.Conn
	output bytes.Buffer
}

func (c *visionTestConn) Write(p []byte) (int, error) {
	return c.output.Write(p)
}

func (c *visionTestConn) Close() error {
	return nil
}

type closeTrackConn struct {
	net.Conn
	closed bool
}

func (c *closeTrackConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *closeTrackConn) Read(p []byte) (int, error)  { return 0, nil }
func (c *closeTrackConn) Close() error {
	c.closed = true
	return nil
}

func TestVisionCommandPaddingEndUnwrapAndCloseNotify(t *testing.T) {
	outer := &closeTrackConn{}
	raw := &closeTrackConn{}
	vc := &Conn{
		Conn:           outer,
		netConn:        raw,
		ExtendedReader: N.NewExtendedReader(outer),
		ExtendedWriter: N.NewExtendedWriter(outer),
	}
	vc.readProcess.Store(false)
	vc.readLastCommand.Store(uint32(commandPaddingEnd))
	vc.writeFilterApplicationData.Store(false)
	vc.writeDirect.Store(false)

	if !vc.ReaderReplaceable() || !vc.WriterReplaceable() {
		t.Fatal("expected ReaderReplaceable and WriterReplaceable true after commandPaddingEnd")
	}
	if vc.UpstreamReader() != outer || vc.UpstreamWriter() != outer {
		t.Fatal("expected UpstreamReader/UpstreamWriter to point to outer Conn on commandPaddingEnd")
	}
	if vc.RearHeadroom() != 0 {
		t.Fatalf("expected RearHeadroom() == 0 after commandPaddingEnd, got %d", vc.RearHeadroom())
	}
	if err := vc.Close(); err != nil {
		t.Fatal(err)
	}
	if !outer.closed || raw.closed {
		t.Fatalf("expected commandPaddingEnd Close() to close outer TLS (close_notify) instead of raw: outer=%v raw=%v", outer.closed, raw.closed)
	}

	// Conversely, XTLS direct mode bypasses outer close_notify and closes raw netConn.
	outer2 := &closeTrackConn{}
	raw2 := &closeTrackConn{}
	vcDirect := &Conn{
		Conn:    outer2,
		netConn: raw2,
	}
	vcDirect.readProcess.Store(false)
	vcDirect.readLastCommand.Store(uint32(commandPaddingDirect))
	vcDirect.writeFilterApplicationData.Store(false)
	vcDirect.writeDirect.Store(true)
	if vcDirect.UpstreamReader() != raw2 || vcDirect.UpstreamWriter() != raw2 {
		t.Fatal("expected XTLS direct UpstreamReader/Writer to return raw netConn")
	}
	if err := vcDirect.Close(); err != nil {
		t.Fatal(err)
	}
	if outer2.closed || !raw2.closed {
		t.Fatalf("expected direct Close() to close raw netConn directly: outer=%v raw=%v", outer2.closed, raw2.closed)
	}
}

type scriptedReadConn struct {
	net.Conn
	reads []struct {
		data []byte
		err  error
	}
}

func (c *scriptedReadConn) Read(p []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, io.EOF
	}
	step := c.reads[0]
	c.reads = c.reads[1:]
	n := copy(p, step.data)
	return n, step.err
}
func (c *scriptedReadConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *scriptedReadConn) Close() error                { return nil }

func TestVisionConnRound2Regressions(t *testing.T) {
	// 1. ReadBuffer with small buffer preserves timeout/reset error (not io.EOF) when n == 0,
	//    and preserves underlying error alongside partial read when n > 0.
	rc1 := &scriptedReadConn{reads: []struct {
		data []byte
		err  error
	}{
		{data: nil, err: os.ErrDeadlineExceeded},
	}}
	vc1 := &Conn{
		Conn:                 rc1,
		ExtendedReader:       N.NewExtendedReader(rc1),
		readRemainingContent: 500,
	}
	vc1.readProcess.Store(true)
	smallBuf := buf.NewSize(64)
	defer smallBuf.Release()
	if err := vc1.ReadBuffer(smallBuf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadBuffer n=0 err=%v, want os.ErrDeadlineExceeded", err)
	}
	if vc1.readRemainingBuffer != nil {
		t.Fatal("expected readRemainingBuffer to be cleared on n=0 error")
	}

	wantPartialErr := errors.New("partial reset error")
	rc2 := &scriptedReadConn{reads: []struct {
		data []byte
		err  error
	}{
		{data: []byte("0123456789"), err: wantPartialErr},
	}}
	vc2 := &Conn{
		Conn:                 rc2,
		ExtendedReader:       N.NewExtendedReader(rc2),
		readRemainingContent: 500,
	}
	vc2.readProcess.Store(true)
	smallBuf2 := buf.NewSize(64)
	defer smallBuf2.Release()
	if err := vc2.ReadBuffer(smallBuf2); !errors.Is(err, wantPartialErr) || string(smallBuf2.Bytes()) != "0123456789" {
		t.Fatalf("ReadBuffer partial err=%v data=%q, want err=%v data=0123456789", err, string(smallBuf2.Bytes()), wantPartialErr)
	}

	// 2. writeWithScheme on a >28KB unsplit buffer with cutAt < buffer.Len() must not panic in takeBufferPrefix.
	outer, raw := new(visionTestConn), new(visionTestConn)
	vcScheme := newTestVisionConn(outer, raw)
	vcScheme.ExtendedReader = N.NewExtendedReader(outer)
	vcScheme.SetVisionSeed(&SeedConfig{
		Scheme:  []string{"1=100-120"},
		Packets: 2,
	})
	bigTLS := testTLSRecord(23, 16401)
	tailTLS := testTLSRecord(23, 64)
	unsplit := buf.As(concatBytes(bigTLS, tailTLS))
	if err := vcScheme.WriteBuffer(unsplit); err != nil {
		t.Fatalf("WriteBuffer with writeWithScheme large cutAt failed: %v", err)
	}
	wrapped, cmds := unpackVisionWire(t, outer.output.Bytes())
	if len(cmds) == 0 || cmds[len(cmds)-1] != commandPaddingDirect {
		t.Fatalf("cmds = %v, want trailing commandPaddingDirect", cmds)
	}
	if !bytes.Equal(wrapped, bigTLS) || !bytes.Equal(raw.output.Bytes(), tailTLS) {
		t.Fatalf("mismatch wrapped=%d/%d raw=%d/%d", len(wrapped), len(bigTLS), raw.output.Len(), len(tailTLS))
	}

	// 3. Upstream() must return vc.Conn (not raw netConn) while readProcess is still true.
	vcUp := &Conn{Conn: outer, netConn: raw}
	vcUp.readProcess.Store(true)
	vcUp.readLastCommand.Store(uint32(commandPaddingDirect))
	if vcUp.Upstream() != outer {
		t.Fatal("Upstream() returned raw netConn while readProcess is still true")
	}
	vcUp.readProcess.Store(false)
	if vcUp.Upstream() != raw {
		t.Fatal("Upstream() did not return raw netConn after readProcess finished with commandPaddingDirect")
	}

	// 4. ReadBuffer with (n > 0, io.EOF) delivers all bytes cleanly with err == nil first.
	rcEOF := &scriptedReadConn{reads: []struct {
		data []byte
		err  error
	}{
		{data: []byte("final-bytes"), err: io.EOF},
	}}
	vcEOF := &Conn{
		Conn:                 rcEOF,
		ExtendedReader:       N.NewExtendedReader(rcEOF),
		readRemainingContent: 11,
	}
	vcEOF.readProcess.Store(true)
	bufEOF := buf.NewSize(64)
	defer bufEOF.Release()
	if err := vcEOF.ReadBuffer(bufEOF); err != nil || string(bufEOF.Bytes()) != "final-bytes" {
		t.Fatalf("ReadBuffer (n>0, io.EOF) err=%v data=%q, want nil / final-bytes", err, string(bufEOF.Bytes()))
	}

	// 5. ReadBuffer with n > buffer.FreeLen() and non-EOF error drains all chunks before surfacing error.
	wantBigErr := errors.New("trailing reset error")
	bigPayload := bytes.Repeat([]byte("A"), 100)
	rcBig := &scriptedReadConn{reads: []struct {
		data []byte
		err  error
	}{
		{data: bigPayload, err: wantBigErr},
	}}
	vcBig := &Conn{
		Conn:                 rcBig,
		ExtendedReader:       N.NewExtendedReader(rcBig),
		readRemainingContent: 500,
	}
	vcBig.readProcess.Store(true)
	chunk1 := buf.NewSize(64)
	defer chunk1.Release()
	if err := vcBig.ReadBuffer(chunk1); err != nil || chunk1.Len() != 64 {
		t.Fatalf("chunk1 err=%v len=%d, want nil len=64", err, chunk1.Len())
	}
	chunk2 := buf.NewSize(64)
	defer chunk2.Release()
	if err := vcBig.ReadBuffer(chunk2); !errors.Is(err, wantBigErr) || chunk2.Len() != 36 {
		t.Fatalf("chunk2 err=%v len=%d, want %v len=36", err, chunk2.Len(), wantBigErr)
	}
	if vcBig.readRemainingBuffer != nil || vcBig.readPendingErr != nil {
		t.Fatal("expected readRemainingBuffer and readPendingErr to be cleared after final drain")
	}
}
