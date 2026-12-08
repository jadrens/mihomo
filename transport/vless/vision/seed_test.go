package vision

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
)

func TestVisionSeedValidate(t *testing.T) {
	valid := &SeedConfig{
		RegularMin: 0,
		RegularMax: 2048,
		LongMin:    10,
		LongMax:    2048,
		DelayMinMs: 0,
		DelayMaxMs: 100,
		IntervalMs: 100,
		Packets:    64,
	}
	if err := valid.Validate("xtls-rprx-vision"); err != nil {
		t.Fatalf("unexpected error for xtls-rprx-vision: %v", err)
	}
	if err := valid.Validate("xtls-rprx-vision-udp443"); err != nil {
		t.Fatalf("unexpected error for xtls-rprx-vision-udp443: %v", err)
	}
	if err := (*SeedConfig)(nil).Validate(""); err != nil {
		t.Fatalf("unexpected error for nil seed: %v", err)
	}

	cases := []struct {
		name string
		flow string
		cfg  SeedConfig
	}{
		{"non-vision flow", "", SeedConfig{Packets: 8}},
		{"unordered regular padding", xrvFlow, SeedConfig{RegularMin: 7, RegularMax: 3, Packets: 8}},
		{"unordered long padding", xrvFlow, SeedConfig{LongMin: 30, LongMax: 20, Packets: 8}},
		{"regular padding bound", xrvFlow, SeedConfig{RegularMax: 2049, Packets: 8}},
		{"long padding bound", xrvFlow, SeedConfig{LongMax: 2049, Packets: 8}},
		{"unordered delay", xrvFlow, SeedConfig{DelayMinMs: 5, DelayMaxMs: 3, Packets: 8}},
		{"delay bound", xrvFlow, SeedConfig{DelayMaxMs: 101, Packets: 8}},
		{"interval bound", xrvFlow, SeedConfig{IntervalMs: 101, Packets: 8}},
		{"packet lower bound", xrvFlow, SeedConfig{Packets: 0}},
		{"packet upper bound", xrvFlow, SeedConfig{Packets: 65}},
		{"scheme empty rule", xrvFlow, SeedConfig{Scheme: []string{"bad"}}},
		{"scheme small range", xrvFlow, SeedConfig{Scheme: []string{"1=10-30"}}},
		{"scheme large range", xrvFlow, SeedConfig{Scheme: []string{"1=100-4097"}}},
		{"scheme invalid stop", xrvFlow, SeedConfig{Scheme: []string{"stop=0", "1=50-80"}}},
		{"scheme packet 0 c", xrvFlow, SeedConfig{Scheme: []string{"0=c"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate(tc.flow)
			if err == nil || !strings.Contains(err.Error(), "vision-seed") {
				t.Fatalf("expected vision-seed validation error, got %v", err)
			}
		})
	}
}

func TestVisionSeedPaddingFitsFrame(t *testing.T) {
	outer, raw := new(visionTestConn), new(visionTestConn)
	vc := newTestVisionConn(outer, raw)
	vc.SetVisionSeed(&SeedConfig{LongMin: 2048, LongMax: 2048, Packets: 1})

	buffer := N.NewReadWaitOptions(nil, vc).NewBuffer()
	buffer.Extend(xrayBufSize - 30)
	if !vc.applyPadding(buffer, commandPaddingEnd, true) {
		buffer.Release()
		t.Fatal("expected applyPadding to use vision seed")
	}
	defer buffer.Release()

	if buffer.Len() != xrayBufSize-16 || vc.seed.remaining != 0 {
		// No UUID on this test conn: 5-byte Vision header + (8192-30) payload + 9 padding = 8176 bytes.
		t.Fatalf("unexpected frame len=%d remaining=%d", buffer.Len(), vc.seed.remaining)
	}
	if got := binary.BigEndian.Uint16(buffer.Bytes()[3:5]); got != 9 {
		t.Fatalf("encoded padding=%d, want 9", got)
	}
}

func TestVisionSeedPaddingUsesRearHeadroom(t *testing.T) {
	outer, raw := new(visionTestConn), new(visionTestConn)
	vc := newTestVisionConn(outer, raw)
	vc.SetVisionSeed(&SeedConfig{LongMin: 2048, LongMax: 2048, Packets: 1})

	if got := vc.RearHeadroom(); got < 2048 {
		t.Fatalf("RearHeadroom() = %d, want >= 2048", got)
	}

	buffer := N.NewReadWaitOptions(nil, vc).NewBuffer()
	defer buffer.Release()
	if _, err := buffer.Write(bytes.Repeat([]byte("a"), 100)); err != nil {
		t.Fatal(err)
	}
	if !vc.applyPadding(buffer, commandPaddingContinue, true) {
		t.Fatal("expected applyPadding to use vision seed")
	}
	if got := binary.BigEndian.Uint16(buffer.Bytes()[3:5]); got != 2048 {
		t.Fatalf("encoded padding=%d, want 2048", got)
	}
}

func TestVisionSeedPaddingBoundsAndFallback(t *testing.T) {
	outer, raw := new(visionTestConn), new(visionTestConn)
	vc := newTestVisionConn(outer, raw)
	vc.isTLS.Store(false)
	vc.isTLS12orAbove.Store(false)
	vc.enableXTLS.Store(false)
	vc.packetsToFilter.Store(8)
	vc.SetVisionSeed(&SeedConfig{
		RegularMin: 4,
		RegularMax: 8,
		LongMin:    10,
		LongMax:    16,
		Packets:    2,
	})

	payload := bytes.Repeat([]byte("x"), 20)
	writeTestVisionBuffer(t, vc, payload)
	writeTestVisionBuffer(t, vc, payload)
	writeTestVisionBuffer(t, vc, payload)

	blocks := unpackVisionBlocks(t, outer.output.Bytes())
	if len(blocks) != 3 {
		t.Fatalf("got %d blocks, want 3", len(blocks))
	}
	for i := 0; i < 2; i++ {
		if blocks[i].padding < 4 || blocks[i].padding > 8 {
			t.Fatalf("block %d padding=%d, want [4, 8]", i, blocks[i].padding)
		}
	}
	if vc.seed.remaining != 0 {
		t.Fatalf("remaining=%d, want 0", vc.seed.remaining)
	}
	// Third block falls back to legacy ApplyPadding (0..255).
	if blocks[2].padding > 255 {
		t.Fatalf("fallback block padding=%d, want <= 255", blocks[2].padding)
	}
}

func TestVisionSeedEmptyBufferFirstWrite(t *testing.T) {
	outer, raw := new(visionTestConn), new(visionTestConn)
	vc := newTestVisionConn(outer, raw)
	vc.SetVisionSeed(&SeedConfig{
		RegularMin: 1,
		RegularMax: 2,
		LongMin:    12,
		LongMax:    20,
		Packets:    3,
	})

	buffer := N.NewReadWaitOptions(nil, vc).NewBuffer()
	if err := vc.WriteBuffer(buffer); err != nil {
		t.Fatal(err)
	}
	if vc.seed.remaining != 2 {
		t.Fatalf("remaining=%d, want 2", vc.seed.remaining)
	}
	blocks := unpackVisionBlocks(t, outer.output.Bytes())
	if len(blocks) != 1 {
		t.Fatalf("got %d blocks, want 1", len(blocks))
	}
	if blocks[0].contentLen != 0 || blocks[0].padding < 12 || blocks[0].padding > 20 {
		t.Fatalf("empty buffer block content=%d padding=%d, want content=0 padding=[12,20]", blocks[0].contentLen, blocks[0].padding)
	}
}

func TestVisionSeedPreservesDirectBoundary(t *testing.T) {
	largeRecord := testTLSRecord(23, 16401)
	smallRecord := testTLSRecord(23, 50)

	outer, raw := new(visionTestConn), new(visionTestConn)
	vc := newTestVisionConn(outer, raw)
	vc.SetVisionSeed(&SeedConfig{
		RegularMin: 0,
		RegularMax: 8,
		LongMin:    0,
		LongMax:    24,
		Packets:    8,
	})

	writeTestVisionBuffer(t, vc, concatBytes(largeRecord, smallRecord))
	wrapped, commands := unpackVisionWire(t, outer.output.Bytes())
	if len(commands) < 2 || commands[len(commands)-1] != commandPaddingDirect {
		t.Fatalf("commands = %v, want trailing commandPaddingDirect", commands)
	}
	if !bytes.Equal(wrapped, largeRecord) {
		t.Fatalf("wrapped %d bytes, want %d", len(wrapped), len(largeRecord))
	}
	if !bytes.Equal(raw.output.Bytes(), smallRecord) {
		t.Fatalf("raw writer got %d bytes, want %d", raw.output.Len(), len(smallRecord))
	}
}

type timedTestConn struct {
	net.Conn
	mu     sync.Mutex
	times  []time.Time
	writes [][]byte
}

func (c *timedTestConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.times = append(c.times, time.Now())
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

func (c *timedTestConn) Close() error {
	return nil
}

func TestVisionSeedWriterSchedulesOnlyPrefix(t *testing.T) {
	outer := new(timedTestConn)
	raw := new(visionTestConn)
	vc := newTestVisionConn(outer, raw)
	vc.writeOnceUserUUID = make([]byte, 16)
	vc.hasWriteOnceUUID.Store(true)
	vc.ExtendedWriter = N.NewExtendedWriter(outer)
	vc.isTLS.Store(false)
	vc.isTLS12orAbove.Store(false)
	vc.enableXTLS.Store(false)
	vc.packetsToFilter.Store(8)
	vc.SetVisionSeed(&SeedConfig{
		RegularMin: 2,
		RegularMax: 2,
		IntervalMs: 5,
		Packets:    2,
	})

	// Exceed 2 reshaped chunks so 2 chunks are shaped/paced and the rest fall back without pacing.
	payload := bytes.Repeat([]byte("z"), xrayBufSize*3)
	start := time.Now()
	writeTestVisionBuffer(t, vc, payload)
	elapsed := time.Since(start)

	if len(outer.writes) != 6 {
		t.Fatalf("got %d writes, want 6 reshaped chunks", len(outer.writes))
	}
	if vc.seed.remaining != 0 {
		t.Fatalf("remaining=%d, want 0", vc.seed.remaining)
	}
	if elapsed < 5*time.Millisecond {
		t.Fatalf("elapsed=%v, want >= 5ms for 2 paced writes", elapsed)
	}
	// Verify write 2 -> 3 (unpaced fallback) did not incur an extra interval wait.
	unpacedGap := outer.times[2].Sub(outer.times[1])
	if unpacedGap > 4*time.Millisecond {
		t.Fatalf("unpaced fallback gap=%v, expected immediate write", unpacedGap)
	}
}

func TestVisionSeedDelayHonorsClose(t *testing.T) {
	t.Run("closed before write", func(t *testing.T) {
		outer := new(timedTestConn)
		raw := new(visionTestConn)
		vc := newTestVisionConn(outer, raw)
		vc.ExtendedWriter = N.NewExtendedWriter(outer)
		vc.SetVisionSeed(&SeedConfig{
			DelayMinMs: 25,
			DelayMaxMs: 25,
			Packets:    1,
		})
		if err := vc.Close(); err != nil {
			t.Fatal(err)
		}

		buffer := N.NewReadWaitOptions(nil, vc).NewBuffer()
		_, _ = buffer.Write([]byte("hello"))
		err := vc.WriteBuffer(buffer)
		if !errors.Is(err, net.ErrClosed) || len(outer.writes) != 0 {
			t.Fatalf("err=%v writes=%d, want net.ErrClosed and 0 writes", err, len(outer.writes))
		}
	})

	t.Run("closed during delay", func(t *testing.T) {
		outer := new(timedTestConn)
		raw := new(visionTestConn)
		vc := newTestVisionConn(outer, raw)
		vc.ExtendedWriter = N.NewExtendedWriter(outer)
		vc.SetVisionSeed(&SeedConfig{
			DelayMinMs: 80,
			DelayMaxMs: 80,
			Packets:    1,
		})

		done := make(chan error, 1)
		go func() {
			buffer := N.NewReadWaitOptions(nil, vc).NewBuffer()
			_, _ = buffer.Write([]byte("hello"))
			done <- vc.WriteBuffer(buffer)
		}()

		time.Sleep(5 * time.Millisecond)
		if err := vc.Close(); err != nil {
			t.Fatal(err)
		}

		err := <-done
		if !errors.Is(err, net.ErrClosed) || len(outer.writes) != 0 {
			t.Fatalf("err=%v writes=%d, want net.ErrClosed and 0 writes", err, len(outer.writes))
		}
	})
}

type visionBlock struct {
	cmd        byte
	contentLen int
	padding    int
}

func unpackVisionBlocks(t *testing.T, wire []byte) []visionBlock {
	t.Helper()
	var blocks []visionBlock
	for len(wire) > 0 {
		if len(wire) < 5 {
			t.Fatal("truncated Vision header")
		}
		cmd := wire[0]
		contentLen := int(binary.BigEndian.Uint16(wire[1:3]))
		padding := int(binary.BigEndian.Uint16(wire[3:5]))
		blockSize := 5 + contentLen + padding
		if blockSize > len(wire) {
			t.Fatal("truncated Vision block")
		}
		blocks = append(blocks, visionBlock{cmd: cmd, contentLen: contentLen, padding: padding})
		wire = wire[blockSize:]
	}
	return blocks
}

func TestVisionSchemePrefaceSplitAndDirect(t *testing.T) {
	outer := new(timedTestConn)
	raw := new(visionTestConn)
	vc := newTestVisionConn(outer, raw)
	vc.writeOnceUserUUID = make([]byte, 16)
	vc.hasWriteOnceUUID.Store(true)
	vc.ExtendedWriter = N.NewExtendedWriter(outer)
	vc.SetVisionSeed(&SeedConfig{
		Scheme: []string{
			"stop=4",
			"0=70-70",
			"1=200-200,300-300,c,90-90",
			"2=150-150,99-99",
		},
	})

	if got := vc.RearHeadroom(); got < 1400 {
		t.Fatalf("RearHeadroom=%d", got)
	}

	// Write 1: 300B ClientHello -> should emit 3 separate writes: preface(70B), chunk1(200B), chunk2(300B)
	ch := make([]byte, 300)
	ch[0], ch[1], ch[2], ch[3], ch[4], ch[5] = 0x16, 0x03, 0x01, 0x01, 0x27, 0x01
	writeTestVisionBuffer(t, vc, ch)
	if len(outer.writes) != 3 {
		t.Fatalf("got %d separate writes, want 3 (preface + 2 split chunks)", len(outer.writes))
	}
	if len(outer.writes[0]) != 70 || len(outer.writes[1]) != 200 || len(outer.writes[2]) != 300 {
		t.Fatalf("unexpected write lens: %d, %d, %d", len(outer.writes[0]), len(outer.writes[1]), len(outer.writes[2]))
	}
	// Preface frame has UUID (16B) + command(0) + content(0) + padding(49)
	if outer.writes[0][16] != commandPaddingContinue ||
		binary.BigEndian.Uint16(outer.writes[0][17:19]) != 0 ||
		binary.BigEndian.Uint16(outer.writes[0][19:21]) != 49 {
		t.Fatalf("unexpected preface header")
	}

	// Simulate TLS 1.3 handshake complete before write 2
	vc.isTLS.Store(true)
	vc.isTLS12orAbove.Store(true)
	vc.enableXTLS.Store(true)
	appRec := testTLSRecord(23, 40)
	tailRec := testTLSRecord(23, 25)
	// Manually write combined records so first ends at record boundary and tail goes raw.
	writeTestVisionBuffer(t, vc, concatBytes(appRec, tailRec))
	// Notice first record is 45B + second 30B = 75B, both are complete AppData records so cutAt = 75 (entire buffer wraps with commandPaddingDirect).
	// Now verify cmd on 4th write is commandPaddingDirect and no 5th dummy write was emitted.
	if len(outer.writes) != 4 {
		t.Fatalf("expected 4 outer writes (no dummy after direct), got %d", len(outer.writes))
	}
	if outer.writes[3][0] != commandPaddingDirect || len(outer.writes[3]) != 150 {
		t.Fatalf("unexpected direct frame cmd=%d len=%d", outer.writes[3][0], len(outer.writes[3]))
	}
}
