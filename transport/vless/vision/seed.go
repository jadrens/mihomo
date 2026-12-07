package vision

import (
	"errors"
	"net"
	"time"

	"github.com/metacubex/mihomo/common/buf"

	"github.com/metacubex/randv2"
)

const (
	MaxSeedPaddingBytes = 2048
	MaxSeedDelayMs      = 100
	MaxSeedIntervalMs   = 100
	MinSeedPackets      = 1
	MaxSeedPackets      = 64

	xrvFlow = "xtls-rprx-vision"
)

// SeedConfig shapes a bounded prefix of one direction's Vision frames.
type SeedConfig struct {
	RegularMin uint32 `json:"regular-min,omitempty" yaml:"regular-min,omitempty"`
	RegularMax uint32 `json:"regular-max,omitempty" yaml:"regular-max,omitempty"`
	LongMin    uint32 `json:"long-min,omitempty" yaml:"long-min,omitempty"`
	LongMax    uint32 `json:"long-max,omitempty" yaml:"long-max,omitempty"`
	DelayMinMs uint32 `json:"delay-min-ms,omitempty" yaml:"delay-min-ms,omitempty"`
	DelayMaxMs uint32 `json:"delay-max-ms,omitempty" yaml:"delay-max-ms,omitempty"`
	IntervalMs uint32 `json:"interval-ms,omitempty" yaml:"interval-ms,omitempty"`
	Packets    uint32 `json:"packets,omitempty" yaml:"packets,omitempty"`
}

// Validate checks settings before resolving them into a Vision connection.
func (c *SeedConfig) Validate(flow string) error {
	if c == nil {
		return nil
	}
	if flow != xrvFlow && flow != xrvFlow+"-udp443" {
		return errors.New("VLESS vision-seed requires a Vision flow")
	}
	if c.RegularMin > c.RegularMax || c.LongMin > c.LongMax ||
		c.RegularMax > MaxSeedPaddingBytes || c.LongMax > MaxSeedPaddingBytes {
		return errors.New("VLESS vision-seed padding bounds must be ordered and within 0-2048 bytes")
	}
	if c.DelayMinMs > c.DelayMaxMs || c.DelayMaxMs > MaxSeedDelayMs || c.IntervalMs > MaxSeedIntervalMs {
		return errors.New("VLESS vision-seed delay bounds must be ordered, and delay and interval must be within 0-100ms")
	}
	if c.Packets < MinSeedPackets || c.Packets > MaxSeedPackets {
		return errors.New("VLESS vision-seed packets must be within 1-64")
	}
	return nil
}

type visionSeed struct {
	SeedConfig
	lastWrite time.Time
	remaining uint32
}

// SetVisionSeed configures opt-in paced padding for the connection's write side.
// It must be called before the connection is used for writing.
func (vc *Conn) SetVisionSeed(config *SeedConfig) {
	if config == nil {
		vc.seed = nil
		return
	}
	vc.seed = &visionSeed{
		SeedConfig: *config,
		remaining:  config.Packets,
	}
}

func randomBetween(minimum, maximum uint32) uint32 {
	if maximum <= minimum {
		return minimum
	}
	return minimum + randv2.Uint32N(maximum-minimum+1)
}

func (vc *Conn) applyPadding(buffer *buf.Buffer, command byte, longPadding bool) bool {
	seed := vc.seed
	if seed == nil || seed.remaining == 0 {
		ApplyPadding(buffer, command, &vc.writeOnceUserUUID, longPadding)
		return false
	}

	contentLen := int32(buffer.Len())
	low, high := seed.RegularMin, seed.RegularMax
	if longPadding {
		low, high = seed.LongMin, seed.LongMax
	}

	maxPad := int32(xrayBufSize-PaddingHeaderLen) - contentLen
	if maxPad < 0 {
		maxPad = 0
	}
	if free := int32(buffer.FreeLen()); maxPad > free {
		maxPad = free
	}

	paddingLen := int32(randomBetween(low, high))
	if paddingLen > maxPad {
		paddingLen = maxPad
	}

	seed.remaining--
	writeVisionFrame(buffer, command, &vc.writeOnceUserUUID, contentLen, paddingLen)
	return true
}

func (vc *Conn) waitSeedSlot() error {
	seed := vc.seed
	if seed == nil || (seed.DelayMaxMs == 0 && seed.IntervalMs == 0) {
		return nil
	}
	select {
	case <-vc.closeCh:
		return net.ErrClosed
	default:
	}

	now := time.Now()
	slot := seed.lastWrite.Add(time.Duration(seed.IntervalMs) * time.Millisecond)
	if slot.Before(now) {
		slot = now
	}
	delay := time.Duration(randomBetween(seed.DelayMinMs, seed.DelayMaxMs)) * time.Millisecond
	wait := time.Until(slot.Add(delay))
	if wait <= 0 {
		return nil
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-vc.closeCh:
		return net.ErrClosed
	case <-timer.C:
		return nil
	}
}

func (vc *Conn) markSeedWrite() {
	if vc.seed != nil && (vc.seed.DelayMaxMs != 0 || vc.seed.IntervalMs != 0) {
		vc.seed.lastWrite = time.Now()
	}
}
