package vision

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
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

	MinSchemeFrameBytes = 21
	MaxSchemeFrameBytes = 4096
	MaxSchemePacketIdx  = 63
	MaxSchemeItems      = 8
	MaxContentSplits    = 4

	xrvFlow = "xtls-rprx-vision"
)

// SchemeItem describes one target frame size range or a "c" checkpoint.
type SchemeItem struct {
	CheckMark bool
	Min       uint32
	Max       uint32
}

// ParsedScheme holds parsed per-packet prefix shaping rules.
type ParsedScheme struct {
	Stop          uint32
	HasStop       bool
	Preface       *SchemeItem
	Rules         map[uint32][]SchemeItem
	MaxFrameBytes uint32
}

func parseSchemeRange(token string) (uint32, uint32, error) {
	minStr, maxStr, ok := strings.Cut(token, "-")
	if !ok || minStr == "" || maxStr == "" {
		return 0, 0, errors.New("VLESS vision-seed scheme: invalid size range " + token)
	}
	minVal, err := strconv.ParseUint(minStr, 10, 32)
	if err != nil {
		return 0, 0, errors.New("VLESS vision-seed scheme: invalid min size")
	}
	maxVal, err := strconv.ParseUint(maxStr, 10, 32)
	if err != nil {
		return 0, 0, errors.New("VLESS vision-seed scheme: invalid max size")
	}
	if minVal < MinSchemeFrameBytes || maxVal > MaxSchemeFrameBytes || minVal > maxVal {
		return 0, 0, errors.New("VLESS vision-seed scheme: size range must be ordered within 21-4096 bytes")
	}
	return uint32(minVal), uint32(maxVal), nil
}

var parsedSchemeCache sync.Map

func getCachedParsedScheme(lines []string) *ParsedScheme {
	if len(lines) == 0 {
		return nil
	}
	key := strings.Join(lines, "\n")
	if v, ok := parsedSchemeCache.Load(key); ok {
		return v.(*ParsedScheme)
	}
	parsed, err := ParseScheme(lines)
	if err != nil || parsed == nil {
		return nil
	}
	parsedSchemeCache.Store(key, parsed)
	return parsed
}

// ParseScheme parses and validates AnyTLS-style prefix shaping rules.
func ParseScheme(lines []string) (*ParsedScheme, error) {
	if len(lines) == 0 {
		return nil, nil
	}
	s := &ParsedScheme{
		Rules: make(map[uint32][]SchemeItem),
	}
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		key, val, ok := strings.Cut(line, "=")
		if !ok || key == "" || val == "" {
			return nil, errors.New("VLESS vision-seed scheme: invalid rule syntax")
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "stop" {
			if s.HasStop {
				return nil, errors.New("VLESS vision-seed scheme: duplicate stop rule")
			}
			stopVal, err := strconv.ParseUint(val, 10, 32)
			if err != nil || stopVal < MinSeedPackets || stopVal > MaxSeedPackets {
				return nil, errors.New("VLESS vision-seed scheme: stop must be within 1-64")
			}
			s.Stop = uint32(stopVal)
			s.HasStop = true
			continue
		}
		pktIdx, err := strconv.ParseUint(key, 10, 32)
		if err != nil || strconv.FormatUint(pktIdx, 10) != key || pktIdx > MaxSchemePacketIdx {
			return nil, errors.New("VLESS vision-seed scheme: packet index must be 0-63")
		}
		idx := uint32(pktIdx)
		if idx == 0 {
			if s.Preface != nil {
				return nil, errors.New("VLESS vision-seed scheme: duplicate packet 0 rule")
			}
			if strings.Contains(val, ",") {
				return nil, errors.New("VLESS vision-seed scheme: packet 0 rule must be a single min-max range")
			}
			minVal, maxVal, err := parseSchemeRange(val)
			if err != nil {
				return nil, err
			}
			s.Preface = &SchemeItem{Min: minVal, Max: maxVal}
			if maxVal > s.MaxFrameBytes {
				s.MaxFrameBytes = maxVal
			}
			continue
		}
		if _, exists := s.Rules[idx]; exists {
			return nil, errors.New("VLESS vision-seed scheme: duplicate packet rule")
		}
		parts := strings.Split(val, ",")
		if len(parts) > MaxSchemeItems {
			return nil, errors.New("VLESS vision-seed scheme: at most 8 items per packet rule")
		}
		items := make([]SchemeItem, 0, len(parts))
		for _, part := range parts {
			item := strings.TrimSpace(part)
			if item == "" {
				return nil, errors.New("VLESS vision-seed scheme: empty item in packet rule")
			}
			if item == "c" {
				items = append(items, SchemeItem{CheckMark: true})
				continue
			}
			minVal, maxVal, err := parseSchemeRange(item)
			if err != nil {
				return nil, err
			}
			if maxVal > s.MaxFrameBytes {
				s.MaxFrameBytes = maxVal
			}
			items = append(items, SchemeItem{Min: minVal, Max: maxVal})
		}
		s.Rules[idx] = items
	}
	return s, nil
}

// SeedConfig shapes a bounded prefix of one direction's Vision frames.
type SeedConfig struct {
	RegularMin uint32   `json:"regular-min,omitempty" yaml:"regular-min,omitempty"`
	RegularMax uint32   `json:"regular-max,omitempty" yaml:"regular-max,omitempty"`
	LongMin    uint32   `json:"long-min,omitempty" yaml:"long-min,omitempty"`
	LongMax    uint32   `json:"long-max,omitempty" yaml:"long-max,omitempty"`
	DelayMinMs uint32   `json:"delay-min-ms,omitempty" yaml:"delay-min-ms,omitempty"`
	DelayMaxMs uint32   `json:"delay-max-ms,omitempty" yaml:"delay-max-ms,omitempty"`
	IntervalMs uint32   `json:"interval-ms,omitempty" yaml:"interval-ms,omitempty"`
	Packets    uint32   `json:"packets,omitempty" yaml:"packets,omitempty"`
	Scheme     []string `json:"scheme,omitempty" yaml:"scheme,omitempty"`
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
	if len(c.Scheme) > 0 {
		parsed, err := ParseScheme(c.Scheme)
		if err != nil {
			return err
		}
		if c.Packets > MaxSeedPackets {
			return errors.New("VLESS vision-seed packets must be within 0-64 when scheme is set")
		}
		_ = parsed
		return nil
	}
	if c.Packets < MinSeedPackets || c.Packets > MaxSeedPackets {
		return errors.New("VLESS vision-seed packets must be within 1-64")
	}
	return nil
}

type visionSeed struct {
	SeedConfig
	lastWrite   time.Time
	remaining   uint32
	scheme      *ParsedScheme
	stop        uint32
	writeCount  uint32
	prefaceSent bool
}

// SetVisionSeed configures opt-in paced padding for the connection's write side.
// It must be called before the connection is used for writing.
func (vc *Conn) SetVisionSeed(config *SeedConfig) {
	if config == nil {
		vc.seed = nil
		return
	}
	if (config.DelayMaxMs != 0 || config.IntervalMs != 0) && vc.closeCh == nil {
		vc.closeCh = make(chan struct{})
	}
	parsed := getCachedParsedScheme(config.Scheme)
	stop := config.Packets
	if parsed != nil {
		if parsed.HasStop {
			stop = parsed.Stop
		} else if stop == 0 {
			stop = 8
		}
	}
	remaining := config.Packets
	if parsed != nil && remaining == 0 {
		remaining = stop
	}
	vc.seed = &visionSeed{
		SeedConfig: *config,
		remaining:  remaining,
		scheme:     parsed,
		stop:       stop,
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
	if vc.closeCh != nil {
		select {
		case <-vc.closeCh:
			return net.ErrClosed
		default:
		}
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
	if vc.closeCh != nil {
		select {
		case <-vc.closeCh:
			return net.ErrClosed
		case <-timer.C:
			return nil
		}
	}
	<-timer.C
	return nil
}

func (vc *Conn) markSeedWrite() {
	if vc.seed != nil && (vc.seed.DelayMaxMs != 0 || vc.seed.IntervalMs != 0) {
		vc.seed.lastWrite = time.Now()
	}
}
