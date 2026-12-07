package vless

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/metacubex/mihomo/common/pool"
	M "github.com/metacubex/sing/common/metadata"
)

const (
	xudpStatusNew       byte = 1
	xudpStatusKeep      byte = 2
	xudpStatusEnd       byte = 3
	xudpStatusKeepAlive byte = 4

	xudpOptionData  byte = 1
	xudpOptionError byte = 2

	xudpNetworkUDP byte = 2

	xudpReadBufSize = 16384
)

// XUDPConn implements a buffered, single-write-coalesced XUDP PacketConn compatible with
// sing-vmess XUDP and Xray XUDP without per-field read/write syscalls.
type XUDPConn struct {
	net.Conn
	reader         *bufio.Reader
	rAddr          net.Addr
	globalID       [8]byte
	hasGlobalID    bool
	requestWritten bool

	lastReadAP  netip.AddrPort
	lastReadUDP *net.UDPAddr
}

// NewXUDPConn wraps conn as a buffered XUDP PacketConn + WaitReadFrom.
func NewXUDPConn(conn net.Conn, globalID [8]byte, rAddr net.Addr) *XUDPConn {
	return &XUDPConn{
		Conn:        conn,
		reader:      bufio.NewReaderSize(conn, xudpReadBufSize),
		rAddr:       rAddr,
		globalID:    globalID,
		hasGlobalID: globalID != [8]byte{},
	}
}

func (c *XUDPConn) Upstream() any {
	return c.Conn
}

func (c *XUDPConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

func (c *XUDPConn) Write(p []byte) (int, error) {
	return c.WriteTo(p, c.rAddr)
}

func xudpAddrPortLen(addr net.Addr) (int, M.Socksaddr, error) {
	if addr == nil {
		return 0, M.Socksaddr{}, errors.New("missing UDP destination address")
	}
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		ap := ua.AddrPort()
		a := ap.Addr().Unmap()
		if a.Is4() {
			return 2 + 1 + 4, M.Socksaddr{Addr: a, Port: ap.Port()}, nil
		}
		if a.Is6() {
			return 2 + 1 + 16, M.Socksaddr{Addr: a, Port: ap.Port()}, nil
		}
	}
	sa := M.SocksaddrFromNet(addr)
	if sa.IsFqdn() {
		if len(sa.Fqdn) > 255 {
			return 0, M.Socksaddr{}, errors.New("fqdn too long")
		}
		return 2 + 1 + 1 + len(sa.Fqdn), sa, nil
	}
	a := sa.Addr.Unmap()
	if a.Is4() {
		sa.Addr = a
		return 2 + 1 + 4, sa, nil
	}
	if a.Is6() {
		sa.Addr = a
		return 2 + 1 + 16, sa, nil
	}
	return 0, M.Socksaddr{}, errors.New("invalid UDP destination address")
}

func writeXUDPSocksaddr(dst []byte, sa M.Socksaddr) {
	binary.BigEndian.PutUint16(dst[0:2], sa.Port)
	if sa.IsFqdn() {
		dst[2] = 0x02
		dst[3] = byte(len(sa.Fqdn))
		copy(dst[4:], sa.Fqdn)
		return
	}
	if sa.Addr.Is4() {
		dst[2] = 0x01
		b4 := sa.Addr.As4()
		copy(dst[3:7], b4[:])
		return
	}
	dst[2] = 0x03
	b16 := sa.Addr.As16()
	copy(dst[3:19], b16[:])
}

func (c *XUDPConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) > 0xffff {
		return 0, errors.New("packet too large")
	}
	if addr == nil {
		addr = c.rAddr
	}
	addrLen, sa, err := xudpAddrPortLen(addr)
	if err != nil {
		return 0, err
	}

	var headerLen int
	if !c.requestWritten {
		headerLen = 2 + 5 + addrLen + 2
		if c.hasGlobalID {
			headerLen += 8
		}
	} else {
		headerLen = 7 + addrLen + 2
	}

	totalLen := headerLen + len(b)
	var stackBuf [2048]byte
	var frame []byte
	var pooled []byte
	if totalLen <= len(stackBuf) {
		frame = stackBuf[:totalLen]
	} else {
		pooled = pool.Get(totalLen)
		defer func() {
			_ = pool.Put(pooled)
		}()
		frame = pooled[:totalLen]
	}

	binary.BigEndian.PutUint16(frame[0:2], uint16(headerLen-4))
	frame[2] = 0
	frame[3] = 0
	if !c.requestWritten {
		frame[4] = xudpStatusNew
	} else {
		frame[4] = xudpStatusKeep
	}
	frame[5] = xudpOptionData
	frame[6] = xudpNetworkUDP
	writeXUDPSocksaddr(frame[7:7+addrLen], sa)
	pos := 7 + addrLen
	if !c.requestWritten && c.hasGlobalID {
		copy(frame[pos:pos+8], c.globalID[:])
		pos += 8
	}
	binary.BigEndian.PutUint16(frame[pos:pos+2], uint16(len(b)))
	copy(frame[pos+2:], b)

	if _, err := c.Conn.Write(frame); err != nil {
		return 0, err
	}
	c.requestWritten = true
	return len(b), nil
}

func (c *XUDPConn) readFrameHeaderAndAddr() (int, net.Addr, error) {
	for {
		var hdr [6]byte
		if _, err := io.ReadFull(c.reader, hdr[:]); err != nil {
			return 0, nil, err
		}
		metaLen := int(binary.BigEndian.Uint16(hdr[0:2]))
		status := hdr[4]
		opt := hdr[5]

		var addr net.Addr
		switch status {
		case xudpStatusNew:
			return 0, nil, errors.New("xudp: unexpected frame new")
		case xudpStatusKeep:
			if metaLen > 4 {
				remain := metaLen - 4
				var metaStack [300]byte
				var meta []byte
				if remain <= len(metaStack) {
					meta = metaStack[:remain]
				} else {
					meta = make([]byte, remain)
				}
				if _, err := io.ReadFull(c.reader, meta); err != nil {
					return 0, nil, err
				}
				if len(meta) < 4 {
					return 0, nil, errors.New("xudp: short metadata address")
				}
				parsedAddr, err := c.parseXUDPAddr(meta[1:])
				if err != nil {
					return 0, nil, err
				}
				addr = parsedAddr
			} else {
				addr = c.rAddr
			}
		case xudpStatusEnd:
			if metaLen > 4 {
				if _, err := io.CopyN(io.Discard, c.reader, int64(metaLen-4)); err != nil {
					return 0, nil, err
				}
			}
			return 0, nil, io.EOF
		case xudpStatusKeepAlive:
			if metaLen > 4 {
				if _, err := io.CopyN(io.Discard, c.reader, int64(metaLen-4)); err != nil {
					return 0, nil, err
				}
			}
		default:
			return 0, nil, fmt.Errorf("xudp: unexpected frame status %d", status)
		}

		if opt&xudpOptionError != 0 {
			return 0, nil, net.ErrClosed
		}
		if opt&xudpOptionData == 0 {
			continue
		}

		var lenBuf [2]byte
		if _, err := io.ReadFull(c.reader, lenBuf[:]); err != nil {
			return 0, nil, err
		}
		return int(binary.BigEndian.Uint16(lenBuf[:])), addr, nil
	}
}

func (c *XUDPConn) parseXUDPAddr(b []byte) (net.Addr, error) {
	if len(b) < 3 {
		return nil, errors.New("xudp: truncated port+atyp")
	}
	port := binary.BigEndian.Uint16(b[0:2])
	atyp := b[2]
	rest := b[3:]
	switch atyp {
	case 0x01:
		if len(rest) < 4 {
			return nil, errors.New("xudp: truncated IPv4")
		}
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{rest[0], rest[1], rest[2], rest[3]}), port)
		return c.cachedUDPAddr(ap), nil
	case 0x03:
		if len(rest) < 16 {
			return nil, errors.New("xudp: truncated IPv6")
		}
		var b16 [16]byte
		copy(b16[:], rest[:16])
		ap := netip.AddrPortFrom(netip.AddrFrom16(b16).Unmap(), port)
		return c.cachedUDPAddr(ap), nil
	case 0x02:
		if len(rest) < 1 {
			return nil, errors.New("xudp: truncated domain length")
		}
		dLen := int(rest[0])
		if len(rest) < 1+dLen {
			return nil, errors.New("xudp: truncated domain")
		}
		return M.Socksaddr{Fqdn: string(rest[1 : 1+dLen]), Port: port}, nil
	default:
		return nil, fmt.Errorf("xudp: invalid atyp %d", atyp)
	}
}

func (c *XUDPConn) cachedUDPAddr(ap netip.AddrPort) *net.UDPAddr {
	if c.lastReadUDP != nil && c.lastReadAP == ap {
		return c.lastReadUDP
	}
	ua := net.UDPAddrFromAddrPort(ap)
	c.lastReadAP = ap
	c.lastReadUDP = ua
	return ua
}

func (c *XUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	payloadLen, addr, err := c.readFrameHeaderAndAddr()
	if err != nil {
		return 0, nil, err
	}
	if len(p) < payloadLen {
		_, _ = io.CopyN(io.Discard, c.reader, int64(payloadLen))
		return 0, nil, io.ErrShortBuffer
	}
	n, err := io.ReadFull(c.reader, p[:payloadLen])
	return n, addr, err
}

func (c *XUDPConn) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	payloadLen, parsedAddr, err := c.readFrameHeaderAndAddr()
	if err != nil {
		return nil, nil, nil, err
	}
	if payloadLen == 0 {
		return nil, nil, parsedAddr, nil
	}
	readBuf := pool.Get(payloadLen)
	put = func() {
		_ = pool.Put(readBuf)
	}
	n, err := io.ReadFull(c.reader, readBuf[:payloadLen])
	if err != nil {
		put()
		return nil, nil, nil, err
	}
	return readBuf[:n], put, parsedAddr, nil
}
