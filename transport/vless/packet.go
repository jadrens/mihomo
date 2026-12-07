package vless

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"

	"github.com/metacubex/mihomo/common/pool"
)

const packetReadBufSize = 8192

type PacketConn struct {
	net.Conn
	rAddr  net.Addr
	reader *bufio.Reader
}

func (c *PacketConn) getReader() io.Reader {
	if c.reader != nil {
		return c.reader
	}
	return c.Conn
}

func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) > 0xffff {
		return 0, errors.New("packet too large")
	}
	total := 2 + len(b)
	var stackBuf [2048]byte
	var frame []byte
	var pooled []byte
	if total <= len(stackBuf) {
		frame = stackBuf[:total]
	} else {
		pooled = pool.Get(total)
		defer func() {
			_ = pool.Put(pooled)
		}()
		frame = pooled[:total]
	}
	binary.BigEndian.PutUint16(frame[:2], uint16(len(b)))
	copy(frame[2:], b)

	n, err := c.Conn.Write(frame)
	if err != nil {
		if n > 2 {
			return n - 2, err
		}
		return 0, err
	}
	return len(b), nil
}

func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	r := c.getReader()
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint16(lenBuf[:]))
	if len(b) < length {
		return 0, nil, io.ErrShortBuffer
	}
	n, err := io.ReadFull(r, b[:length])
	return n, c.rAddr, err
}

func (c *PacketConn) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	r := c.getReader()
	var lenBuf [2]byte
	if _, err = io.ReadFull(r, lenBuf[:]); err != nil {
		return
	}
	length := int(binary.BigEndian.Uint16(lenBuf[:]))
	readBuf := pool.Get(length)
	put = func() {
		_ = pool.Put(readBuf)
	}
	n, err := io.ReadFull(r, readBuf[:length])
	if err != nil {
		put()
		put = nil
		return
	}
	data = readBuf[:n]
	addr = c.rAddr
	return
}
