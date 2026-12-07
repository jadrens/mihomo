package deadline

import (
	"net"
	"os"
	"runtime"
	"sync"

	"github.com/metacubex/mihomo/common/net/packet"
)

type EnhancePacketConn struct {
	*NetPacketConn
	enhancePacketConn
}

var _ packet.EnhancePacketConn = (*EnhancePacketConn)(nil)

func NewEnhancePacketConn(pc packet.EnhancePacketConn) packet.EnhancePacketConn {
	return NewNetPacketConn(pc).(packet.EnhancePacketConn)
}

func (c *EnhancePacketConn) Close() error {
	c.stopWorker()
	return c.NetPacketConn.Close()
}

type enhanceReadResult struct {
	data []byte
	put  func()
	addr net.Addr
	err  error
}

type enhancePacketConn struct {
	netPacketConn     *NetPacketConn
	enhancePacketConn packet.EnhancePacketConn
	reqCh             chan struct{}
	closeCh           chan struct{}
	startOnce         sync.Once
	closeOnce         sync.Once
}

func (c *enhancePacketConn) stopWorker() {
	c.closeOnce.Do(func() {
		if c.closeCh != nil {
			close(c.closeCh)
		}
	})
}

func (c *enhancePacketConn) ensureStarted() {
	c.startOnce.Do(func() {
		go c.readLoop()
	})
}

func (c *enhancePacketConn) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	for {
	FOR:
		for {
			select {
			case result := <-c.netPacketConn.resultCh:
				if result != nil {
					if result, ok := result.(*enhanceReadResult); ok {
						data = result.data
						put = result.put
						addr = result.addr
						err = result.err
						c.netPacketConn.resultCh <- nil // finish cache read
						return
					}
					c.netPacketConn.resultCh <- result // another type of read
					runtime.Gosched()                  // allowing other goroutines to run
					continue FOR
				} else {
					c.netPacketConn.resultCh <- nil
					break FOR
				}
			case <-c.netPacketConn.pipeDeadline.Wait():
				return nil, nil, nil, os.ErrDeadlineExceeded
			}
		}

		if c.netPacketConn.disablePipe.Load() {
			return c.enhancePacketConn.WaitReadFrom()
		} else if c.netPacketConn.deadline.Load().IsZero() {
			c.netPacketConn.inRead.Store(true)
			defer c.netPacketConn.inRead.Store(false)
			data, put, addr, err = c.enhancePacketConn.WaitReadFrom()
			return
		}

		<-c.netPacketConn.resultCh
		c.ensureStarted()
		select {
		case c.reqCh <- struct{}{}:
		case <-c.closeCh:
			c.netPacketConn.resultCh <- nil
			return nil, nil, nil, net.ErrClosed
		}
	}
}

func (c *enhancePacketConn) readLoop() {
	var reusableResult enhanceReadResult
	for {
		select {
		case <-c.closeCh:
			return
		case <-c.reqCh:
		}
		data, put, addr, err := c.enhancePacketConn.WaitReadFrom()
		select {
		case <-c.closeCh:
			if put != nil {
				put()
			}
			c.netPacketConn.resultCh <- &enhanceReadResult{err: net.ErrClosed}
			return
		default:
		}
		reusableResult = enhanceReadResult{
			data: data,
			put:  put,
			addr: addr,
			err:  err,
		}
		c.netPacketConn.resultCh <- &reusableResult
	}
}
