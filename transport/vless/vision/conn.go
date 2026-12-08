package vision

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/log"

	"github.com/gofrs/uuid/v5"
)

var (
	_ N.ExtendedConn = (*Conn)(nil)
)

type Conn struct {
	net.Conn // should be *vless.Conn
	N.ExtendedReader
	N.ExtendedWriter
	userUUID uuid.UUID

	// [*tls.Conn] or other tls-like [net.Conn]'s internal variables
	netConn  net.Conn      // tlsConn.NetConn()
	input    *bytes.Reader // &tlsConn.input or nil
	rawInput *bytes.Buffer // &tlsConn.rawInput or nil

	filterMu                   sync.Mutex
	packetsToFilter            atomic.Int32
	isTLS                      atomic.Bool
	isTLS12orAbove             atomic.Bool
	enableXTLS                 atomic.Bool
	disableXTLS                atomic.Bool
	cipher                     uint16
	remainingServerHello       uint16
	readRemainingBuffer        *buf.Buffer
	readPendingErr             error
	readRemainingContent       int
	readRemainingPadding       int
	readProcess                atomic.Bool
	readFilterUUID             atomic.Bool
	readLastCommand            atomic.Uint32
	writeFilterApplicationData atomic.Bool
	writeRecords               tlsRecordBoundary
	writeDirect                atomic.Bool
	writeOnceUserUUID          []byte
	hasWriteOnceUUID           atomic.Bool
	seed                       *visionSeed
	closeOnce                  sync.Once
	closeCh                    chan struct{}
}

func (vc *Conn) writeFrame(buffer *buf.Buffer, command byte, contentLen, paddingLen int32) {
	if vc.writeOnceUserUUID != nil {
		vc.hasWriteOnceUUID.Store(false)
	}
	writeVisionFrame(buffer, command, &vc.writeOnceUserUUID, contentLen, paddingLen)
}

func (vc *Conn) applyPaddingDefault(buffer *buf.Buffer, command byte, longPadding bool) {
	if vc.writeOnceUserUUID != nil {
		vc.hasWriteOnceUUID.Store(false)
	}
	ApplyPadding(buffer, command, &vc.writeOnceUserUUID, longPadding)
}

func (vc *Conn) DisableXTLS() {
	vc.filterMu.Lock()
	vc.disableXTLS.Store(true)
	vc.enableXTLS.Store(false)
	vc.filterMu.Unlock()
}

func (vc *Conn) Read(b []byte) (int, error) {
	if vc.readProcess.Load() {
		buffer := buf.With(b)
		err := vc.ReadBuffer(buffer)
		if unsafe.SliceData(buffer.Bytes()) != unsafe.SliceData(b) { // buffer.Bytes() not at the beginning of b
			copy(b, buffer.Bytes())
		}
		return buffer.Len(), err
	}
	return vc.ExtendedReader.Read(b)
}

func (vc *Conn) ReadBuffer(buffer *buf.Buffer) error {
	if vc.readRemainingBuffer != nil {
		_, err := buffer.ReadOnceFrom(vc.readRemainingBuffer)
		if vc.readRemainingBuffer.IsEmpty() {
			vc.readRemainingBuffer.Release()
			vc.readRemainingBuffer = nil
			if err == nil && vc.readPendingErr != nil {
				err = vc.readPendingErr
				vc.readPendingErr = nil
			}
		}
		return err
	}
	if vc.readPendingErr != nil {
		err := vc.readPendingErr
		vc.readPendingErr = nil
		return err
	}
	if vc.readRemainingContent > 0 {
		readSize := xrayBufSize          // at least read xrayBufSize
		if buffer.FreeLen() > readSize { // input buffer larger than xrayBufSize, read as much as possible
			readSize = buffer.FreeLen()
		}
		if readSize > vc.readRemainingContent { // don't read out of bounds
			readSize = vc.readRemainingContent
		}

		readBuffer := buffer
		if buffer.FreeLen() < readSize {
			readBuffer = buf.NewSize(readSize)
			vc.readRemainingBuffer = readBuffer
		}
		n, err := vc.ExtendedReader.Read(readBuffer.FreeBytes()[:readSize])
		readBuffer.Truncate(n)
		vc.readRemainingContent -= n
		vc.FilterTLS(readBuffer.Bytes())
		if n > 0 && errors.Is(err, io.EOF) {
			err = nil
		}
		if vc.readRemainingBuffer != nil {
			if n == 0 {
				vc.readRemainingBuffer.Release()
				vc.readRemainingBuffer = nil
				return err
			}
			innerErr := vc.ReadBuffer(buffer) // back to top without losing err
			if innerErr != nil {
				if vc.readRemainingBuffer != nil && err != nil {
					vc.readPendingErr = err
				}
				return innerErr
			}
			if vc.readRemainingBuffer != nil && err != nil {
				vc.readPendingErr = err
				return nil
			}
		}
		return err
	}
	if vc.readRemainingPadding > 0 {
		n, err := io.CopyN(io.Discard, vc.ExtendedReader, int64(vc.readRemainingPadding))
		if err != nil {
			return err
		}
		vc.readRemainingPadding -= int(n)
	}
	if vc.readProcess.Load() {
		switch byte(vc.readLastCommand.Load()) {
		case commandPaddingContinue:
			//if vc.isTLS || vc.packetsToFilter > 0 {
			need := PaddingHeaderLen
			if !vc.readFilterUUID.Load() {
				need = PaddingHeaderLen - uuid.Size
			}
			var header []byte
			if buffer.FreeLen() < need {
				header = make([]byte, need)
			} else {
				header = buffer.FreeBytes()[:need]
			}
			_, err := io.ReadFull(vc.ExtendedReader, header)
			if err != nil {
				return err
			}
			if vc.readFilterUUID.Load() {
				vc.readFilterUUID.Store(false)
				if !bytes.Equal(vc.userUUID.Bytes(), header[:uuid.Size]) {
					err = fmt.Errorf("XTLS Vision server responded unknown UUID: %s", uuid.FromBytesOrNil(header[:uuid.Size]))
					log.Errorln(err.Error())
					return err
				}
				header = header[uuid.Size:]
			}
			vc.readRemainingPadding = int(binary.BigEndian.Uint16(header[3:]))
			vc.readRemainingContent = int(binary.BigEndian.Uint16(header[1:]))
			vc.readLastCommand.Store(uint32(header[0]))
			if log.Level() == log.DEBUG {
				log.Debugln("XTLS Vision read padding: command=%d, payloadLen=%d, paddingLen=%d",
					header[0], vc.readRemainingContent, vc.readRemainingPadding)
			}
			return vc.ReadBuffer(buffer)
			//}
		case commandPaddingEnd:
			vc.readProcess.Store(false)
			return vc.ReadBuffer(buffer)
		case commandPaddingDirect:
			if vc.disableXTLS.Load() {
				return errors.New("vision: direct copy rejected when XTLS is disabled")
			}
			needReturn := false
			if vc.input != nil {
				_, err := buffer.ReadOnceFrom(vc.input)
				if err != nil {
					if !errors.Is(err, io.EOF) {
						return err
					}
				}
				if vc.input.Len() == 0 {
					needReturn = true
					*vc.input = bytes.Reader{} // full reset
					vc.input = nil
				} else { // buffer is full
					return nil
				}
			}
			if vc.rawInput != nil {
				_, err := buffer.ReadOnceFrom(vc.rawInput)
				if err != nil {
					if !errors.Is(err, io.EOF) {
						return err
					}
				}
				needReturn = true
				if vc.rawInput.Len() == 0 {
					*vc.rawInput = bytes.Buffer{} // full reset
					vc.rawInput = nil
				}
			}
			if vc.input == nil && vc.rawInput == nil {
				vc.readProcess.Store(false)
				vc.ExtendedReader = N.NewExtendedReader(vc.netConn)
				if log.Level() == log.DEBUG {
					log.Debugln("XTLS Vision direct read start")
				}
			}
			if needReturn {
				return nil
			}
		default:
			err := fmt.Errorf("XTLS Vision read unknown command: %d", vc.readLastCommand.Load())
			log.Debugln(err.Error())
			return err
		}
	}
	return vc.ExtendedReader.ReadBuffer(buffer)
}

func (vc *Conn) Write(p []byte) (int, error) {
	if vc.writeFilterApplicationData.Load() {
		return N.WriteBuffer(vc, buf.As(p))
	}
	return vc.ExtendedWriter.Write(p)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (vc *Conn) writeSeedFrame(buffer *buf.Buffer, paced bool) error {
	if paced {
		if err := vc.waitSeedSlot(); err != nil {
			buffer.Release()
			return err
		}
	}
	if err := vc.ExtendedWriter.WriteBuffer(buffer); err != nil {
		return err
	}
	if paced {
		vc.markSeedWrite()
	}
	return nil
}

func (vc *Conn) maybeWritePreface() error {
	seed := vc.seed
	if seed == nil || seed.scheme == nil || seed.scheme.Preface == nil || seed.prefaceSent {
		return nil
	}
	seed.prefaceSent = true
	hdrLen := 5
	if vc.writeOnceUserUUID != nil {
		hdrLen += len(vc.writeOnceUserUUID)
	}
	target := int(randomBetween(seed.scheme.Preface.Min, seed.scheme.Preface.Max))
	paddingLen := int32(maxInt(0, target-hdrLen))
	frame := N.NewReadWaitOptions(nil, vc).NewBuffer()
	vc.writeFrame(frame, commandPaddingContinue, 0, paddingLen)
	return vc.writeSeedFrame(frame, true)
}

func (vc *Conn) writeWithScheme(buffer *buf.Buffer) (bool, error) {
	seed := vc.seed
	if seed == nil || seed.scheme == nil {
		return false, nil
	}
	if err := vc.maybeWritePreface(); err != nil {
		buffer.Release()
		return true, err
	}
	seed.writeCount++
	writeIdx := seed.writeCount
	if writeIdx >= seed.stop {
		return false, nil
	}
	rule, hasRule := seed.scheme.Rules[writeIdx]
	if !hasRule {
		return false, nil
	}

	vc.FilterTLS(buffer.Bytes())
	isTLS := vc.isTLS.Load()
	enableXTLS := vc.enableXTLS.Load()
	allowDirect := isTLS && enableXTLS
	cutAt := vc.writeRecords.consume(buffer.Bytes(), &allowDirect)
	finalCmd := byte(commandPaddingContinue)
	var directTail *buf.Buffer
	var data []byte
	endPadding := isTLS && !enableXTLS && (vc.writeRecords.sawAppData || vc.writeRecords.invalid)
	switch {
	case cutAt > 0:
		finalCmd = commandPaddingDirect
		if cutAt < buffer.Len() {
			data = append([]byte(nil), buffer.Bytes()[:cutAt]...)
			buffer.Advance(cutAt)
			directTail = buffer
		}
	case (isTLS && enableXTLS && vc.writeRecords.invalid),
		endPadding,
		(isTLS && !enableXTLS && buffer.Len() > 6 && bytes.Equal(tlsApplicationDataStart, buffer.To(3))),
		(!vc.isTLS12orAbove.Load() && vc.packetsToFilter.Load() <= 1):
		finalCmd = commandPaddingEnd
	}
	terminates := finalCmd == commandPaddingDirect || finalCmd == commandPaddingEnd

	options := N.NewReadWaitOptions(nil, vc)
	if directTail == nil {
		data = append([]byte(nil), buffer.Bytes()...)
		buffer.Release()
	}

	offset := 0
	remaining := len(data)
	contentSplits := 0
	for _, item := range rule {
		if item.CheckMark {
			if remaining == 0 {
				break
			}
			continue
		}
		target := int(randomBetween(item.Min, item.Max))
		hdrLen := 5
		if vc.writeOnceUserUUID != nil {
			hdrLen += len(vc.writeOnceUserUUID)
		}
		maxContent := maxInt(1, target-hdrLen)
		if remaining > maxContent {
			if contentSplits >= MaxContentSplits-1 {
				break
			}
			chunk := options.NewBuffer()
			_, _ = chunk.Write(data[offset : offset+maxContent])
			offset += maxContent
			remaining -= maxContent
			contentSplits++
			vc.writeFrame(chunk, commandPaddingContinue, int32(chunk.Len()), 0)
			if err := vc.writeSeedFrame(chunk, true); err != nil {
				if directTail != nil {
					directTail.Release()
				}
				return true, err
			}
		} else if remaining > 0 {
			chunk := options.NewBuffer()
			_, _ = chunk.Write(data[offset : offset+remaining])
			contentLen := int32(chunk.Len())
			paddingLen := int32(maxInt(0, target-hdrLen-int(contentLen)))
			cmd := byte(commandPaddingContinue)
			if terminates {
				cmd = finalCmd
				vc.writeFilterApplicationData.Store(false)
				if finalCmd == commandPaddingDirect {
					vc.writeDirect.Store(true)
				}
			}
			offset += int(contentLen)
			remaining = 0
			contentSplits++
			vc.writeFrame(chunk, cmd, contentLen, paddingLen)
			if err := vc.writeSeedFrame(chunk, true); err != nil {
				if directTail != nil {
					directTail.Release()
				}
				return true, err
			}
			if terminates {
				break
			}
		} else {
			frame := options.NewBuffer()
			paddingLen := int32(maxInt(0, target-hdrLen))
			vc.writeFrame(frame, commandPaddingContinue, 0, paddingLen)
			if err := vc.writeSeedFrame(frame, true); err != nil {
				if directTail != nil {
					directTail.Release()
				}
				return true, err
			}
		}
	}

	if remaining > 0 {
		const bufferLimit = xrayBufSize - PaddingHeaderLen
		var tailBuffers []*buf.Buffer
		for offset < len(data) {
			n := minInt(bufferLimit-1, len(data)-offset)
			b := options.NewBuffer()
			_, _ = b.Write(data[offset : offset+n])
			tailBuffers = append(tailBuffers, b)
			offset += n
		}
		for i, b := range tailBuffers {
			cmd := byte(commandPaddingContinue)
			if i == len(tailBuffers)-1 && terminates {
				cmd = finalCmd
				vc.writeFilterApplicationData.Store(false)
				if finalCmd == commandPaddingDirect {
					vc.writeDirect.Store(true)
				}
			}
			paced := vc.applyPadding(b, cmd, isTLS)
			if err := vc.writeSeedFrame(b, paced); err != nil {
				for _, rem := range tailBuffers[i+1:] {
					rem.Release()
				}
				if directTail != nil {
					directTail.Release()
				}
				return true, err
			}
		}
	}

	if vc.writeDirect.Load() {
		vc.ExtendedWriter = N.NewExtendedWriter(vc.netConn)
		if log.Level() == log.DEBUG {
			log.Debugln("XTLS Vision direct write start")
		}
		if directTail != nil {
			if err := vc.ExtendedWriter.WriteBuffer(directTail); err != nil {
				return true, err
			}
		}
	}
	return true, nil
}

func (vc *Conn) WriteBuffer(buffer *buf.Buffer) (err error) {
	if vc.writeFilterApplicationData.Load() {
		if buffer.IsEmpty() {
			if vc.seed != nil && vc.seed.scheme != nil && !vc.seed.prefaceSent {
				vc.seed.prefaceSent = true
			}
			shaped := vc.applyPadding(buffer, commandPaddingContinue, true) // we do a long padding to hide vless header
			return vc.writeSeedFrame(buffer, shaped)
		}

		if handled, err := vc.writeWithScheme(buffer); handled {
			return err
		}

		vc.FilterTLS(buffer.Bytes())
		isTLS := vc.isTLS.Load()
		enableXTLS := vc.enableXTLS.Load()
		allowDirect := isTLS && enableXTLS
		buffers := vc.ReshapeBuffer(buffer)
		applyPadding := true
		for i, buffer := range buffers {
			command := commandPaddingContinue
			var directTail *buf.Buffer
			shaped := false
			if applyPadding {
				cutAt := vc.writeRecords.consume(buffer.Bytes(), &allowDirect)
				endPadding := isTLS && !enableXTLS && (vc.writeRecords.sawAppData || vc.writeRecords.invalid)
				switch {
				case cutAt > 0:
					command = commandPaddingDirect
					vc.writeDirect.Store(true)
					vc.writeFilterApplicationData.Store(false)
					applyPadding = false
					if cutAt < buffer.Len() {
						directTail = buffer
						buffer = takeBufferPrefix(buffer, cutAt, N.NewReadWaitOptions(nil, vc))
					}
				case isTLS && enableXTLS && vc.writeRecords.invalid,
					endPadding,
					isTLS && !enableXTLS && buffer.Len() > 6 && bytes.Equal(tlsApplicationDataStart, buffer.To(3)),
					!vc.isTLS12orAbove.Load() && vc.packetsToFilter.Load() <= 1:
					command = commandPaddingEnd
					vc.writeFilterApplicationData.Store(false)
					applyPadding = false
				}
				shaped = vc.applyPadding(buffer, command, isTLS)
			}

			if shaped {
				if err = vc.waitSeedSlot(); err != nil {
					if directTail != nil {
						buffer.Release()
					}
					buf.ReleaseMulti(buffers[i:])
					return err
				}
			}

			err = vc.ExtendedWriter.WriteBuffer(buffer)
			if err != nil {
				if directTail != nil {
					buffer.Release()
				}
				buf.ReleaseMulti(buffers[i:]) // release unwritten buffers
				return
			}
			if shaped {
				vc.markSeedWrite()
			}
			if command == commandPaddingDirect {
				vc.ExtendedWriter = N.NewExtendedWriter(vc.netConn)
				if log.Level() == log.DEBUG {
					log.Debugln("XTLS Vision direct write start")
				}
				//time.Sleep(5 * time.Millisecond)
				if directTail != nil {
					err = vc.ExtendedWriter.WriteBuffer(directTail)
					if err != nil {
						buf.ReleaseMulti(buffers[i+1:])
						return
					}
				}
			}
		}
		return err
	}
	/*if vc.writeDirect {
		log.Debugln("XTLS Vision Direct write, payloadLen=%d", buffer.Len())
	}*/
	return vc.ExtendedWriter.WriteBuffer(buffer)
}

func (vc *Conn) FrontHeadroom() int {
	fontHeadroom := PaddingHeaderLen - uuid.Size
	if vc.readFilterUUID.Load() || vc.hasWriteOnceUUID.Load() {
		fontHeadroom = PaddingHeaderLen
	}
	if vc.writeFilterApplicationData.Load() { // The writer may be replaced, add the required value for vc.netConn
		if abs := N.CalculateFrontHeadroom(vc.netConn) - N.CalculateFrontHeadroom(vc.Conn); abs > 0 {
			fontHeadroom += abs
		}
	}
	return fontHeadroom
}

func (vc *Conn) RearHeadroom() int {
	if !vc.writeFilterApplicationData.Load() {
		return 0
	}
	rearHeadroom := 500 + 900
	if vc.seed != nil {
		if int(vc.seed.RegularMax) > rearHeadroom {
			rearHeadroom = int(vc.seed.RegularMax)
		}
		if int(vc.seed.LongMax) > rearHeadroom {
			rearHeadroom = int(vc.seed.LongMax)
		}
		if vc.seed.scheme != nil && int(vc.seed.scheme.MaxFrameBytes) > rearHeadroom {
			rearHeadroom = int(vc.seed.scheme.MaxFrameBytes)
		}
	}
	if abs := N.CalculateRearHeadroom(vc.netConn) - N.CalculateRearHeadroom(vc.Conn); abs > 0 {
		rearHeadroom += abs
	}
	return rearHeadroom
}

func (vc *Conn) NeedHandshake() bool {
	return vc.hasWriteOnceUUID.Load()
}

func (vc *Conn) NeedAdditionalReadDeadline() bool {
	return true
}

func (vc *Conn) Upstream() any {
	if vc.writeDirect.Load() ||
		(!vc.readProcess.Load() && byte(vc.readLastCommand.Load()) == commandPaddingDirect) {
		return vc.netConn
	}
	return vc.Conn
}

func (vc *Conn) UpstreamReader() any {
	if !vc.readProcess.Load() && byte(vc.readLastCommand.Load()) == commandPaddingDirect {
		return vc.netConn
	}
	return vc.Conn
}

func (vc *Conn) UpstreamWriter() any {
	if vc.writeDirect.Load() {
		return vc.netConn
	}
	return vc.Conn
}

func (vc *Conn) ReaderPossiblyReplaceable() bool {
	return true
}

func (vc *Conn) ReaderReplaceable() bool {
	return !vc.readProcess.Load() && vc.readRemainingBuffer == nil && vc.readPendingErr == nil
}

func (vc *Conn) WriterPossiblyReplaceable() bool {
	return true
}

func (vc *Conn) WriterReplaceable() bool {
	return !vc.writeFilterApplicationData.Load()
}

func (vc *Conn) Close() error {
	if vc.closeCh != nil {
		vc.closeOnce.Do(func() {
			close(vc.closeCh)
		})
	}
	// Preserve outer TLS close_notify for commandPaddingEnd (TLS 1.2 / plain TCP);
	// only bypass outer TLS on XTLS direct mode.
	if vc.writeDirect.Load() || (!vc.readProcess.Load() && byte(vc.readLastCommand.Load()) == commandPaddingDirect) {
		return vc.netConn.Close()
	}
	return vc.Conn.Close()
}
