package tls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	echCapInPlaceReality byte = 0x01

	tlsCipherAES128GCM        uint16 = 0x1301
	tlsCipherAES256GCM        uint16 = 0x1302
	tlsCipherChaCha20Poly1305 uint16 = 0x1303

	tlsGroupX25519         uint16 = 0x001d
	tlsGroupX25519MLKEM768 uint16 = 0x11ec
	mlkem768CiphertextBytes       = 1088

	tlsExtKeyShare uint16 = 0x0033

	tlsRecChangeCipherSpec byte = 0x14
	tlsRecAlert            byte = 0x15
	tlsRecHandshake        byte = 0x16
	tlsRecAppData          byte = 0x17

	tlsHSTypeServerHello         byte = 0x02
	tlsHSTypeEncryptedExtensions byte = 0x08
	tlsHSTypeCertificate         byte = 0x0b
	tlsHSTypeCertificateVerify   byte = 0x0f
	tlsHSTypeFinished            byte = 0x14

	tlsSigEd25519 uint16 = 0x0807

	tls13MaxPlaintext          = 16384
	maxConsecutiveEmptyRecords = 32
	maxInPlaceHSStream         = 65536
	maxTLS13Seq                = (uint64(1) << 48) - 1
	closeNotifyWriteTimeout    = 50 * time.Millisecond
	closeWriteFlushTimeout     = time.Second
)

var (
	tls13EmptyHashSHA256 [32]byte
	tls13Derived1SHA256  [32]byte
	tls13EmptyHashSHA384 [48]byte
	tls13Derived1SHA384  [48]byte

	errTLS13SeqOverflow     = errors.New("tls13: sequence number limit reached")
	downgradeSentinelPrefix = []byte{0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44}
)

func init() {
	h256 := sha256.Sum256(nil)
	tls13EmptyHashSHA256 = h256
	var z32 [32]byte
	es256 := hkdf.Extract(sha256.New, z32[:], z32[:])
	d1_256, err := hkdfExpandLabel(sha256.New, es256, "derived", h256[:], 32)
	if err != nil {
		panic(err)
	}
	copy(tls13Derived1SHA256[:], d1_256)

	h384 := sha512.Sum384(nil)
	tls13EmptyHashSHA384 = h384
	var z48 [48]byte
	es384 := hkdf.Extract(sha512.New384, z48[:], z48[:])
	d1_384, err := hkdfExpandLabel(sha512.New384, es384, "derived", h384[:], 48)
	if err != nil {
		panic(err)
	}
	copy(tls13Derived1SHA384[:], d1_384)
}

// ECHMaskSession holds per-connection ECH-Splice keying material needed for both direct splice
// and 0-RTT in-place REALITY TLS 1.3 + Vision upgrade.
type ECHMaskSession struct {
	MaskedCH   []byte
	EphPriv    *ecdh.PrivateKey
	SharedECH  []byte
	Salt       [32]byte
	PRK        [32]byte
	CHHash     [32]byte
	UpgradeTag [16]byte
	AuthKey    [32]byte
	VisionUUID [16]byte
}

// PrefixConn replays an initial byte slice before reading from the underlying net.Conn.
type PrefixConn struct {
	net.Conn
	prefixDone atomic.Bool
	mu         sync.Mutex
	prefix     []byte
	off        int
}

// NewPrefixConn wraps c so prefix is drained before reading from c.
func NewPrefixConn(c net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return c
	}
	return &PrefixConn{
		Conn:   c,
		prefix: prefix,
	}
}

func (c *PrefixConn) Read(p []byte) (int, error) {
	if c.prefixDone.Load() {
		return c.Conn.Read(p)
	}
	c.mu.Lock()
	if c.off < len(c.prefix) {
		n := copy(p, c.prefix[c.off:])
		c.off += n
		if c.off >= len(c.prefix) {
			c.prefix = nil
			c.off = 0
			c.prefixDone.Store(true)
		}
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *PrefixConn) CloseWrite() error {
	if err, ok := closeWriteViaUnwrap(c.Conn); ok {
		return err
	}
	return c.Conn.Close()
}

func (c *PrefixConn) Upstream() net.Conn {
	return c.Conn
}

func writeAllBytes(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func closeWriteViaUnwrap(c any) (error, bool) {
	cur := c
	for i := 0; i < 16 && cur != nil; i++ {
		if cw, ok := cur.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite(), true
		}
		var next any
		switch w := cur.(type) {
		case interface{ Raw() net.Conn }:
			next = w.Raw()
		case interface{ RawConn() net.Conn }:
			next = w.RawConn()
		case interface{ Upstream() net.Conn }:
			next = w.Upstream()
		case interface{ Upstream() any }:
			next = w.Upstream()
		}
		if next == nil || next == cur {
			break
		}
		cur = next
	}
	return nil, false
}

// DeriveInPlaceUpgradeTag derives PRK, CHHash, and UpgradeTag for fast-path ServerHello tag checks.
func DeriveInPlaceUpgradeTag(sharedECH, salt, chHS []byte) (prk [32]byte, chHash [32]byte, upgradeTag [16]byte, err error) {
	if len(sharedECH) != 32 || len(salt) != 32 || len(chHS) < 4 {
		return prk, chHash, upgradeTag, errors.New("invalid in-place ECH key material")
	}
	chHash = sha256.Sum256(chHS)
	extracted := hkdf.Extract(sha256.New, sharedECH, salt)
	copy(prk[:], extracted)

	var infoBuf [72]byte
	tagInfo := append(infoBuf[:0], "xray-ech-in-place-reality-tag-v1"...)
	tagInfo = append(tagInfo, chHash[:]...)
	if _, err = io.ReadFull(hkdf.Expand(sha256.New, prk[:], tagInfo), upgradeTag[:]); err != nil {
		return prk, chHash, upgradeTag, err
	}
	return prk, chHash, upgradeTag, nil
}

// DeriveInPlaceAuthAndVision derives REALITY authKey and Vision UUID lazily when upgrade triggers.
func DeriveInPlaceAuthAndVision(prk, chHash [32]byte) (authKey [32]byte, visionUUID [16]byte, err error) {
	var infoBuf [72]byte
	authInfo := append(infoBuf[:0], "xray-ech-in-place-reality-auth-v1"...)
	authInfo = append(authInfo, chHash[:]...)
	if _, err = io.ReadFull(hkdf.Expand(sha256.New, prk[:], authInfo), authKey[:]); err != nil {
		return authKey, visionUUID, err
	}

	uuidInfo := append(infoBuf[:0], "xray-ech-in-place-vision-uuid-v1"...)
	uuidInfo = append(uuidInfo, chHash[:]...)
	if _, err = io.ReadFull(hkdf.Expand(sha256.New, prk[:], uuidInfo), visionUUID[:]); err != nil {
		return authKey, visionUUID, err
	}
	return authKey, visionUUID, nil
}

// DeriveInPlaceUpgradeMaterial derives upgradeTag, REALITY authKey, and Vision UUID from sharedECH,
// precomputed salt, and masked ClientHello handshake bytes (chHS = maskedCH[5:]).
func DeriveInPlaceUpgradeMaterial(sharedECH, salt, chHS []byte) (upgradeTag [16]byte, authKey [32]byte, visionUUID [16]byte, err error) {
	prk, chHash, upgradeTag, err := DeriveInPlaceUpgradeTag(sharedECH, salt, chHS)
	if err != nil {
		return upgradeTag, authKey, visionUUID, err
	}
	authKey, visionUUID, err = DeriveInPlaceAuthAndVision(prk, chHash)
	return upgradeTag, authKey, visionUUID, err
}

func deriveInPlaceOverrideSecretWithHash(sharedEB, sharedECH, salt []byte, chHash [32]byte, outLen int) ([]byte, error) {
	var ikm [64]byte
	copy(ikm[:32], sharedEB)
	copy(ikm[32:], sharedECH)
	prk := hkdf.Extract(sha256.New, ikm[:], salt)

	var infoBuf [72]byte
	info := append(infoBuf[:0], "xray-ech-in-place-reality-secret-v1"...)
	info = append(info, chHash[:]...)
	out := make([]byte, outLen)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, info), out); err != nil {
		return nil, err
	}
	return out, nil
}

func deriveInPlaceOverrideSecret(sharedEB, sharedECH, salt, chHS []byte, outLen int) ([]byte, error) {
	return deriveInPlaceOverrideSecretWithHash(sharedEB, sharedECH, salt, sha256.Sum256(chHS), outLen)
}

// MatchInPlaceUpgradeTag returns true (and the ServerHello record length) iff shBytes begins
// with a complete TLS 1.3 ServerHello record whose Random[0:16] matches expectedTag.
func MatchInPlaceUpgradeTag(shBytes []byte, expectedTag [16]byte) (bool, int) {
	if len(shBytes) < 49 || shBytes[0] != tlsRecHandshake {
		return false, 0
	}
	recLen := int(binary.BigEndian.Uint16(shBytes[3:5]))
	total := 5 + recLen
	if recLen < 44 || total > len(shBytes) {
		return false, 0
	}
	hs := shBytes[5:total]
	if hs[0] != tlsHSTypeServerHello || hs[4] != 0x03 || hs[5] != 0x03 {
		return false, 0
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen != len(hs) || len(hs) < 44 {
		return false, 0
	}
	if bytes.Equal(hs[6:38], hrrMagicRandom[:]) {
		return false, 0
	}
	if hmac.Equal(hs[6:22], expectedTag[:]) {
		return true, total
	}
	return false, 0
}

type tls13Suite struct {
	id        uint16
	hashFn    func() hash.Hash
	hashLen   int
	keyLen    int
	emptyHash []byte
	derived1  []byte
	newAEAD   func(key []byte) (cipher.AEAD, error)
}

func getTLS13Suite(id uint16) (tls13Suite, bool) {
	switch id {
	case tlsCipherAES128GCM:
		return tls13Suite{
			id:        tlsCipherAES128GCM,
			hashFn:    sha256.New,
			hashLen:   32,
			keyLen:    16,
			emptyHash: tls13EmptyHashSHA256[:],
			derived1:  tls13Derived1SHA256[:],
			newAEAD: func(key []byte) (cipher.AEAD, error) {
				b, err := aes.NewCipher(key)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(b)
			},
		}, true
	case tlsCipherAES256GCM:
		return tls13Suite{
			id:        tlsCipherAES256GCM,
			hashFn:    sha512.New384,
			hashLen:   48,
			keyLen:    32,
			emptyHash: tls13EmptyHashSHA384[:],
			derived1:  tls13Derived1SHA384[:],
			newAEAD: func(key []byte) (cipher.AEAD, error) {
				b, err := aes.NewCipher(key)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(b)
			},
		}, true
	case tlsCipherChaCha20Poly1305:
		return tls13Suite{
			id:        tlsCipherChaCha20Poly1305,
			hashFn:    sha256.New,
			hashLen:   32,
			keyLen:    32,
			emptyHash: tls13EmptyHashSHA256[:],
			derived1:  tls13Derived1SHA256[:],
			newAEAD:   chacha20poly1305.New,
		}, true
	default:
		return tls13Suite{}, false
	}
}

func hkdfExpandLabel(hashFn func() hash.Hash, secret []byte, label string, ctxBytes []byte, length int) ([]byte, error) {
	fullLabelLen := 6 + len(label)
	var infoBuf [128]byte
	info := infoBuf[:0]
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(fullLabelLen))
	info = append(info, "tls13 "...)
	info = append(info, label...)
	info = append(info, byte(len(ctxBytes)))
	info = append(info, ctxBytes...)
	out := make([]byte, length)
	if _, err := io.ReadFull(hkdf.Expand(hashFn, secret, info), out); err != nil {
		return nil, err
	}
	return out, nil
}

type tls13TrafficState struct {
	aead cipher.AEAD
	iv   [12]byte
	seq  uint64
}

func newTLS13TrafficState(suite tls13Suite, trafficSecret []byte) (tls13TrafficState, error) {
	var st tls13TrafficState
	key, err := hkdfExpandLabel(suite.hashFn, trafficSecret, "key", nil, suite.keyLen)
	if err != nil {
		return st, err
	}
	iv, err := hkdfExpandLabel(suite.hashFn, trafficSecret, "iv", nil, 12)
	if err != nil {
		return st, err
	}
	aead, err := suite.newAEAD(key)
	if err != nil {
		return st, err
	}
	st.aead = aead
	copy(st.iv[:], iv)
	return st, nil
}

func (st *tls13TrafficState) fillNonce(dst *[12]byte, seq uint64) {
	*dst = st.iv
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	for i := 0; i < 8; i++ {
		dst[4+i] ^= seqBuf[i]
	}
}

func (st *tls13TrafficState) sealRecordInto(dst []byte, innerType byte, payload []byte, padLen int) ([]byte, error) {
	plainLen := len(payload) + 1 + padLen
	if plainLen > tls13MaxPlaintext+1 || len(payload) > tls13MaxPlaintext {
		return nil, errors.New("tls13: plaintext too large")
	}
	if st.seq >= maxTLS13Seq {
		return nil, errTLS13SeqOverflow
	}
	ctLen := plainLen + st.aead.Overhead()
	need := 5 + ctLen
	start := len(dst)
	if cap(dst)-start < need {
		grown := make([]byte, start+need, start+need+256)
		copy(grown, dst)
		dst = grown
	} else {
		dst = dst[:start+need]
	}
	rec := dst[start : start+need]
	rec[0] = tlsRecAppData
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(ctLen))
	copy(rec[5:], payload)
	rec[5+len(payload)] = innerType
	for i := 5 + len(payload) + 1; i < 5+plainLen; i++ {
		rec[i] = 0
	}

	var nonce [12]byte
	st.fillNonce(&nonce, st.seq)
	st.seq++
	st.aead.Seal(rec[5:5], nonce[:], rec[5:5+plainLen], rec[:5])
	return dst, nil
}

func (st *tls13TrafficState) openRecord(recHeader, ciphertext []byte) (byte, []byte, error) {
	if st.seq >= maxTLS13Seq {
		return 0, nil, errTLS13SeqOverflow
	}
	var nonce [12]byte
	st.fillNonce(&nonce, st.seq)
	pt, err := st.aead.Open(ciphertext[:0], nonce[:], ciphertext, recHeader)
	if err != nil {
		return 0, nil, err
	}
	st.seq++
	if len(pt) > tls13MaxPlaintext+1 {
		return 0, nil, errors.New("tls13: decrypted inner plaintext too large")
	}
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, nil, errors.New("tls13: missing inner content type")
	}
	content := pt[:i]
	if len(content) > tls13MaxPlaintext {
		return 0, nil, errors.New("tls13: inner fragment too large")
	}
	return pt[i], content, nil
}

type tls13HandshakeSchedule struct {
	suite          tls13Suite
	clientHS       []byte
	serverHS       []byte
	masterSecret   []byte
	clientFinished []byte
	serverFinished []byte
}

func computeTLS13HandshakeSchedule(suite tls13Suite, overrideSecret, transcriptSH []byte) (*tls13HandshakeSchedule, error) {
	hsSecret := hkdf.Extract(suite.hashFn, overrideSecret, suite.derived1)
	clientHS, err := hkdfExpandLabel(suite.hashFn, hsSecret, "c hs traffic", transcriptSH, suite.hashLen)
	if err != nil {
		return nil, err
	}
	serverHS, err := hkdfExpandLabel(suite.hashFn, hsSecret, "s hs traffic", transcriptSH, suite.hashLen)
	if err != nil {
		return nil, err
	}
	derived2, err := hkdfExpandLabel(suite.hashFn, hsSecret, "derived", suite.emptyHash, suite.hashLen)
	if err != nil {
		return nil, err
	}
	var zeros [48]byte
	masterSecret := hkdf.Extract(suite.hashFn, zeros[:suite.hashLen], derived2)
	clientFinKey, err := hkdfExpandLabel(suite.hashFn, clientHS, "finished", nil, suite.hashLen)
	if err != nil {
		return nil, err
	}
	serverFinKey, err := hkdfExpandLabel(suite.hashFn, serverHS, "finished", nil, suite.hashLen)
	if err != nil {
		return nil, err
	}
	return &tls13HandshakeSchedule{
		suite:          suite,
		clientHS:       clientHS,
		serverHS:       serverHS,
		masterSecret:   masterSecret,
		clientFinished: clientFinKey,
		serverFinished: serverFinKey,
	}, nil
}

func deriveTLS13AppSecrets(suite tls13Suite, masterSecret, transcriptSF []byte) (clientApp, serverApp []byte, err error) {
	clientApp, err = hkdfExpandLabel(suite.hashFn, masterSecret, "c ap traffic", transcriptSF, suite.hashLen)
	if err != nil {
		return nil, nil, err
	}
	serverApp, err = hkdfExpandLabel(suite.hashFn, masterSecret, "s ap traffic", transcriptSF, suite.hashLen)
	if err != nil {
		return nil, nil, err
	}
	return clientApp, serverApp, nil
}

type tls13Schedule struct {
	suite          tls13Suite
	clientHS       []byte
	serverHS       []byte
	clientApp      []byte
	serverApp      []byte
	clientFinished []byte
	serverFinished []byte
}

func computeTLS13Schedule(suite tls13Suite, overrideSecret, transcriptSH, transcriptSF []byte) (*tls13Schedule, error) {
	hs, err := computeTLS13HandshakeSchedule(suite, overrideSecret, transcriptSH)
	if err != nil {
		return nil, err
	}
	clientApp, serverApp, err := deriveTLS13AppSecrets(suite, hs.masterSecret, transcriptSF)
	if err != nil {
		return nil, err
	}
	return &tls13Schedule{
		suite:          suite,
		clientHS:       hs.clientHS,
		serverHS:       hs.serverHS,
		clientApp:      clientApp,
		serverApp:      serverApp,
		clientFinished: hs.clientFinished,
		serverFinished: hs.serverFinished,
	}, nil
}

func computeFinishedHMAC(hashFn func() hash.Hash, finKey, transcript []byte) []byte {
	mac := hmac.New(hashFn, finKey)
	mac.Write(transcript)
	return mac.Sum(nil)
}

func buildCertVerifyInput(dst *[162]byte, transcriptCert []byte) []byte {
	for i := 0; i < 64; i++ {
		dst[i] = 0x20
	}
	const ctxStr = "TLS 1.3, server CertificateVerify\x00"
	copy(dst[64:], ctxStr)
	copy(dst[64+len(ctxStr):], transcriptCert)
	return dst[:64+len(ctxStr)+len(transcriptCert)]
}

func buildInPlaceFinishedMsg(finKey, transcript []byte, hashFn func() hash.Hash) []byte {
	vd := computeFinishedHMAC(hashFn, finKey, transcript)
	hs := make([]byte, 4+len(vd))
	hs[0] = tlsHSTypeFinished
	hs[1] = byte(len(vd) >> 16)
	hs[2] = byte(len(vd) >> 8)
	hs[3] = byte(len(vd))
	copy(hs[4:], vd)
	return hs
}

// InPlaceTLS13Conn implements a RFC 8446 TLS 1.3 encrypted net.Conn after in-place REALITY upgrade.
type InPlaceTLS13Conn struct {
	raw          net.Conn
	cipher       uint16
	readState    tls13TrafficState
	writeState   tls13TrafficState
	hasSessionID bool

	interrupted atomic.Bool
	closed      atomic.Bool

	readMu     sync.Mutex
	rawBuf     []byte
	rawStart   int
	rawEnd     int
	readErr    error
	appBuf     []byte
	appOff     int
	peerClosed bool

	writeMu     sync.Mutex
	writeBuf    []byte
	writeErr    error
	writeClosed bool
	closeOnce   sync.Once
	notifyOnce  sync.Once
}

func isTimeoutNetErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *InPlaceTLS13Conn) ensureRawBuf(minSize int) {
	if len(c.rawBuf) >= minSize {
		return
	}
	size := 32768
	if minSize > size {
		size = minSize
	}
	nb := make([]byte, size)
	if c.rawEnd > c.rawStart {
		copy(nb, c.rawBuf[c.rawStart:c.rawEnd])
		c.rawEnd -= c.rawStart
		c.rawStart = 0
	} else {
		c.rawStart = 0
		c.rawEnd = 0
	}
	c.rawBuf = nb
}

func (c *InPlaceTLS13Conn) trySliceRawRecord() (recType byte, hdr [5]byte, body []byte, ok bool, err error) {
	avail := c.rawEnd - c.rawStart
	if avail < 5 {
		return 0, hdr, nil, false, nil
	}
	copy(hdr[:], c.rawBuf[c.rawStart:c.rawStart+5])
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > tls13MaxPlaintext+256 {
		return 0, hdr, nil, false, errors.New("tls13: record too large")
	}
	if avail < 5+recLen {
		return 0, hdr, nil, false, nil
	}
	body = c.rawBuf[c.rawStart+5 : c.rawStart+5+recLen]
	c.rawStart += 5 + recLen
	if c.rawStart == c.rawEnd {
		c.rawStart = 0
		c.rawEnd = 0
	}
	return hdr[0], hdr, body, true, nil
}

func (c *InPlaceTLS13Conn) readRawRecord() (byte, [5]byte, []byte, error) {
	var hdr [5]byte
	if c.readErr != nil {
		return 0, hdr, nil, c.readErr
	}
	c.ensureRawBuf(32768)

	emptyReads := 0
	for {
		recType, h, body, ok, perr := c.trySliceRawRecord()
		if perr != nil {
			c.readErr = perr
			return 0, h, nil, perr
		}
		if ok {
			return recType, h, body, nil
		}

		need := 5
		if c.rawEnd-c.rawStart >= 5 {
			need = 5 + int(binary.BigEndian.Uint16(c.rawBuf[c.rawStart+3:c.rawStart+5]))
			if need > len(c.rawBuf) {
				c.ensureRawBuf(need)
			}
		}
		if c.rawStart > 0 && len(c.rawBuf)-c.rawStart < need {
			copy(c.rawBuf, c.rawBuf[c.rawStart:c.rawEnd])
			c.rawEnd -= c.rawStart
			c.rawStart = 0
		} else if c.rawStart == c.rawEnd {
			c.rawStart = 0
			c.rawEnd = 0
		}

		n, rerr := c.raw.Read(c.rawBuf[c.rawEnd:])
		if n > 0 {
			c.rawEnd += n
			emptyReads = 0
		} else if rerr == nil {
			emptyReads++
			if emptyReads >= 100 {
				c.readErr = io.ErrNoProgress
				return 0, h, nil, io.ErrNoProgress
			}
		}
		if rerr != nil {
			recType, h, body, ok, perr := c.trySliceRawRecord()
			if perr != nil {
				c.readErr = perr
				return 0, h, nil, perr
			}
			if ok {
				return recType, h, body, nil
			}
			if isTimeoutNetErr(rerr) {
				return 0, h, nil, rerr
			}
			if errors.Is(rerr, io.EOF) && c.rawEnd > c.rawStart {
				rerr = io.ErrUnexpectedEOF
			}
			c.readErr = rerr
			return 0, h, nil, rerr
		}
	}
}

func (c *InPlaceTLS13Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.appOff < len(c.appBuf) {
		n := copy(p, c.appBuf[c.appOff:])
		c.appOff += n
		if c.appOff >= len(c.appBuf) {
			c.appBuf = nil
			c.appOff = 0
		}
		return n, nil
	}
	if c.peerClosed {
		return 0, io.EOF
	}
	if c.readErr != nil {
		return 0, c.readErr
	}

	emptyCount := 0
	for {
		recType, hdr, body, err := c.readRawRecord()
		if err != nil {
			return 0, err
		}
		if recType != tlsRecAppData {
			c.readErr = fmt.Errorf("tls13: unexpected post-handshake record type 0x%02x", recType)
			return 0, c.readErr
		}
		innerType, pt, err := c.readState.openRecord(hdr[:], body)
		if err != nil {
			c.readErr = err
			return 0, err
		}
		switch innerType {
		case tlsRecAppData:
			if len(pt) == 0 {
				emptyCount++
				if emptyCount > maxConsecutiveEmptyRecords {
					c.readErr = errors.New("tls13: too many consecutive empty records")
					return 0, c.readErr
				}
				continue
			}
			n := copy(p, pt)
			if n < len(pt) {
				c.appBuf = pt[n:]
				c.appOff = 0
			}
			return n, nil
		case tlsRecAlert:
			if len(pt) != 2 {
				c.readErr = errors.New("tls13: invalid alert record length")
				return 0, c.readErr
			}
			if pt[1] == 0 {
				c.peerClosed = true
				return 0, io.EOF
			}
			c.readErr = fmt.Errorf("tls13: peer sent fatal alert level=%d desc=%d", pt[0], pt[1])
			return 0, c.readErr
		case tlsRecHandshake:
			if len(pt) == 0 {
				c.readErr = errors.New("tls13: empty post-handshake message")
				return 0, c.readErr
			}
			emptyCount++
			if emptyCount > maxConsecutiveEmptyRecords {
				c.readErr = errors.New("tls13: too many post-handshake messages")
				return 0, c.readErr
			}
			continue
		default:
			c.readErr = fmt.Errorf("tls13: unknown inner type 0x%02x", innerType)
			return 0, c.readErr
		}
	}
}

func (c *InPlaceTLS13Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeClosed || c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}

	out := c.writeBuf[:0]
	total := 0
	flushed := 0
	for total < len(p) {
		end := total + tls13MaxPlaintext
		if end > len(p) {
			end = len(p)
		}
		var err error
		out, err = c.writeState.sealRecordInto(out, tlsRecAppData, p[total:end], 0)
		if err != nil {
			c.writeBuf = out[:0]
			c.writeErr = err
			return flushed, err
		}
		total = end
		if len(out) >= 32768 || total == len(p) {
			if werr := writeAllBytes(c.raw, out); werr != nil {
				c.writeBuf = out[:0]
				c.writeErr = werr
				return flushed, werr
			}
			flushed = total
			out = out[:0]
		}
	}
	c.writeBuf = out[:0]
	return flushed, nil
}

func (c *InPlaceTLS13Conn) writeCloseNotifyLocked(deadline time.Duration) {
	c.notifyOnce.Do(func() {
		if c.writeClosed || c.writeErr != nil {
			return
		}
		out, err := c.writeState.sealRecordInto(c.writeBuf[:0], tlsRecAlert, []byte{1, 0}, 0)
		if err == nil {
			_ = c.raw.SetWriteDeadline(time.Now().Add(deadline))
			_ = writeAllBytes(c.raw, out)
			_ = c.raw.SetWriteDeadline(time.Time{})
		}
		c.writeBuf = out[:0]
		c.writeClosed = true
	})
}

func (c *InPlaceTLS13Conn) CloseWrite() error {
	c.writeMu.Lock()
	if c.closed.Load() {
		c.writeMu.Unlock()
		return net.ErrClosed
	}
	c.writeCloseNotifyLocked(closeWriteFlushTimeout)
	c.writeMu.Unlock()
	if err, ok := closeWriteViaUnwrap(c.raw); ok {
		return err
	}
	return nil
}

func (c *InPlaceTLS13Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.interrupted.Store(true)
		if c.writeMu.TryLock() {
			c.writeCloseNotifyLocked(closeNotifyWriteTimeout)
			c.writeMu.Unlock()
		}
		err = c.raw.Close()
	})
	return err
}

func (c *InPlaceTLS13Conn) LocalAddr() net.Addr              { return c.raw.LocalAddr() }
func (c *InPlaceTLS13Conn) RemoteAddr() net.Addr             { return c.raw.RemoteAddr() }
func (c *InPlaceTLS13Conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *InPlaceTLS13Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *InPlaceTLS13Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

func extractClientHelloSessionID(maskedCH []byte) []byte {
	if len(maskedCH) < 5+4+35 {
		return nil
	}
	sidPos := 5 + 4 + 2 + 32
	sidLen := int(maskedCH[sidPos])
	if sidPos+1+sidLen > len(maskedCH) {
		return nil
	}
	return maskedCH[sidPos+1 : sidPos+1+sidLen]
}

func parseInPlaceServerHello(shHS []byte, expectedSessionID []byte) (cipherSuite uint16, sessionID []byte, serverPubBytes [32]byte, err error) {
	if len(shHS) < 4+40 || shHS[0] != tlsHSTypeServerHello {
		return 0, nil, serverPubBytes, errors.New("tls13: invalid ServerHello")
	}
	hsLen := int(shHS[1])<<16 | int(shHS[2])<<8 | int(shHS[3])
	if 4+hsLen != len(shHS) {
		return 0, nil, serverPubBytes, errors.New("tls13: ServerHello length mismatch")
	}
	body := shHS[4:]
	if body[0] != 0x03 || body[1] != 0x03 {
		return 0, nil, serverPubBytes, errors.New("tls13: invalid ServerHello legacy_version")
	}
	if bytes.Equal(body[2:34], hrrMagicRandom[:]) || bytes.Equal(body[26:33], downgradeSentinelPrefix) {
		return 0, nil, serverPubBytes, errors.New("tls13: unexpected ServerHello random sentinel")
	}
	pos := 2 + 32
	sidLen := int(body[pos])
	pos++
	if pos+sidLen+3 > len(body) {
		return 0, nil, serverPubBytes, errors.New("tls13: truncated ServerHello sessionID")
	}
	sessionID = body[pos : pos+sidLen]
	if !bytes.Equal(sessionID, expectedSessionID) {
		return 0, nil, serverPubBytes, errors.New("tls13: ServerHello session_id echo mismatch")
	}
	pos += sidLen
	cipherSuite = binary.BigEndian.Uint16(body[pos : pos+2])
	if body[pos+2] != 0x00 {
		return 0, nil, serverPubBytes, errors.New("tls13: invalid ServerHello compression_method")
	}
	pos += 3
	if pos+2 > len(body) {
		return 0, nil, serverPubBytes, errors.New("tls13: missing ServerHello extensions")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extLen != len(body) {
		return 0, nil, serverPubBytes, errors.New("tls13: ServerHello extension length mismatch")
	}
	end := pos + extLen
	var sawTLS13, sawKS bool
	for pos < end {
		if pos+4 > end {
			return 0, nil, serverPubBytes, errors.New("tls13: truncated ServerHello extension header")
		}
		typ := binary.BigEndian.Uint16(body[pos : pos+2])
		dLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+dLen > end {
			return 0, nil, serverPubBytes, errors.New("tls13: truncated ServerHello extension")
		}
		data := body[pos : pos+dLen]
		pos += dLen
		switch typ {
		case echExtSupportedVersions:
			if sawTLS13 {
				return 0, nil, serverPubBytes, errors.New("tls13: duplicate supported_versions extension")
			}
			if len(data) != 2 || binary.BigEndian.Uint16(data) != 0x0304 {
				return 0, nil, serverPubBytes, errors.New("tls13: invalid supported_versions in ServerHello")
			}
			sawTLS13 = true
		case tlsExtKeyShare:
			if sawKS {
				return 0, nil, serverPubBytes, errors.New("tls13: duplicate key_share extension")
			}
			if len(data) < 4 {
				return 0, nil, serverPubBytes, errors.New("tls13: short ServerHello key_share")
			}
			grp := binary.BigEndian.Uint16(data[0:2])
			kLen := int(binary.BigEndian.Uint16(data[2:4]))
			if 4+kLen != len(data) {
				return 0, nil, serverPubBytes, errors.New("tls13: ServerHello key_share len mismatch")
			}
			if grp == tlsGroupX25519 && kLen == 32 {
				copy(serverPubBytes[:], data[4:])
				sawKS = true
			} else if grp == tlsGroupX25519MLKEM768 && kLen == mlkem768CiphertextBytes+32 {
				copy(serverPubBytes[:], data[4+mlkem768CiphertextBytes:])
				sawKS = true
			} else {
				return 0, nil, serverPubBytes, fmt.Errorf("tls13: unsupported key_share group 0x%04x len=%d", grp, kLen)
			}
		}
	}
	if !sawTLS13 || !sawKS {
		return 0, nil, serverPubBytes, errors.New("tls13: missing supported_versions or key_share in ServerHello")
	}
	return cipherSuite, sessionID, serverPubBytes, nil
}

// UpgradeClientInPlaceREALITY finishes the TLS 1.3 handshake in-place on rawConn using prefixBytes
// leftover from ServerHello probing, already-transmitted MaskedCH, already-received ServerHello, and ECHMaskSession.
func UpgradeClientInPlaceREALITY(rawConn net.Conn, prefixBytes []byte, sess *ECHMaskSession, shRecord []byte, timeout time.Duration) (*InPlaceTLS13Conn, error) {
	if sess == nil || sess.EphPriv == nil || len(sess.SharedECH) != 32 || len(sess.MaskedCH) < 9 || len(shRecord) < 49 {
		return nil, errors.New("invalid in-place client upgrade parameters")
	}
	if sess.PRK != [32]byte{} && sess.AuthKey == [32]byte{} {
		authKey, visionUUID, dErr := DeriveInPlaceAuthAndVision(sess.PRK, sess.CHHash)
		if dErr != nil {
			return nil, dErr
		}
		sess.AuthKey = authKey
		sess.VisionUUID = visionUUID
	}
	if timeout > 0 {
		_ = rawConn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = rawConn.SetReadDeadline(time.Time{}) }()
	}

	shHS := shRecord[5:]
	cipherSuite, sessionID, srvPubBytes, err := parseInPlaceServerHello(shHS, extractClientHelloSessionID(sess.MaskedCH))
	if err != nil {
		return nil, err
	}
	suite, ok := getTLS13Suite(cipherSuite)
	if !ok {
		return nil, fmt.Errorf("tls13: unsupported cipher suite 0x%04x", cipherSuite)
	}
	srvPub, err := ecdh.X25519().NewPublicKey(srvPubBytes[:])
	if err != nil {
		return nil, err
	}
	sharedEB, err := sess.EphPriv.ECDH(srvPub)
	if err != nil {
		return nil, err
	}

	chHS := sess.MaskedCH[5:]
	chHash := sess.CHHash
	if chHash == [32]byte{} {
		chHash = sha256.Sum256(chHS)
	}
	overrideSecret, err := deriveInPlaceOverrideSecretWithHash(sharedEB, sess.SharedECH, sess.Salt[:], chHash, suite.hashLen)
	if err != nil {
		return nil, err
	}

	th := suite.hashFn()
	th.Write(chHS)
	th.Write(shHS)
	transcriptSH := th.Sum(nil)

	hsSched, err := computeTLS13HandshakeSchedule(suite, overrideSecret, transcriptSH)
	if err != nil {
		return nil, err
	}
	serverHSState, err := newTLS13TrafficState(suite, hsSched.serverHS)
	if err != nil {
		return nil, err
	}
	clientHSState, err := newTLS13TrafficState(suite, hsSched.clientHS)
	if err != nil {
		return nil, err
	}

	c := &InPlaceTLS13Conn{
		raw:          rawConn,
		cipher:       cipherSuite,
		hasSessionID: len(sessionID) > 0,
	}
	if len(prefixBytes) > 0 {
		c.ensureRawBuf(len(prefixBytes))
		copy(c.rawBuf, prefixBytes)
		c.rawEnd = len(prefixBytes)
	}

	var hsStream []byte
	var leafPub ed25519.PublicKey
	var sawCCS, sawEncHS, sawEE, sawCert, sawCV, sawFin bool
	var certVerifyTranscript []byte
	var serverFinTranscript []byte

	for !sawFin {
		recType, hdr, body, rerr := c.readRawRecord()
		if rerr != nil {
			return nil, rerr
		}
		if recType == tlsRecChangeCipherSpec {
			if sawCCS || sawEncHS || len(body) != 1 || body[0] != 0x01 {
				return nil, errors.New("tls13: invalid or unexpected CCS during server flight")
			}
			sawCCS = true
			continue
		}
		if recType != tlsRecAppData {
			return nil, fmt.Errorf("tls13: unexpected record type 0x%02x during server flight", recType)
		}
		innerType, pt, oerr := serverHSState.openRecord(hdr[:], body)
		if oerr != nil {
			return nil, fmt.Errorf("tls13: server handshake decrypt failed: %w", oerr)
		}
		if innerType != tlsRecHandshake {
			return nil, fmt.Errorf("tls13: unexpected inner content type 0x%02x", innerType)
		}
		if len(pt) == 0 {
			return nil, errors.New("tls13: empty handshake record in server flight")
		}
		sawEncHS = true
		if len(hsStream)+len(pt) > maxInPlaceHSStream {
			return nil, errors.New("tls13: server handshake stream exceeds limit")
		}
		hsStream = append(hsStream, pt...)

		for len(hsStream) >= 4 {
			msgLen := int(hsStream[1])<<16 | int(hsStream[2])<<8 | int(hsStream[3])
			totalMsg := 4 + msgLen
			if totalMsg > maxInPlaceHSStream {
				return nil, errors.New("tls13: server handshake message exceeds limit")
			}
			if len(hsStream) < totalMsg {
				break
			}
			msg := hsStream[:totalMsg]
			hsStream = hsStream[totalMsg:]

			switch msg[0] {
			case tlsHSTypeEncryptedExtensions:
				if sawEE {
					return nil, errors.New("tls13: duplicate EncryptedExtensions")
				}
				sawEE = true
				th.Write(msg)
			case tlsHSTypeCertificate:
				if !sawEE || sawCert {
					return nil, errors.New("tls13: unexpected Certificate order")
				}
				sawCert = true
				certDER, err := parseInPlaceCertificateEntry(msg[4:])
				if err != nil {
					return nil, err
				}
				cert, err := x509.ParseCertificate(certDER)
				if err != nil {
					return nil, err
				}
				pub, ok := cert.PublicKey.(ed25519.PublicKey)
				if !ok {
					return nil, errors.New("tls13: REALITY cert key is not Ed25519")
				}
				mac := hmac.New(sha512.New, sess.AuthKey[:])
				mac.Write(pub)
				if !hmac.Equal(mac.Sum(nil), cert.Signature) {
					return nil, errors.New("tls13: REALITY authentication HMAC failed")
				}
				leafPub = pub
				th.Write(msg)
				certVerifyTranscript = th.Sum(nil)
			case tlsHSTypeCertificateVerify:
				if !sawCert || sawCV || len(msg) < 8 {
					return nil, errors.New("tls13: unexpected CertificateVerify")
				}
				sawCV = true
				alg := binary.BigEndian.Uint16(msg[4:6])
				sigLen := int(binary.BigEndian.Uint16(msg[6:8]))
				if alg != tlsSigEd25519 || 8+sigLen != len(msg) {
					return nil, errors.New("tls13: invalid CertificateVerify format")
				}
				var msgBuf [162]byte
				if !ed25519.Verify(leafPub, buildCertVerifyInput(&msgBuf, certVerifyTranscript), msg[8:]) {
					return nil, errors.New("tls13: CertificateVerify Ed25519 signature invalid")
				}
				th.Write(msg)
				serverFinTranscript = th.Sum(nil)
			case tlsHSTypeFinished:
				if !sawCV || sawFin {
					return nil, errors.New("tls13: unexpected Finished")
				}
				expectedSF := computeFinishedHMAC(suite.hashFn, hsSched.serverFinished, serverFinTranscript)
				if !hmac.Equal(msg[4:], expectedSF) {
					return nil, errors.New("tls13: server Finished verification failed")
				}
				th.Write(msg)
				sawFin = true
			default:
				return nil, fmt.Errorf("tls13: unexpected handshake message type %d", msg[0])
			}
			if sawFin && len(hsStream) > 0 {
				return nil, errors.New("tls13: trailing handshake bytes after server Finished")
			}
		}
	}

	transcriptSF := th.Sum(nil)
	clientApp, serverApp, err := deriveTLS13AppSecrets(suite, hsSched.masterSecret, transcriptSF)
	if err != nil {
		return nil, err
	}
	c.readState, err = newTLS13TrafficState(suite, serverApp)
	if err != nil {
		return nil, err
	}
	c.writeState, err = newTLS13TrafficState(suite, clientApp)
	if err != nil {
		return nil, err
	}

	cfHS := buildInPlaceFinishedMsg(hsSched.clientFinished, transcriptSF, suite.hashFn)
	var outBuf [128]byte
	out := outBuf[:0]
	if c.hasSessionID {
		out = append(out, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	}
	out, err = clientHSState.sealRecordInto(out, tlsRecHandshake, cfHS, 0)
	if err != nil {
		return nil, err
	}
	if timeout > 0 {
		_ = rawConn.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = rawConn.SetWriteDeadline(time.Time{}) }()
	}
	if err := writeAllBytes(rawConn, out); err != nil {
		return nil, err
	}
	return c, nil
}

func parseInPlaceCertificateEntry(body []byte) ([]byte, error) {
	if len(body) < 1+3 || body[0] != 0 {
		return nil, errors.New("tls13: invalid Certificate request context")
	}
	pos := 1
	listLen := int(body[pos])<<16 | int(body[pos+1])<<8 | int(body[pos+2])
	pos += 3
	if pos+listLen != len(body) || listLen < 5 {
		return nil, errors.New("tls13: certificate_list length mismatch")
	}
	certLen := int(body[pos])<<16 | int(body[pos+1])<<8 | int(body[pos+2])
	pos += 3
	if certLen <= 0 || pos+certLen+2 > len(body) {
		return nil, errors.New("tls13: truncated certificate_data")
	}
	return body[pos : pos+certLen], nil
}
