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

	tlsHSTypeServerHello        byte = 0x02
	tlsHSTypeEncryptedExtensions byte = 0x08
	tlsHSTypeCertificate        byte = 0x0b
	tlsHSTypeCertificateVerify  byte = 0x0f
	tlsHSTypeFinished           byte = 0x14

	tlsSigEd25519 uint16 = 0x0807

	tls13MaxPlaintext = 16384
)

// ECHMaskSession holds per-connection ECH-Splice keying material needed for both direct splice
// and 0-RTT in-place REALITY TLS 1.3 + Vision upgrade.
type ECHMaskSession struct {
	MaskedCH   []byte
	EphPriv    *ecdh.PrivateKey
	SharedECH  []byte
	Salt       [32]byte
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

// DeriveInPlaceUpgradeMaterial derives upgradeTag, REALITY authKey, and Vision UUID from sharedECH,
// precomputed salt, and masked ClientHello handshake bytes (chHS = maskedCH[5:]).
func DeriveInPlaceUpgradeMaterial(sharedECH, salt, chHS []byte) (upgradeTag [16]byte, authKey [32]byte, visionUUID [16]byte, err error) {
	if len(sharedECH) != 32 || len(salt) != 32 || len(chHS) < 4 {
		return upgradeTag, authKey, visionUUID, errors.New("invalid in-place ECH key material")
	}
	chHash := sha256.Sum256(chHS)
	prk := hkdf.Extract(sha256.New, sharedECH, salt)

	var infoBuf [64]byte
	tagInfo := append(infoBuf[:0], "xray-ech-in-place-reality-tag-v1"...)
	tagInfo = append(tagInfo, chHash[:]...)
	if _, err = io.ReadFull(hkdf.Expand(sha256.New, prk, tagInfo), upgradeTag[:]); err != nil {
		return upgradeTag, authKey, visionUUID, err
	}

	authInfo := append(infoBuf[:0], "xray-ech-in-place-reality-auth-v1"...)
	authInfo = append(authInfo, chHash[:]...)
	if _, err = io.ReadFull(hkdf.Expand(sha256.New, prk, authInfo), authKey[:]); err != nil {
		return upgradeTag, authKey, visionUUID, err
	}

	uuidInfo := append(infoBuf[:0], "xray-ech-in-place-vision-uuid-v1"...)
	uuidInfo = append(uuidInfo, chHash[:]...)
	if _, err = io.ReadFull(hkdf.Expand(sha256.New, prk, uuidInfo), visionUUID[:]); err != nil {
		return upgradeTag, authKey, visionUUID, err
	}
	return upgradeTag, authKey, visionUUID, nil
}

func deriveInPlaceOverrideSecret(sharedEB, sharedECH, salt, chHS []byte, outLen int) ([]byte, error) {
	chHash := sha256.Sum256(chHS)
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

// MatchInPlaceUpgradeTag returns true (and the ServerHello record length) iff shBytes begins
// with a complete TLS 1.3 ServerHello record whose Random[0:16] matches expectedTag.
func MatchInPlaceUpgradeTag(shBytes []byte, expectedTag [16]byte) (bool, int) {
	if len(shBytes) < 5+4+34 || shBytes[0] != tlsRecHandshake {
		return false, 0
	}
	recLen := int(binary.BigEndian.Uint16(shBytes[3:5]))
	total := 5 + recLen
	if recLen < 38 || total > len(shBytes) {
		return false, 0
	}
	hs := shBytes[5:total]
	if hs[0] != tlsHSTypeServerHello {
		return false, 0
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen != len(hs) || len(hs) < 38 {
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
	id      uint16
	hashFn  func() hash.Hash
	hashLen int
	keyLen  int
	newAEAD func(key []byte) (cipher.AEAD, error)
}

func getTLS13Suite(id uint16) (tls13Suite, bool) {
	switch id {
	case tlsCipherAES128GCM:
		return tls13Suite{
			id:      tlsCipherAES128GCM,
			hashFn:  sha256.New,
			hashLen: 32,
			keyLen:  16,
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
			id:      tlsCipherAES256GCM,
			hashFn:  sha512.New384,
			hashLen: 48,
			keyLen:  32,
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
			id:      tlsCipherChaCha20Poly1305,
			hashFn:  sha256.New,
			hashLen: 32,
			keyLen:  32,
			newAEAD: chacha20poly1305.New,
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

func (st *tls13TrafficState) buildNonce(dst *[12]byte) {
	*dst = st.iv
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], st.seq)
	for i := 0; i < 8; i++ {
		dst[4+i] ^= seqBuf[i]
	}
	st.seq++
}

func (st *tls13TrafficState) sealRecord(innerType byte, payload []byte, padLen int) []byte {
	plainLen := len(payload) + 1 + padLen
	ctLen := plainLen + st.aead.Overhead()
	rec := make([]byte, 5+plainLen, 5+ctLen)
	rec[0] = tlsRecAppData
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(ctLen))
	copy(rec[5:], payload)
	rec[5+len(payload)] = innerType

	var nonce [12]byte
	st.buildNonce(&nonce)
	st.aead.Seal(rec[5:5], nonce[:], rec[5:5+plainLen], rec[:5])
	return rec[:5+ctLen]
}

func (st *tls13TrafficState) openRecord(recHeader, ciphertext []byte) (byte, []byte, error) {
	var nonce [12]byte
	st.buildNonce(&nonce)
	pt, err := st.aead.Open(ciphertext[:0], nonce[:], ciphertext, recHeader)
	if err != nil {
		return 0, nil, err
	}
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, nil, errors.New("tls13: missing inner content type")
	}
	return pt[i], pt[:i], nil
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
	emptyH := suite.hashFn()
	emptyHash := emptyH.Sum(nil)

	zeros := make([]byte, suite.hashLen)
	earlySecret := hkdf.Extract(suite.hashFn, zeros, zeros)
	derived1, err := hkdfExpandLabel(suite.hashFn, earlySecret, "derived", emptyHash, suite.hashLen)
	if err != nil {
		return nil, err
	}
	hsSecret := hkdf.Extract(suite.hashFn, overrideSecret, derived1)
	clientHS, err := hkdfExpandLabel(suite.hashFn, hsSecret, "c hs traffic", transcriptSH, suite.hashLen)
	if err != nil {
		return nil, err
	}
	serverHS, err := hkdfExpandLabel(suite.hashFn, hsSecret, "s hs traffic", transcriptSH, suite.hashLen)
	if err != nil {
		return nil, err
	}
	derived2, err := hkdfExpandLabel(suite.hashFn, hsSecret, "derived", emptyHash, suite.hashLen)
	if err != nil {
		return nil, err
	}
	masterSecret := hkdf.Extract(suite.hashFn, zeros, derived2)
	clientApp, err := hkdfExpandLabel(suite.hashFn, masterSecret, "c ap traffic", transcriptSF, suite.hashLen)
	if err != nil {
		return nil, err
	}
	serverApp, err := hkdfExpandLabel(suite.hashFn, masterSecret, "s ap traffic", transcriptSF, suite.hashLen)
	if err != nil {
		return nil, err
	}
	clientFinKey, err := hkdfExpandLabel(suite.hashFn, clientHS, "finished", nil, suite.hashLen)
	if err != nil {
		return nil, err
	}
	serverFinKey, err := hkdfExpandLabel(suite.hashFn, serverHS, "finished", nil, suite.hashLen)
	if err != nil {
		return nil, err
	}
	return &tls13Schedule{
		suite:          suite,
		clientHS:       clientHS,
		serverHS:       serverHS,
		clientApp:      clientApp,
		serverApp:      serverApp,
		clientFinished: clientFinKey,
		serverFinished: serverFinKey,
	}, nil
}

func computeFinishedHMAC(hashFn func() hash.Hash, finKey, transcript []byte) []byte {
	mac := hmac.New(hashFn, finKey)
	mac.Write(transcript)
	return mac.Sum(nil)
}

func buildCertVerifyInput(transcriptCert []byte) []byte {
	var msg [64 + 33 + 1 + 64]byte
	for i := 0; i < 64; i++ {
		msg[i] = 0x20
	}
	const ctxStr = "TLS 1.3, server CertificateVerify\x00"
	copy(msg[64:], ctxStr)
	copy(msg[64+len(ctxStr):], transcriptCert)
	return msg[:64+len(ctxStr)+len(transcriptCert)]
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

	readMu     sync.Mutex
	appBuf     []byte
	appOff     int
	peerClosed bool
	writeMu    sync.Mutex
	closeOnce  sync.Once
	notifyOnce sync.Once
}

func (c *InPlaceTLS13Conn) readRawRecord() (byte, [5]byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c.raw, hdr[:]); err != nil {
		return 0, hdr, nil, err
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > tls13MaxPlaintext+256 {
		return 0, hdr, nil, errors.New("tls13: record too large")
	}
	body := make([]byte, recLen)
	if _, err := io.ReadFull(c.raw, body); err != nil {
		return 0, hdr, nil, err
	}
	return hdr[0], hdr, body, nil
}

func (c *InPlaceTLS13Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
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
		recType, hdr, body, err := c.readRawRecord()
		if err != nil {
			return 0, err
		}
		if recType == tlsRecChangeCipherSpec {
			continue
		}
		if recType != tlsRecAppData {
			if recType == tlsRecAlert {
				return 0, io.EOF
			}
			return 0, fmt.Errorf("tls13: unexpected record type 0x%02x", recType)
		}
		innerType, pt, err := c.readState.openRecord(hdr[:], body)
		if err != nil {
			return 0, err
		}
		switch innerType {
		case tlsRecAppData:
			if len(pt) == 0 {
				continue
			}
			n := copy(p, pt)
			if n < len(pt) {
				c.appBuf = append([]byte(nil), pt[n:]...)
				c.appOff = 0
			}
			return n, nil
		case tlsRecAlert:
			if len(pt) >= 2 && pt[1] == 0 {
				c.peerClosed = true
				return 0, io.EOF
			}
			return 0, errors.New("tls13: peer sent fatal alert")
		case tlsRecHandshake:
			continue
		default:
			return 0, fmt.Errorf("tls13: unknown inner type 0x%02x", innerType)
		}
	}
}

func (c *InPlaceTLS13Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for total < len(p) {
		end := total + tls13MaxPlaintext
		if end > len(p) {
			end = len(p)
		}
		rec := c.writeState.sealRecord(tlsRecAppData, p[total:end], 0)
		if err := writeAllBytes(c.raw, rec); err != nil {
			return total, err
		}
		total = end
	}
	return total, nil
}

func (c *InPlaceTLS13Conn) sendCloseNotify() {
	c.notifyOnce.Do(func() {
		c.writeMu.Lock()
		rec := c.writeState.sealRecord(tlsRecAlert, []byte{1, 0}, 0)
		_ = writeAllBytes(c.raw, rec)
		c.writeMu.Unlock()
	})
}

func (c *InPlaceTLS13Conn) CloseWrite() error {
	c.sendCloseNotify()
	if err, ok := closeWriteViaUnwrap(c.raw); ok {
		return err
	}
	return nil
}

func (c *InPlaceTLS13Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.sendCloseNotify()
		err = c.raw.Close()
	})
	return err
}

func (c *InPlaceTLS13Conn) LocalAddr() net.Addr              { return c.raw.LocalAddr() }
func (c *InPlaceTLS13Conn) RemoteAddr() net.Addr             { return c.raw.RemoteAddr() }
func (c *InPlaceTLS13Conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *InPlaceTLS13Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *InPlaceTLS13Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

func parseInPlaceServerHello(shHS []byte) (cipherSuite uint16, sessionID []byte, serverPubBytes [32]byte, err error) {
	if len(shHS) < 4+38 || shHS[0] != tlsHSTypeServerHello {
		return 0, nil, serverPubBytes, errors.New("tls13: invalid ServerHello")
	}
	body := shHS[4:]
	if len(body) < 35 {
		return 0, nil, serverPubBytes, errors.New("tls13: short ServerHello body")
	}
	pos := 2 + 32
	sidLen := int(body[pos])
	pos++
	if pos+sidLen+3 > len(body) {
		return 0, nil, serverPubBytes, errors.New("tls13: truncated ServerHello sessionID")
	}
	sessionID = body[pos : pos+sidLen]
	pos += sidLen
	cipherSuite = binary.BigEndian.Uint16(body[pos : pos+2])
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
	for pos+4 <= end {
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
			if len(data) == 2 && binary.BigEndian.Uint16(data) == 0x0304 {
				sawTLS13 = true
			}
		case tlsExtKeyShare:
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

// UpgradeClientInPlaceREALITY finishes the TLS 1.3 handshake in-place on prefixedConn using the
// already-transmitted MaskedCH, already-received ServerHello record, and ECHMaskSession keys.
func UpgradeClientInPlaceREALITY(prefixedConn net.Conn, sess *ECHMaskSession, shRecord []byte, timeout time.Duration) (*InPlaceTLS13Conn, error) {
	if sess == nil || sess.EphPriv == nil || len(sess.MaskedCH) < 9 || len(shRecord) < 9 {
		return nil, errors.New("invalid in-place client upgrade parameters")
	}
	if timeout > 0 {
		_ = prefixedConn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = prefixedConn.SetReadDeadline(time.Time{}) }()
	}

	shHS := shRecord[5:]
	cipherSuite, sessionID, srvPubBytes, err := parseInPlaceServerHello(shHS)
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
	overrideSecret, err := deriveInPlaceOverrideSecret(sharedEB, sess.SharedECH, sess.Salt[:], chHS, suite.hashLen)
	if err != nil {
		return nil, err
	}

	th := suite.hashFn()
	th.Write(chHS)
	th.Write(shHS)
	transcriptSH := th.Sum(nil)

	schedHS, err := computeTLS13Schedule(suite, overrideSecret, transcriptSH, transcriptSH)
	if err != nil {
		return nil, err
	}
	serverHSState, err := newTLS13TrafficState(suite, schedHS.serverHS)
	if err != nil {
		return nil, err
	}
	clientHSState, err := newTLS13TrafficState(suite, schedHS.clientHS)
	if err != nil {
		return nil, err
	}

	c := &InPlaceTLS13Conn{
		raw:          prefixedConn,
		cipher:       cipherSuite,
		hasSessionID: len(sessionID) > 0,
	}

	var hsStream []byte
	var leafPub ed25519.PublicKey
	var sawEE, sawCert, sawCV, sawFin bool
	var certVerifyTranscript []byte
	var serverFinTranscript []byte

	for !sawFin {
		recType, hdr, body, rerr := c.readRawRecord()
		if rerr != nil {
			return nil, rerr
		}
		if recType == tlsRecChangeCipherSpec {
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
		hsStream = append(hsStream, pt...)

		for len(hsStream) >= 4 {
			msgLen := int(hsStream[1])<<16 | int(hsStream[2])<<8 | int(hsStream[3])
			totalMsg := 4 + msgLen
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
				if !ed25519.Verify(leafPub, buildCertVerifyInput(certVerifyTranscript), msg[8:]) {
					return nil, errors.New("tls13: CertificateVerify Ed25519 signature invalid")
				}
				th.Write(msg)
				serverFinTranscript = th.Sum(nil)
			case tlsHSTypeFinished:
				if !sawCV || sawFin {
					return nil, errors.New("tls13: unexpected Finished")
				}
				expectedSF := computeFinishedHMAC(suite.hashFn, schedHS.serverFinished, serverFinTranscript)
				if !hmac.Equal(msg[4:], expectedSF) {
					return nil, errors.New("tls13: server Finished verification failed")
				}
				th.Write(msg)
				sawFin = true
			default:
				return nil, fmt.Errorf("tls13: unexpected handshake message type %d", msg[0])
			}
		}
	}

	transcriptSF := th.Sum(nil)
	schedApp, err := computeTLS13Schedule(suite, overrideSecret, transcriptSH, transcriptSF)
	if err != nil {
		return nil, err
	}
	c.readState, err = newTLS13TrafficState(suite, schedApp.serverApp)
	if err != nil {
		return nil, err
	}
	c.writeState, err = newTLS13TrafficState(suite, schedApp.clientApp)
	if err != nil {
		return nil, err
	}

	cfHS := buildInPlaceFinishedMsg(schedApp.clientFinished, transcriptSF, suite.hashFn)
	var out []byte
	if c.hasSessionID {
		out = append(out, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	}
	out = append(out, clientHSState.sealRecord(tlsRecHandshake, cfHS, 0)...)
	if err := writeAllBytes(prefixedConn, out); err != nil {
		return nil, err
	}
	return c, nil
}

func parseInPlaceCertificateEntry(body []byte) ([]byte, error) {
	if len(body) < 1+3 {
		return nil, errors.New("tls13: truncated Certificate message")
	}
	ctxLen := int(body[0])
	pos := 1 + ctxLen
	if pos+3 > len(body) {
		return nil, errors.New("tls13: truncated certificate_list length")
	}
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
