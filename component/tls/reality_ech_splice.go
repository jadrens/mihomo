package tls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const (
	echTLSRecordHandshake      = 0x16
	echTLSHandshakeClientHello = 0x01

	echExtServerName        = 0x0000
	echExtPreSharedKey      = 0x0029
	echExtSupportedVersions = 0x002b
	echExtEncryptedCH       = 0xfe0d

	echTLSVersion13     = 0x0304
	echMaxTLSRecordLen  = 16384
	echWireVersion      = 0x01
	echTypeOuter        = 0x00
	echKDFHKDFSHA256    = 0x0001
	echAEADAES256GCM    = 0x0002
	echEphKeyLen        = 32
	echAtypIPv4         = 1
	echAtypDomain       = 2
	echAtypIPv6         = 3
)

const (
	ECHFirstWriteNeedMore = iota
	ECHFirstWriteTLS13
	ECHFirstWriteTLSNon13
	ECHFirstWriteNonTLS
)

const (
	ECHAtypIPv4   = echAtypIPv4
	ECHAtypDomain = echAtypDomain
	ECHAtypIPv6   = echAtypIPv6
)

// ECHSpliceTarget identifies the destination carried inside the ECH extension.
type ECHSpliceTarget struct {
	AddrType byte
	IP       netip.Addr
	Domain   string
	Port     uint16
}

type echTLSExtension struct {
	typ  uint16
	data []byte
}

type parsedECHClientHello struct {
	recordVer    [2]byte
	legacyVer    [2]byte
	random       [32]byte
	sessionID    []byte
	cipherSuites []byte
	compression  []byte
	extensions   []echTLSExtension
	sni          string
	sniExtIdx    int
	echExtIdx    int
	offersTLS13  bool
}

var (
	echFakeIP4Prefix = netip.MustParsePrefix("198.18.0.0/15")
	echFakeIP6Prefix = netip.MustParsePrefix("fc00::/7")
)

func isECHFakeIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is4() {
		return echFakeIP4Prefix.Contains(ip)
	}
	return echFakeIP6Prefix.Contains(ip)
}

// InspectFirstWrite classifies the initial client write buffer without blocking beyond one TLS record.
// Returns (verdict, recordLen, error).
func InspectFirstWrite(buf []byte) (int, int, error) {
	if len(buf) == 0 {
		return ECHFirstWriteNeedMore, 0, nil
	}
	if buf[0] != echTLSRecordHandshake {
		return ECHFirstWriteNonTLS, 0, nil
	}
	if len(buf) < 2 {
		return ECHFirstWriteNeedMore, 0, nil
	}
	if buf[1] != 0x03 {
		return ECHFirstWriteNonTLS, 0, nil
	}
	if len(buf) < 5 {
		return ECHFirstWriteNeedMore, 0, nil
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	if recLen <= 0 || recLen > echMaxTLSRecordLen {
		return ECHFirstWriteNonTLS, 0, nil
	}
	if len(buf) < 6 {
		return ECHFirstWriteNeedMore, 0, nil
	}
	if buf[5] != echTLSHandshakeClientHello {
		return ECHFirstWriteNonTLS, 0, nil
	}
	totalLen := 5 + recLen
	if len(buf) < totalLen {
		return ECHFirstWriteNeedMore, 0, nil
	}
	ch, err := parseECHClientHello(buf[:totalLen])
	if err != nil {
		return ECHFirstWriteNonTLS, 0, nil
	}
	if ch.offersTLS13 {
		return ECHFirstWriteTLS13, totalLen, nil
	}
	return ECHFirstWriteTLSNon13, totalLen, nil
}

func parseECHClientHello(rec []byte) (*parsedECHClientHello, error) {
	if len(rec) < 5+4+2+32+1+2+1+2 {
		return nil, errors.New("record too short for ClientHello")
	}
	if rec[0] != echTLSRecordHandshake {
		return nil, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if 5+recLen != len(rec) {
		return nil, errors.New("record length mismatch")
	}
	body := rec[5:]
	if len(body) < 4 || body[0] != echTLSHandshakeClientHello {
		return nil, errors.New("not a ClientHello handshake message")
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if 4+hsLen != len(body) {
		return nil, errors.New("handshake length mismatch")
	}
	p := body[4:]
	off := 0
	if len(p) < 2+32+1 {
		return nil, errors.New("ClientHello body truncated")
	}
	out := &parsedECHClientHello{
		recordVer: [2]byte{rec[1], rec[2]},
		legacyVer: [2]byte{p[0], p[1]},
		sniExtIdx: -1,
		echExtIdx: -1,
	}
	off += 2
	copy(out.random[:], p[off:off+32])
	off += 32

	sidLen := int(p[off])
	off++
	if off+sidLen+2 > len(p) {
		return nil, errors.New("ClientHello session_id truncated")
	}
	out.sessionID = append([]byte(nil), p[off:off+sidLen]...)
	off += sidLen

	csLen := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2
	if csLen == 0 || csLen%2 != 0 || off+csLen+1 > len(p) {
		return nil, errors.New("ClientHello cipher_suites invalid")
	}
	out.cipherSuites = append([]byte(nil), p[off:off+csLen]...)
	off += csLen

	compLen := int(p[off])
	off++
	if compLen == 0 || off+compLen+2 > len(p) {
		return nil, errors.New("ClientHello compression truncated")
	}
	out.compression = append([]byte(nil), p[off:off+compLen]...)
	off += compLen

	extsLen := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2
	if off+extsLen != len(p) {
		return nil, errors.New("ClientHello extensions length mismatch")
	}
	extBytes := p[off:]
	for len(extBytes) > 0 {
		if len(extBytes) < 4 {
			return nil, errors.New("ClientHello extension header truncated")
		}
		typ := binary.BigEndian.Uint16(extBytes[0:2])
		dLen := int(binary.BigEndian.Uint16(extBytes[2:4]))
		if 4+dLen > len(extBytes) {
			return nil, errors.New("ClientHello extension data truncated")
		}
		data := append([]byte(nil), extBytes[4:4+dLen]...)
		idx := len(out.extensions)
		out.extensions = append(out.extensions, echTLSExtension{typ: typ, data: data})

		switch typ {
		case echExtServerName:
			if out.sniExtIdx >= 0 {
				return nil, errors.New("duplicate SNI extension")
			}
			sni, err := parseECHSNIExtension(data)
			if err != nil {
				return nil, err
			}
			out.sni = sni
			out.sniExtIdx = idx
		case echExtEncryptedCH:
			if out.echExtIdx >= 0 {
				return nil, errors.New("duplicate ECH extension")
			}
			out.echExtIdx = idx
		case echExtSupportedVersions:
			if len(data) >= 3 && int(data[0])+1 == len(data) && (len(data)-1)%2 == 0 {
				for i := 1; i+1 < len(data); i += 2 {
					if binary.BigEndian.Uint16(data[i:i+2]) == echTLSVersion13 {
						out.offersTLS13 = true
						break
					}
				}
			}
		}
		extBytes = extBytes[4+dLen:]
	}
	return out, nil
}

func parseECHSNIExtension(data []byte) (string, error) {
	if len(data) < 5 {
		return "", errors.New("SNI extension too short")
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen+2 != len(data) || data[2] != 0x00 {
		return "", errors.New("unsupported SNI extension")
	}
	nameLen := int(binary.BigEndian.Uint16(data[3:5]))
	if 5+nameLen != len(data) {
		return "", errors.New("SNI host_name length mismatch")
	}
	return string(data[5:]), nil
}

func encodeECHSNIExtension(host string) []byte {
	b := make([]byte, 5+len(host))
	binary.BigEndian.PutUint16(b[0:2], uint16(3+len(host)))
	b[2] = 0x00
	binary.BigEndian.PutUint16(b[3:5], uint16(len(host)))
	copy(b[5:], host)
	return b
}

func (ch *parsedECHClientHello) serialize() ([]byte, error) {
	var exts bytes.Buffer
	for _, ext := range ch.extensions {
		if len(ext.data) > 65535 {
			return nil, errors.New("extension too large")
		}
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], ext.typ)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(ext.data)))
		exts.Write(hdr[:])
		exts.Write(ext.data)
	}
	if exts.Len() > 65535 {
		return nil, errors.New("extensions overflow")
	}

	var hsBody bytes.Buffer
	hsBody.Write(ch.legacyVer[:])
	hsBody.Write(ch.random[:])
	hsBody.WriteByte(byte(len(ch.sessionID)))
	hsBody.Write(ch.sessionID)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(ch.cipherSuites)))
	hsBody.Write(u16[:])
	hsBody.Write(ch.cipherSuites)
	hsBody.WriteByte(byte(len(ch.compression)))
	hsBody.Write(ch.compression)
	binary.BigEndian.PutUint16(u16[:], uint16(exts.Len()))
	hsBody.Write(u16[:])
	hsBody.Write(exts.Bytes())

	hsLen := hsBody.Len()
	recLen := 4 + hsLen
	if recLen > echMaxTLSRecordLen {
		return nil, fmt.Errorf("ClientHello too large (%d > %d)", recLen, echMaxTLSRecordLen)
	}
	out := make([]byte, 5+recLen)
	out[0] = echTLSRecordHandshake
	out[1], out[2] = ch.recordVer[0], ch.recordVer[1]
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))
	out[5] = echTLSHandshakeClientHello
	out[6] = byte(hsLen >> 16)
	out[7] = byte(hsLen >> 8)
	out[8] = byte(hsLen)
	copy(out[9:], hsBody.Bytes())
	return out, nil
}

func echConfigIDFromSecret(secret string) byte {
	h := sha256.New()
	h.Write([]byte("reality-ech-config-id"))
	h.Write([]byte(secret))
	sum := h.Sum(nil)
	return sum[0]
}

func deriveECHKeyNonce(shared, ephPub, serverPub, echHeader []byte, secret string) ([32]byte, [12]byte) {
	sh := sha256.New()
	sh.Write([]byte("reality-ech-splice-v1"))
	sh.Write([]byte(secret))
	salt := sh.Sum(nil)

	prkMac := hmac.New(sha256.New, salt)
	prkMac.Write(shared)
	prk := prkMac.Sum(nil)

	var info bytes.Buffer
	info.WriteString("reality-ech-splice-v1")
	info.Write(ephPub)
	info.Write(serverPub)
	info.Write(echHeader)

	t1Mac := hmac.New(sha256.New, prk)
	t1Mac.Write(info.Bytes())
	t1Mac.Write([]byte{0x01})
	t1 := t1Mac.Sum(nil)

	t2Mac := hmac.New(sha256.New, prk)
	t2Mac.Write(t1)
	t2Mac.Write(info.Bytes())
	t2Mac.Write([]byte{0x02})
	t2 := t2Mac.Sum(nil)

	var key [32]byte
	var nonce [12]byte
	copy(key[:], t1)
	copy(nonce[:], t2[:12])
	return key, nonce
}

func buildECHAAD(coverSNI string, echHeader []byte) []byte {
	aad := make([]byte, len(coverSNI)+1+len(echHeader))
	copy(aad, coverSNI)
	aad[len(coverSNI)] = 0x00
	copy(aad[len(coverSNI)+1:], echHeader)
	return aad
}

func sealECHAES256GCM(key [32]byte, nonce [12]byte, aad, pt []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce[:], pt, aad), nil
}

func validateECHTarget(target ECHSpliceTarget) error {
	if target.Port == 0 {
		return errors.New("invalid target port 0")
	}
	switch target.AddrType {
	case echAtypIPv4:
		if !target.IP.Is4() {
			return errors.New("invalid IPv4 target")
		}
		if isECHFakeIP(target.IP) {
			return errors.New("refusing unresolved FakeIPv4 target")
		}
	case echAtypIPv6:
		if !target.IP.Is6() {
			return errors.New("invalid IPv6 target")
		}
		if isECHFakeIP(target.IP) {
			return errors.New("refusing unresolved FakeIPv6 target")
		}
	case echAtypDomain:
		d := target.Domain
		if len(d) == 0 || len(d) > 255 {
			return errors.New("invalid domain length")
		}
		if ip, err := netip.ParseAddr(d); err == nil && isECHFakeIP(ip) {
			return errors.New("refusing FakeIP string in domain target")
		}
		for i := 0; i < len(d); i++ {
			c := d[i]
			if c <= 0x20 || c >= 0x7f {
				return errors.New("invalid character in target domain")
			}
		}
	default:
		return fmt.Errorf("unknown atyp %d", target.AddrType)
	}
	return nil
}

// MaskECHClientHello rewrites a TLS 1.3 ClientHello with coverSNI and encrypted
// routing/restore metadata inside the ECH (0xfe0d) extension.
func MaskECHClientHello(orig []byte, serverPub *ecdh.PublicKey, secret, coverSNI string, target ECHSpliceTarget, now time.Time) ([]byte, error) {
	if secret == "" || serverPub == nil || coverSNI == "" || len(coverSNI) > 255 {
		return nil, errors.New("invalid ECH-Splice mask parameters")
	}
	if err := validateECHTarget(target); err != nil {
		return nil, err
	}
	ch, err := parseECHClientHello(orig)
	if err != nil {
		return nil, err
	}
	if !ch.offersTLS13 {
		return nil, errors.New("ClientHello does not offer TLS 1.3")
	}
	if len(ch.sni) > 255 {
		return nil, errors.New("original SNI too long")
	}

	origSNIIdx := int16(ch.sniExtIdx)
	origSNI := ch.sni
	if origSNIIdx < 0 {
		origSNIIdx = -1
		origSNI = ""
	}

	hadOrigECH := byte(0)
	var origECHData []byte
	if ch.echExtIdx >= 0 {
		hadOrigECH = 1
		origECHData = ch.extensions[ch.echExtIdx].data
		if len(origECHData) > 65535 {
			return nil, errors.New("original ECH extension too large")
		}
	}

	var pt bytes.Buffer
	pt.WriteByte(echWireVersion)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], uint64(now.Unix()))
	pt.Write(u64[:])
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], target.Port)
	pt.Write(u16[:])
	pt.WriteByte(target.AddrType)
	switch target.AddrType {
	case echAtypIPv4:
		a4 := target.IP.As4()
		pt.Write(a4[:])
	case echAtypIPv6:
		a16 := target.IP.As16()
		pt.Write(a16[:])
	case echAtypDomain:
		pt.WriteByte(byte(len(target.Domain)))
		pt.WriteString(target.Domain)
	}
	binary.BigEndian.PutUint16(u16[:], uint16(origSNIIdx))
	pt.Write(u16[:])
	pt.WriteByte(byte(len(origSNI)))
	pt.WriteString(origSNI)
	pt.WriteByte(hadOrigECH)
	binary.BigEndian.PutUint16(u16[:], uint16(len(origECHData)))
	pt.Write(u16[:])
	pt.Write(origECHData)

	var padLenBuf [1]byte
	if _, err := rand.Read(padLenBuf[:]); err != nil {
		return nil, err
	}
	padLen := int(padLenBuf[0] & 0x1f)
	pt.WriteByte(byte(padLen))
	if padLen > 0 {
		pad := make([]byte, padLen)
		if _, err := rand.Read(pad); err != nil {
			return nil, err
		}
		pt.Write(pad)
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ecdh.X25519().NewPublicKey(serverPub.Bytes())
	if err != nil {
		return nil, err
	}
	sharedSecret, err := ephPriv.ECDH(shared)
	if err != nil {
		return nil, err
	}

	var echHeader [8]byte
	echHeader[0] = echTypeOuter
	binary.BigEndian.PutUint16(echHeader[1:3], echKDFHKDFSHA256)
	binary.BigEndian.PutUint16(echHeader[3:5], echAEADAES256GCM)
	echHeader[5] = echConfigIDFromSecret(secret)
	binary.BigEndian.PutUint16(echHeader[6:8], echEphKeyLen)

	key, nonce := deriveECHKeyNonce(sharedSecret, ephPriv.PublicKey().Bytes(), serverPub.Bytes(), echHeader[:], secret)
	aad := buildECHAAD(coverSNI, echHeader[:])
	payload, err := sealECHAES256GCM(key, nonce, aad, pt.Bytes())
	if err != nil {
		return nil, err
	}

	echExt := make([]byte, 8+echEphKeyLen+2+len(payload))
	copy(echExt[0:8], echHeader[:])
	copy(echExt[8:8+echEphKeyLen], ephPriv.PublicKey().Bytes())
	binary.BigEndian.PutUint16(echExt[8+echEphKeyLen:8+echEphKeyLen+2], uint16(len(payload)))
	copy(echExt[8+echEphKeyLen+2:], payload)

	if ch.sniExtIdx >= 0 {
		ch.extensions[ch.sniExtIdx].data = encodeECHSNIExtension(coverSNI)
	} else {
		sniExt := echTLSExtension{typ: echExtServerName, data: encodeECHSNIExtension(coverSNI)}
		ch.extensions = append([]echTLSExtension{sniExt}, ch.extensions...)
		if ch.echExtIdx >= 0 {
			ch.echExtIdx++
		}
	}

	if ch.echExtIdx >= 0 {
		ch.extensions[ch.echExtIdx].data = echExt
	} else if n := len(ch.extensions); n > 0 && ch.extensions[n-1].typ == echExtPreSharedKey {
		last := ch.extensions[n-1]
		ch.extensions = append(ch.extensions[:n-1], echTLSExtension{typ: echExtEncryptedCH, data: echExt}, last)
	} else {
		ch.extensions = append(ch.extensions, echTLSExtension{typ: echExtEncryptedCH, data: echExt})
	}

	return ch.serialize()
}
