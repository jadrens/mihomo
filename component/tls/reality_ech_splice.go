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
	"io"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	ECHFirstWriteNeedMore = iota
	ECHFirstWriteTLS13
	ECHFirstWriteTLSNon13
	ECHFirstWriteNonTLS
	// ECHFirstWriteBypassTLS13 is used for TLS 1.3 ClientHellos that carry
	// session resumption state (pre_shared_key / early_data) tied to the real
	// origin; those must go through standard REALITY without cache poisoning.
	ECHFirstWriteBypassTLS13

	echPayloadVersion = 4
	echAuthTagLen     = 8

	echTypeOuter     = 0x00
	echKDFHKDFSHA256 = 0x0001
	echAEADAES128GCM = 0x0001
	echExtHeaderLen  = 42 // type(1) + kdf(2) + aead(2) + cfgID(1) + encLen(2) + enc(32) + payloadLen(2)
	echMinPayloadLen = 144

	echWireV4Marker      byte = 0x40
	echVersionHeaderMask byte = 0xc0

	echFlagInPlaceReality   byte = 0x01
	echFlagSNIMatchesTarget byte = 0x02
	echFlagHasOrigECH       byte = 0x04
	echFlagDefaultPort443   byte = 0x08
	echFlagTokenizedDomain  byte = 0x10
	echFlagCompactOrigECH   byte = 0x20
	echFlagMask             byte = 0x3f
	echNoSNIIdx             byte = 0xff

	ECHAtypIPv4   = 1
	ECHAtypDomain = 2
	ECHAtypIPv6   = 3

	echExtServerName        = 0x0000
	echExtPadding           = 0x0015
	echExtPreSharedKey      = 0x0029
	echExtEarlyData         = 0x002a
	echExtSupportedVersions = 0x002b
	echExtKeyShare          = 0x0033
	echExtEncryptedCH       = 0xfe0d
)

// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
var hrrMagicRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

// DeriveECHSpliceSalt precomputes the Wire v4 HKDF salt for a configured ECH-Splice secret.
func DeriveECHSpliceSalt(secret string) [32]byte {
	return sha256.Sum256([]byte("xray-reality-ech-splice-v4:" + secret))
}

// DeriveECHUserShortID derives a 2-byte routing tag from a normalized VLESS UUID.
// Matches Xray vless.DeriveUserShortID byte-for-byte.
func DeriveECHUserShortID(userUUID [16]byte) uint16 {
	norm := userUUID
	norm[6] = 0
	norm[7] = 0
	var msg [32]byte
	copy(msg[:16], "xray-ech-uid-v4:")
	copy(msg[16:32], norm[:])
	h := sha256.Sum256(msg[:])
	return binary.BigEndian.Uint16(h[:2])
}

func deriveECHEtM(shared, salt, ephPub, serverPub []byte, cfgID byte) (cipher.Stream, [32]byte, error) {
	var macKey [32]byte
	var infoBuf [96]byte
	info := append(infoBuf[:0], "xray-reality-ech-splice-v4-etm"...)
	info = append(info, ephPub...)
	info = append(info, serverPub...)
	info = append(info, cfgID)

	r := hkdf.New(sha256.New, shared, salt, info)
	var keyMaterial [64]byte
	if _, err := io.ReadFull(r, keyMaterial[:]); err != nil {
		return nil, macKey, err
	}
	block, err := aes.NewCipher(keyMaterial[:16])
	if err != nil {
		return nil, macKey, err
	}
	stream := cipher.NewCTR(block, keyMaterial[16:32])
	copy(macKey[:], keyMaterial[32:64])
	return stream, macKey, nil
}

func sealECHPayloadEtM(stream cipher.Stream, macKey [32]byte, aad, pt, dst []byte) []byte {
	need := len(pt) + echAuthTagLen
	var out []byte
	if cap(dst) >= need {
		out = dst[:need]
	} else {
		out = make([]byte, need)
	}
	ct := out[:len(pt)]
	stream.XORKeyStream(ct, pt)

	mac := hmac.New(sha256.New, macKey[:])
	mac.Write(aad)
	mac.Write(ct)
	var sum [32]byte
	mac.Sum(sum[:0])
	copy(out[len(pt):], sum[:echAuthTagLen])
	return out
}

func openECHPayloadEtM(stream cipher.Stream, macKey [32]byte, aad, wire, dst []byte) ([]byte, error) {
	if len(wire) < echAuthTagLen {
		return nil, errors.New("ECH EtM payload too short")
	}
	ctLen := len(wire) - echAuthTagLen
	ct := wire[:ctLen]
	tag := wire[ctLen:]

	mac := hmac.New(sha256.New, macKey[:])
	mac.Write(aad)
	mac.Write(ct)
	var sum [32]byte
	mac.Sum(sum[:0])
	if !hmac.Equal(tag, sum[:echAuthTagLen]) {
		return nil, errors.New("ECH EtM authentication failed")
	}

	var pt []byte
	if cap(dst) >= ctLen {
		pt = dst[:ctLen]
	} else {
		pt = make([]byte, ctLen)
	}
	stream.XORKeyStream(pt, ct)
	return pt, nil
}

func buildECHOuterAADInto(dst, rawRecord []byte, echExtDataOffset, payloadLen int) ([]byte, error) {
	start := echExtDataOffset + echExtHeaderLen
	end := start + payloadLen
	if echExtDataOffset < 0 || payloadLen < 0 || end > len(rawRecord) {
		return nil, errors.New("ECH payload bounds out of range")
	}
	var aad []byte
	if len(rawRecord) <= cap(dst) {
		aad = dst[:len(rawRecord)]
	} else {
		aad = make([]byte, len(rawRecord))
	}
	copy(aad, rawRecord)
	for i := start; i < end; i++ {
		aad[i] = 0
	}
	return aad, nil
}

func buildECHOuterAAD(rawRecord []byte, echExtDataOffset, payloadLen int) ([]byte, error) {
	return buildECHOuterAADInto(nil, rawRecord, echExtDataOffset, payloadLen)
}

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

// ParsedECHClientHello holds a parsed initial TLS ClientHello record so
// InspectFirstWriteParsed and MaskECHClientHelloParsed do not parse twice.
type ParsedECHClientHello struct {
	recordVer       [2]byte
	legacyVer       [2]byte
	random          [32]byte
	sessionID       []byte
	cipherSuites    []byte
	compression     []byte
	extensions      []echTLSExtension
	extBuf          [24]echTLSExtension
	sni             string
	sniExtIdx       int
	echExtIdx       int
	keyShareData    []byte
	offersTLS13     bool
	hasPreSharedKey bool
	hasEarlyData    bool
}

type parsedECHClientHello = ParsedECHClientHello

func insertECHTLSExtension(exts []echTLSExtension, idx int, ext echTLSExtension) []echTLSExtension {
	exts = append(exts, echTLSExtension{})
	copy(exts[idx+1:], exts[idx:])
	exts[idx] = ext
	return exts
}

func parseECHClientHello(record []byte) (*ParsedECHClientHello, error) {
	if len(record) < 5 {
		return nil, errors.New("short TLS record")
	}
	if record[0] != 0x16 {
		return nil, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if len(record) != 5+recLen || recLen < 4 {
		return nil, errors.New("truncated TLS handshake record")
	}
	hs := record[5:]
	if hs[0] != 0x01 {
		return nil, errors.New("not a ClientHello handshake message")
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen != len(hs) {
		return nil, errors.New("ClientHello length mismatch")
	}
	body := hs[4:]
	if len(body) < 34 {
		return nil, errors.New("short ClientHello body")
	}
	ch := &ParsedECHClientHello{
		recordVer: [2]byte{record[1], record[2]},
		legacyVer: [2]byte{body[0], body[1]},
		sniExtIdx: -1,
		echExtIdx: -1,
	}
	ch.extensions = ch.extBuf[:0]
	copy(ch.random[:], body[2:34])
	pos := 34

	if pos >= len(body) {
		return nil, errors.New("missing session ID length")
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return nil, errors.New("truncated session ID")
	}
	ch.sessionID = body[pos : pos+sidLen]
	pos += sidLen

	if pos+2 > len(body) {
		return nil, errors.New("missing cipher suites length")
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(body) {
		return nil, errors.New("invalid cipher suites")
	}
	ch.cipherSuites = body[pos : pos+csLen]
	pos += csLen

	if pos >= len(body) {
		return nil, errors.New("missing compression methods length")
	}
	compLen := int(body[pos])
	pos++
	if compLen < 1 || pos+compLen > len(body) {
		return nil, errors.New("invalid compression methods")
	}
	ch.compression = body[pos : pos+compLen]
	pos += compLen

	if pos == len(body) {
		return ch, nil
	}
	if pos+2 > len(body) {
		return nil, errors.New("missing extensions length")
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotalLen != len(body) {
		return nil, errors.New("extensions length mismatch")
	}

	end := pos + extTotalLen
	for pos < end {
		if pos+4 > end {
			return nil, errors.New("truncated extension header")
		}
		typ := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return nil, errors.New("truncated extension data")
		}
		data := body[pos : pos+extLen]
		pos += extLen

		idx := len(ch.extensions)
		ch.extensions = append(ch.extensions, echTLSExtension{typ: typ, data: data})

		switch typ {
		case echExtServerName:
			if ch.sniExtIdx != -1 {
				return nil, errors.New("duplicate SNI extension")
			}
			ch.sniExtIdx = idx
			sni, err := parseECHSNIExtension(data)
			if err != nil {
				return nil, err
			}
			ch.sni = sni
		case echExtEncryptedCH:
			if ch.echExtIdx != -1 {
				return nil, errors.New("duplicate ECH extension")
			}
			ch.echExtIdx = idx
		case echExtSupportedVersions:
			if parseECHSupportedVersionsTLS13(data) {
				ch.offersTLS13 = true
			}
		case echExtKeyShare:
			ch.keyShareData = data
		case echExtPreSharedKey:
			ch.hasPreSharedKey = true
		case echExtEarlyData:
			ch.hasEarlyData = true
		}
	}
	return ch, nil
}

func (ch *ParsedECHClientHello) clone() *ParsedECHClientHello {
	cp := *ch
	cp.extensions = cp.extBuf[:0]
	cp.extensions = append(cp.extensions, ch.extensions...)
	return &cp
}

func (ch *ParsedECHClientHello) serializeWithECHOffset() ([]byte, int, error) {
	extLen := 0
	for _, ext := range ch.extensions {
		extLen += 4 + len(ext.data)
	}
	bodyLen := 2 + 32 + 1 + len(ch.sessionID) + 2 + len(ch.cipherSuites) + 1 + len(ch.compression) + 2 + extLen
	recLen := 4 + bodyLen
	if recLen > 16384 {
		return nil, -1, errors.New("ClientHello too large for single TLS record")
	}
	out := make([]byte, 5+recLen)
	out[0] = 0x16
	out[1] = ch.recordVer[0]
	out[2] = ch.recordVer[1]
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))

	out[5] = 0x01
	out[6] = byte(bodyLen >> 16)
	out[7] = byte(bodyLen >> 8)
	out[8] = byte(bodyLen)

	pos := 9
	out[pos] = ch.legacyVer[0]
	out[pos+1] = ch.legacyVer[1]
	pos += 2
	copy(out[pos:pos+32], ch.random[:])
	pos += 32
	out[pos] = byte(len(ch.sessionID))
	pos++
	copy(out[pos:], ch.sessionID)
	pos += len(ch.sessionID)

	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(ch.cipherSuites)))
	pos += 2
	copy(out[pos:], ch.cipherSuites)
	pos += len(ch.cipherSuites)

	out[pos] = byte(len(ch.compression))
	pos++
	copy(out[pos:], ch.compression)
	pos += len(ch.compression)

	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(extLen))
	pos += 2
	echDataOffset := -1
	for _, ext := range ch.extensions {
		binary.BigEndian.PutUint16(out[pos:pos+2], ext.typ)
		binary.BigEndian.PutUint16(out[pos+2:pos+4], uint16(len(ext.data)))
		pos += 4
		if ext.typ == echExtEncryptedCH && echDataOffset < 0 {
			echDataOffset = pos
		}
		copy(out[pos:], ext.data)
		pos += len(ext.data)
	}
	return out, echDataOffset, nil
}

func (ch *ParsedECHClientHello) serialize() ([]byte, error) {
	out, _, err := ch.serializeWithECHOffset()
	return out, err
}

func parseECHSNIExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", errors.New("short SNI extension")
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen == 0 || 2+listLen != len(data) {
		return "", errors.New("SNI list length mismatch")
	}
	pos := 2
	var host string
	var hasHostName bool
	for pos < len(data) {
		if pos+3 > len(data) {
			return "", errors.New("truncated SNI entry")
		}
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > len(data) {
			return "", errors.New("truncated SNI hostname")
		}
		if nameType == 0 {
			if hasHostName || nameLen == 0 {
				return "", errors.New("invalid or duplicate SNI hostname")
			}
			hasHostName = true
			host = string(data[pos : pos+nameLen])
		}
		pos += nameLen
	}
	if !hasHostName || host == "" {
		return "", errors.New("missing SNI hostname")
	}
	return host, nil
}

func encodeECHSNIExtension(host string) []byte {
	nameLen := len(host)
	listLen := 3 + nameLen
	out := make([]byte, 2+listLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(listLen))
	out[2] = 0
	binary.BigEndian.PutUint16(out[3:5], uint16(nameLen))
	copy(out[5:], host)
	return out
}

func parseECHSupportedVersionsTLS13(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	vecLen := int(data[0])
	if 1+vecLen != len(data) || vecLen%2 != 0 {
		return false
	}
	for i := 1; i+1 < len(data); i += 2 {
		if data[i] == 0x03 && data[i+1] == 0x04 {
			return true
		}
	}
	return false
}

// InspectFirstWrite classifies the first client write into non-TLS, incomplete ClientHello,
// TLS 1.3 ClientHello (optionally bypassing ECH-Splice when PSK/early_data is present), or TLS <= 1.2.
func InspectFirstWrite(data []byte) (verdict int, recLen int, err error) {
	verdict, recLen, _, err = InspectFirstWriteParsed(data)
	return verdict, recLen, err
}

// InspectFirstWriteParsed behaves like InspectFirstWrite and returns the parsed ClientHello
// when verdict == ECHFirstWriteTLS13 so callers can mask without parsing twice.
func InspectFirstWriteParsed(data []byte) (verdict int, recLen int, parsed *ParsedECHClientHello, err error) {
	if len(data) == 0 {
		return ECHFirstWriteNeedMore, 0, nil, nil
	}
	if data[0] != 0x16 {
		return ECHFirstWriteNonTLS, 0, nil, nil
	}
	if len(data) < 5 {
		return ECHFirstWriteNeedMore, 0, nil, nil
	}
	// Accept TLS 1.0..1.3 record versions (0x0301..0x0304).
	if data[1] != 0x03 || data[2] < 0x01 || data[2] > 0x04 {
		return ECHFirstWriteNonTLS, 0, nil, nil
	}
	n := int(binary.BigEndian.Uint16(data[3:5]))
	if n < 4 || n > 16384 {
		return ECHFirstWriteNonTLS, 0, nil, nil
	}
	total := 5 + n
	if len(data) >= 6 && data[5] != 0x01 {
		return ECHFirstWriteNonTLS, 0, nil, nil
	}
	if len(data) < total {
		return ECHFirstWriteNeedMore, total, nil, nil
	}
	ch, err := parseECHClientHello(data[:total])
	if err != nil {
		return ECHFirstWriteNonTLS, total, nil, err
	}
	if !ch.offersTLS13 {
		return ECHFirstWriteTLSNon13, total, nil, nil
	}
	if ch.hasPreSharedKey || ch.hasEarlyData {
		return ECHFirstWriteBypassTLS13, total, nil, nil
	}
	return ECHFirstWriteTLS13, total, ch, nil
}

var (
	echPrefixFakeIPv4  = netip.MustParsePrefix("198.18.0.0/15")
	echPrefixFakeIPv6  = netip.MustParsePrefix("fc00::/7")
	echPrefixXrayFake6 = netip.MustParsePrefix("2001:2::/48")
)

func isForbiddenECHIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Is4In6() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	return echPrefixFakeIPv4.Contains(addr) || echPrefixFakeIPv6.Contains(addr) || echPrefixXrayFake6.Contains(addr)
}

func validateCoverSNI(coverSNI string) error {
	if len(coverSNI) == 0 || len(coverSNI) > 255 {
		return errors.New("invalid cover SNI length")
	}
	if strings.ContainsAny(coverSNI, "\r\n\t /\\[]%") {
		return errors.New("invalid characters in cover SNI")
	}
	if _, err := netip.ParseAddr(coverSNI); err == nil {
		return errors.New("cover SNI must not be an IP literal")
	}
	return nil
}

func validateECHTarget(target ECHSpliceTarget) error {
	if target.Port == 0 {
		return errors.New("invalid ECH-Splice port 0")
	}
	switch target.AddrType {
	case ECHAtypIPv4:
		if !target.IP.Is4() || target.IP.Is4In6() || target.IP.Zone() != "" || isForbiddenECHIP(target.IP) {
			return fmt.Errorf("disallowed ECH-Splice IP %v", target.IP)
		}
	case ECHAtypIPv6:
		if !target.IP.Is6() || target.IP.Is4In6() || target.IP.Zone() != "" || isForbiddenECHIP(target.IP) {
			return fmt.Errorf("disallowed ECH-Splice IP %v", target.IP)
		}
	case ECHAtypDomain:
		if len(target.Domain) == 0 || len(target.Domain) > 255 {
			return errors.New("invalid ECH-Splice domain length")
		}
		if strings.ContainsAny(target.Domain, "\r\n\t /\\[]%") {
			return errors.New("invalid characters in ECH-Splice domain")
		}
		norm := strings.ToLower(strings.TrimSuffix(target.Domain, "."))
		if norm == "v1.mux.cool" || norm == "v1.rvs.cool" {
			return fmt.Errorf("disallowed internal ECH-Splice domain %q", target.Domain)
		}
		if addr, err := netip.ParseAddr(target.Domain); err == nil && isForbiddenECHIP(addr) {
			return fmt.Errorf("disallowed ECH-Splice target IP string %q", target.Domain)
		}
	default:
		return fmt.Errorf("invalid ECH-Splice address type %d", target.AddrType)
	}
	return nil
}

func findSyntheticSNIInsertIdx(exts []echTLSExtension) int {
	for i, ext := range exts {
		if !isGREASE(ext.typ) {
			return i
		}
	}
	return len(exts)
}

func findECHInsertIdx(exts []echTLSExtension, sniIdx int) int {
	insertIdx := len(exts)
	for insertIdx > 0 {
		typ := exts[insertIdx-1].typ
		if typ == echExtPadding || typ == echExtPreSharedKey || isGREASE(typ) {
			insertIdx--
			continue
		}
		break
	}
	if sniIdx >= 0 && insertIdx <= sniIdx {
		insertIdx = sniIdx + 1
	}
	return insertIdx
}

var chromeGREASEPayloadLens = [4]int{144, 176, 208, 240}

func computeWireV4PayloadLen(rawPTLen int) int {
	minTotal := rawPTLen + 1 + echAuthTagLen
	if minTotal <= 144 {
		var b [1]byte
		_, _ = rand.Read(b[:])
		return chromeGREASEPayloadLens[b[0]&3]
	}
	for _, bucket := range chromeGREASEPayloadLens[1:] {
		if minTotal <= bucket {
			return bucket
		}
	}
	targetCT := minTotal
	if rem := (targetCT - 16) % 32; rem != 0 {
		targetCT += 32 - rem
	}
	return targetCT
}

func tryEncodeCompactOrigECH(origECH []byte) (code byte, cfgID byte, enc []byte, payload []byte, ok bool) {
	if len(origECH) < echExtHeaderLen {
		return 0, 0, nil, nil, false
	}
	if origECH[0] != echTypeOuter ||
		binary.BigEndian.Uint16(origECH[1:3]) != echKDFHKDFSHA256 ||
		binary.BigEndian.Uint16(origECH[3:5]) != echAEADAES128GCM ||
		binary.BigEndian.Uint16(origECH[6:8]) != 32 {
		return 0, 0, nil, nil, false
	}
	pLen := int(binary.BigEndian.Uint16(origECH[40:42]))
	if echExtHeaderLen+pLen != len(origECH) {
		return 0, 0, nil, nil, false
	}
	for i, sz := range chromeGREASEPayloadLens {
		if pLen == sz {
			return byte(i), origECH[5], origECH[8:40], origECH[echExtHeaderLen:], true
		}
	}
	return 0, 0, nil, nil, false
}

// MaskECHClientHello rewrites a TLS 1.3 ClientHello with a Wire v4 RFC-9849 ECH-Splice payload
// and an outer cover SNI, binding the full outer ClientHello (with zeroed ECH payload) as AAD.
func MaskECHClientHello(orig []byte, serverPub *ecdh.PublicKey, secret, coverSNI string, target ECHSpliceTarget, userUUID [16]byte, now time.Time) ([]byte, error) {
	if secret == "" {
		return nil, errors.New("invalid ECH-Splice mask parameters")
	}
	ch, err := parseECHClientHello(orig)
	if err != nil {
		return nil, err
	}
	salt := DeriveECHSpliceSalt(secret)
	return MaskECHClientHelloParsed(ch, serverPub, salt[:], coverSNI, target, userUUID, now)
}

// MaskECHClientHelloParsed serializes a masked outer ClientHello from an already-parsed ClientHello
// using a precomputed secret salt.
func MaskECHClientHelloParsed(chIn *ParsedECHClientHello, serverPub *ecdh.PublicKey, salt []byte, coverSNI string, target ECHSpliceTarget, userUUID [16]byte, now time.Time) ([]byte, error) {
	sess, err := MaskECHClientHelloSession(chIn, serverPub, salt, coverSNI, target, userUUID, now)
	if err != nil {
		return nil, err
	}
	return sess.MaskedCH, nil
}

func clientOffersCompatibleInPlaceParams(ch *ParsedECHClientHello) bool {
	if ch == nil || len(ch.keyShareData) < 2 {
		return false
	}
	hasSuite := false
	for i := 0; i+1 < len(ch.cipherSuites); i += 2 {
		id := binary.BigEndian.Uint16(ch.cipherSuites[i : i+2])
		if id == tlsCipherAES128GCM || id == tlsCipherAES256GCM || id == tlsCipherChaCha20Poly1305 {
			hasSuite = true
			break
		}
	}
	if !hasSuite {
		return false
	}
	listLen := int(binary.BigEndian.Uint16(ch.keyShareData[0:2]))
	if 2+listLen != len(ch.keyShareData) {
		return false
	}
	pos := 2
	for pos+4 <= len(ch.keyShareData) {
		grp := binary.BigEndian.Uint16(ch.keyShareData[pos : pos+2])
		kLen := int(binary.BigEndian.Uint16(ch.keyShareData[pos+2 : pos+4]))
		pos += 4
		if pos+kLen > len(ch.keyShareData) {
			break
		}
		if grp == tlsGroupX25519 || grp == tlsGroupX25519MLKEM768 {
			return true
		}
		pos += kLen
	}
	return false
}

// MaskECHClientHelloSession masks a pre-parsed ClientHello and retains ephemeral keys and derived
// authentication/Vision material for 0-RTT in-place REALITY upgrade on TLS 1.2 or HRR targets.
func MaskECHClientHelloSession(chIn *ParsedECHClientHello, serverPub *ecdh.PublicKey, salt []byte, coverSNI string, target ECHSpliceTarget, userUUID [16]byte, now time.Time) (*ECHMaskSession, error) {
	if chIn == nil || serverPub == nil || serverPub.Curve() != ecdh.X25519() || len(salt) != 32 {
		return nil, errors.New("invalid ECH-Splice mask parameters")
	}
	if err := validateCoverSNI(coverSNI); err != nil {
		return nil, err
	}
	if err := validateECHTarget(target); err != nil {
		return nil, err
	}
	if !chIn.offersTLS13 {
		return nil, errors.New("ClientHello does not offer TLS 1.3")
	}
	unixSec := now.Unix()
	if unixSec < 0 {
		return nil, errors.New("ECH-Splice timestamp negative")
	}
	ch := chIn.clone()

	var origSNI []byte
	rawSNIIdx := echNoSNIIdx
	if ch.sniExtIdx >= 0 {
		if ch.sniExtIdx >= int(echNoSNIIdx) {
			return nil, errors.New("TLS extension index exceeds Wire v4 limit")
		}
		rawSNIIdx = byte(ch.sniExtIdx)
		origSNI = ch.extensions[ch.sniExtIdx].data
		if len(origSNI) == 0 {
			return nil, errors.New("original SNI extension is empty")
		}
	}

	var flags byte
	if clientOffersCompatibleInPlaceParams(ch) {
		flags |= echFlagInPlaceReality
	}
	if target.Port == 443 {
		flags |= echFlagDefaultPort443
	}
	if ch.sniExtIdx >= 0 && target.AddrType == ECHAtypDomain && bytes.Equal(origSNI, encodeECHSNIExtension(target.Domain)) {
		flags |= echFlagSNIMatchesTarget
	}
	var origECH []byte
	var compactCode, compactCfgID byte
	var compactEnc, compactPayload []byte
	if ch.echExtIdx >= 0 {
		flags |= echFlagHasOrigECH
		origECH = ch.extensions[ch.echExtIdx].data
		var ok bool
		if compactCode, compactCfgID, compactEnc, compactPayload, ok = tryEncodeCompactOrigECH(origECH); ok {
			flags |= echFlagCompactOrigECH
		}
	}

	var tokDomain []byte
	if target.AddrType == ECHAtypDomain {
		if enc, ok := encodeDomainTokenized(target.Domain); ok {
			flags |= echFlagTokenizedDomain
			tokDomain = enc
		}
	}

	userShortID := DeriveECHUserShortID(userUUID)
	ts24 := uint32(unixSec) & 0x00ffffff

	var ptStack [512]byte
	pt := ptStack[:0]
	pt = append(pt, echWireV4Marker|(flags&echFlagMask))
	pt = append(pt, byte(ts24>>16), byte(ts24>>8), byte(ts24))
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], userShortID)
	pt = append(pt, u16[:]...)
	pt = append(pt, target.AddrType)
	switch target.AddrType {
	case ECHAtypIPv4:
		ip4 := target.IP.As4()
		pt = append(pt, ip4[:]...)
	case ECHAtypIPv6:
		ip6 := target.IP.As16()
		pt = append(pt, ip6[:]...)
	case ECHAtypDomain:
		if (flags & echFlagTokenizedDomain) != 0 {
			pt = append(pt, byte(len(tokDomain)))
			pt = append(pt, tokDomain...)
		} else {
			pt = append(pt, byte(len(target.Domain)))
			pt = append(pt, target.Domain...)
		}
	}
	if (flags & echFlagDefaultPort443) == 0 {
		binary.BigEndian.PutUint16(u16[:], target.Port)
		pt = append(pt, u16[:]...)
	}
	pt = append(pt, rawSNIIdx)
	if rawSNIIdx != echNoSNIIdx && (flags&echFlagSNIMatchesTarget) == 0 {
		binary.BigEndian.PutUint16(u16[:], uint16(len(origSNI)))
		pt = append(pt, u16[:]...)
		pt = append(pt, origSNI...)
	}
	if (flags & echFlagHasOrigECH) != 0 {
		if (flags & echFlagCompactOrigECH) != 0 {
			pt = append(pt, compactCode, compactCfgID)
			pt = append(pt, compactEnc...)
			pt = append(pt, compactPayload...)
		} else {
			binary.BigEndian.PutUint16(u16[:], uint16(len(origECH)))
			pt = append(pt, u16[:]...)
			pt = append(pt, origECH...)
		}
	}

	targetCTLen := computeWireV4PayloadLen(len(pt))
	padLen := (targetCTLen - echAuthTagLen) - (len(pt) + 1)
	if padLen < 0 || padLen > 255 {
		return nil, errors.New("unexpected Wire v4 padding length")
	}
	if padLen > 0 {
		oldLen := len(pt)
		need := oldLen + padLen + 1
		if need <= cap(pt) {
			pt = pt[:oldLen+padLen]
			for i := oldLen; i < oldLen+padLen; i++ {
				pt[i] = 0
			}
		} else {
			ext := make([]byte, need)
			copy(ext, pt)
			pt = ext[:oldLen+padLen]
		}
	}
	pt = append(pt, byte(padLen))

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ephPubBytes := ephPriv.PublicKey().Bytes()
	shared, err := ephPriv.ECDH(serverPub)
	if err != nil {
		return nil, err
	}

	var cfgIDBuf [1]byte
	if _, err := rand.Read(cfgIDBuf[:]); err != nil {
		return nil, err
	}
	cfgID := cfgIDBuf[0]

	ctrStream, macKey, err := deriveECHEtM(shared, salt, ephPubBytes, serverPub.Bytes(), cfgID)
	if err != nil {
		return nil, err
	}

	outerSNIData := encodeECHSNIExtension(coverSNI)
	effectiveSNIIdx := ch.sniExtIdx
	if ch.sniExtIdx >= 0 {
		ch.extensions[ch.sniExtIdx].data = outerSNIData
	} else {
		insertAt := findSyntheticSNIInsertIdx(ch.extensions)
		ch.extensions = insertECHTLSExtension(ch.extensions, insertAt, echTLSExtension{typ: echExtServerName, data: outerSNIData})
		effectiveSNIIdx = insertAt
		if ch.echExtIdx >= insertAt {
			ch.echExtIdx++
		}
	}

	echExt := make([]byte, echExtHeaderLen+targetCTLen)
	echExt[0] = echTypeOuter
	binary.BigEndian.PutUint16(echExt[1:3], echKDFHKDFSHA256)
	binary.BigEndian.PutUint16(echExt[3:5], echAEADAES128GCM)
	echExt[5] = cfgID
	binary.BigEndian.PutUint16(echExt[6:8], uint16(len(ephPubBytes)))
	copy(echExt[8:40], ephPubBytes)
	binary.BigEndian.PutUint16(echExt[40:42], uint16(targetCTLen))

	if ch.echExtIdx >= 0 {
		ch.extensions[ch.echExtIdx].data = echExt
	} else {
		echInsertAt := findECHInsertIdx(ch.extensions, effectiveSNIIdx)
		ch.extensions = insertECHTLSExtension(ch.extensions, echInsertAt, echTLSExtension{typ: echExtEncryptedCH, data: echExt})
	}

	outer, echDataOffset, err := ch.serializeWithECHOffset()
	if err != nil {
		return nil, err
	}
	var aadStack [2048]byte
	aad, err := buildECHOuterAADInto(aadStack[:], outer, echDataOffset, targetCTLen)
	if err != nil {
		return nil, err
	}
	ctStart := echDataOffset + echExtHeaderLen
	ct := sealECHPayloadEtM(ctrStream, macKey, aad, pt, outer[ctStart:ctStart])
	if len(ct) != targetCTLen {
		return nil, errors.New("unexpected sealed Wire v4 payload length")
	}

	prk, chHash, upgradeTag, err := DeriveInPlaceUpgradeTag(shared, salt, outer[5:])
	if err != nil {
		return nil, err
	}
	sess := &ECHMaskSession{
		MaskedCH:   outer,
		EphPriv:    ephPriv,
		SharedECH:  shared,
		PRK:        prk,
		CHHash:     chHash,
		UpgradeTag: upgradeTag,
	}
	copy(sess.Salt[:], salt)
	return sess, nil
}

type ServerHelloKind uint8

const (
	SHIncomplete ServerHelloKind = iota
	SHTLS13
	SHHRR
	SHNonTLS13
	SHAlert
)

func classifyServerHelloBody(sh []byte) ServerHelloKind {
	if len(sh) < 38 || sh[0] != 0x03 || sh[1] != 0x03 {
		return SHNonTLS13
	}
	if bytes.Equal(sh[2:34], hrrMagicRandom[:]) {
		return SHHRR
	}
	pos := 34
	if pos >= len(sh) {
		return SHNonTLS13
	}
	sidLen := int(sh[pos])
	pos++
	if pos+sidLen+3 > len(sh) {
		return SHNonTLS13
	}
	pos += sidLen + 2 + 1
	if pos == len(sh) {
		return SHNonTLS13
	}
	if pos+2 > len(sh) {
		return SHNonTLS13
	}
	extLen := int(binary.BigEndian.Uint16(sh[pos : pos+2]))
	pos += 2
	if pos+extLen != len(sh) {
		return SHNonTLS13
	}
	end := pos + extLen
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(sh[pos : pos+2])
		l := int(binary.BigEndian.Uint16(sh[pos+2 : pos+4]))
		pos += 4
		if pos+l > end {
			return SHNonTLS13
		}
		if typ == echExtSupportedVersions && l == 2 && sh[pos] == 0x03 && sh[pos+1] == 0x04 {
			return SHTLS13
		}
		pos += l
	}
	return SHNonTLS13
}

// ClassifyServerHello distinguishes TLS 1.3 ServerHello, RFC 8446 HelloRetryRequest,
// TLS Alerts, non-TLS1.3 responses, and incomplete fragmented records.
func ClassifyServerHello(data []byte) ServerHelloKind {
	if len(data) == 0 {
		return SHIncomplete
	}
	if data[0] == 0x15 {
		return SHAlert
	}
	if data[0] != 0x16 {
		return SHNonTLS13
	}

	var hsBuf []byte
	pos := 0
	for pos < len(data) {
		if data[pos] == 0x15 {
			return SHAlert
		}
		if data[pos] != 0x16 {
			return SHNonTLS13
		}
		if pos+5 > len(data) {
			return SHIncomplete
		}
		if data[pos+1] != 0x03 || data[pos+2] < 0x01 || data[pos+2] > 0x04 {
			return SHNonTLS13
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recLen == 0 || recLen > 16384 {
			return SHNonTLS13
		}
		if pos+5+recLen > len(data) {
			return SHIncomplete
		}
		rec := data[pos+5 : pos+5+recLen]
		pos += 5 + recLen

		if hsBuf == nil {
			if len(rec) >= 4 {
				if rec[0] != 0x02 {
					return SHNonTLS13
				}
				hsLen := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
				if hsLen < 38 || 4+hsLen > 16384 {
					return SHNonTLS13
				}
				if len(rec) >= 4+hsLen {
					return classifyServerHelloBody(rec[4 : 4+hsLen])
				}
			}
			hsBuf = make([]byte, 0, len(rec)+256)
		}
		if len(hsBuf)+len(rec) > 16384 {
			return SHNonTLS13
		}
		hsBuf = append(hsBuf, rec...)
		if hsBuf[0] != 0x02 {
			return SHNonTLS13
		}
		if len(hsBuf) >= 4 {
			hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if hsLen < 38 || 4+hsLen > 16384 {
				return SHNonTLS13
			}
			if len(hsBuf) >= 4+hsLen {
				return classifyServerHelloBody(hsBuf[4 : 4+hsLen])
			}
		}
	}
	return SHIncomplete
}

// IsTLS13ServerHello reports whether data holds a genuine TLS 1.3 ServerHello (not HRR).
func IsTLS13ServerHello(data []byte) bool {
	return ClassifyServerHello(data) == SHTLS13
}

// IsTLS13HelloRetryRequest reports whether data holds an RFC 8446 HelloRetryRequest.
func IsTLS13HelloRetryRequest(data []byte) bool {
	return ClassifyServerHello(data) == SHHRR
}
