package tls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildTestECHClientHello(sni string, offersTLS13 bool, extraExts ...echTLSExtension) []byte {
	ch := &parsedECHClientHello{
		recordVer:    [2]byte{0x03, 0x01},
		legacyVer:    [2]byte{0x03, 0x03},
		cipherSuites: []byte{0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f},
		compression:  []byte{0x00},
		sniExtIdx:    -1,
		echExtIdx:    -1,
		offersTLS13:  offersTLS13,
	}
	_, _ = rand.Read(ch.random[:])
	ch.sessionID = make([]byte, 32)
	_, _ = rand.Read(ch.sessionID)
	if sni != "" {
		ch.extensions = append(ch.extensions, echTLSExtension{typ: echExtServerName, data: encodeECHSNIExtension(sni)})
	}
	if offersTLS13 {
		ch.extensions = append(ch.extensions, echTLSExtension{
			typ:  echExtSupportedVersions,
			data: []byte{0x04, 0x03, 0x04, 0x03, 0x03},
		})
	} else {
		ch.extensions = append(ch.extensions, echTLSExtension{
			typ:  echExtSupportedVersions,
			data: []byte{0x02, 0x03, 0x03},
		})
	}
	ch.extensions = append(ch.extensions, extraExts...)
	raw, err := ch.serialize()
	if err != nil {
		panic(err)
	}
	return raw
}

func TestInspectFirstWriteAndMaskECH(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := "mihomo-test-secret"
	coverSNI := "cover.example.com"

	ch13 := buildTestECHClientHello("www.google.com", true,
		echTLSExtension{typ: echExtEncryptedCH, data: []byte{1, 2, 3, 4}},
		echTLSExtension{typ: echExtPreSharedKey, data: []byte{0, 2, 9, 9}},
	)
	if verdict, recLen, err := InspectFirstWrite(ch13[:4]); err != nil || verdict != ECHFirstWriteNeedMore || recLen != 0 {
		t.Fatalf("partial header verdict=%d recLen=%d err=%v", verdict, recLen, err)
	}
	if verdict, recLen, err := InspectFirstWrite(ch13); err != nil || verdict != ECHFirstWriteTLS13 || recLen != len(ch13) {
		t.Fatalf("TLS 1.3 verdict=%d recLen=%d err=%v", verdict, recLen, err)
	}

	ch12 := buildTestECHClientHello("legacy.example.com", false)
	if verdict, _, err := InspectFirstWrite(ch12); err != nil || verdict != ECHFirstWriteTLSNon13 {
		t.Fatalf("TLS 1.2 verdict=%d err=%v", verdict, err)
	}

	if verdict, _, err := InspectFirstWrite([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil || verdict != ECHFirstWriteNonTLS {
		t.Fatalf("HTTP verdict=%d err=%v", verdict, err)
	}

	// Verify MaskECHClientHello output structure & AEAD decryption matches Xray wire spec.
	target := ECHSpliceTarget{AddrType: ECHAtypDomain, Domain: "www.google.com", Port: 443}
	masked, err := MaskECHClientHello(ch13, priv.PublicKey(), secret, coverSNI, target, time.Unix(1770000000, 0))
	if err != nil {
		t.Fatalf("MaskECHClientHello: %v", err)
	}
	parsed, err := parseECHClientHello(masked)
	if err != nil {
		t.Fatalf("parse masked: %v", err)
	}
	if parsed.sni != coverSNI {
		t.Fatalf("masked SNI = %q want %q", parsed.sni, coverSNI)
	}
	if parsed.echExtIdx < 0 {
		t.Fatal("missing ECH extension")
	}
	ext := parsed.extensions[parsed.echExtIdx].data
	if len(ext) < 8+32+2+16 {
		t.Fatalf("ECH extension too short: %d", len(ext))
	}
	if ext[5] != echConfigIDFromSecret(secret) {
		t.Fatalf("config_id mismatch: %d", ext[5])
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ext[8 : 8+32])
	if err != nil {
		t.Fatal(err)
	}
	shared, err := priv.ECDH(ephPub)
	if err != nil {
		t.Fatal(err)
	}
	key, nonce := deriveECHKeyNonce(shared, ext[8:40], priv.PublicKey().Bytes(), ext[0:8], secret)
	aad := buildECHAAD(coverSNI, ext[0:8])
	pLen := int(binary.BigEndian.Uint16(ext[40:42]))
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	pt, err := gcm.Open(nil, nonce[:], ext[42:42+pLen], aad)
	if err != nil {
		t.Fatalf("AEAD open failed: %v", err)
	}
	if !bytes.Contains(pt, []byte("www.google.com")) {
		t.Fatalf("decrypted plaintext does not contain target domain")
	}

	// Refuse FakeIP targets.
	if _, err := MaskECHClientHello(ch13, priv.PublicKey(), secret, coverSNI,
		ECHSpliceTarget{AddrType: ECHAtypIPv4, IP: netip.MustParseAddr("198.18.0.10"), Port: 443}, time.Now()); err == nil {
		t.Fatal("expected FakeIP refusal")
	}
}
