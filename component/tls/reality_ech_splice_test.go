package tls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildTestECHClientHello(sni string, offersTLS13 bool, extraExts ...echTLSExtension) []byte {
	ch := &ParsedECHClientHello{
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
		echTLSExtension{typ: echExtPadding, data: make([]byte, 16)},
	)
	if verdict, recLen, err := InspectFirstWrite(ch13[:4]); err != nil || verdict != ECHFirstWriteNeedMore || recLen != 0 {
		t.Fatalf("partial header verdict=%d recLen=%d err=%v", verdict, recLen, err)
	}
	verdict, recLen, parsedCH, err := InspectFirstWriteParsed(ch13)
	if err != nil || verdict != ECHFirstWriteTLS13 || recLen != len(ch13) || parsedCH == nil {
		t.Fatalf("TLS 1.3 verdict=%d recLen=%d parsed=%v err=%v", verdict, recLen, parsedCH != nil, err)
	}

	// Resumption PSK / early_data must bypass ECH-Splice so session tickets do not leak.
	chPSK := buildTestECHClientHello("www.google.com", true,
		echTLSExtension{typ: echExtPreSharedKey, data: []byte{0, 2, 9, 9}},
	)
	if vPSK, _, pPSK, err := InspectFirstWriteParsed(chPSK); err != nil || vPSK != ECHFirstWriteBypassTLS13 || pPSK != nil {
		t.Fatalf("expected ECHFirstWriteBypassTLS13 for PSK ClientHello, got verdict=%d err=%v", vPSK, err)
	}
	chED := buildTestECHClientHello("www.google.com", true,
		echTLSExtension{typ: echExtEarlyData, data: nil},
	)
	if vED, _, _, err := InspectFirstWriteParsed(chED); err != nil || vED != ECHFirstWriteBypassTLS13 {
		t.Fatalf("expected ECHFirstWriteBypassTLS13 for early_data ClientHello, got verdict=%d err=%v", vED, err)
	}

	ch12 := buildTestECHClientHello("legacy.example.com", false)
	if verdict, _, err := InspectFirstWrite(ch12); err != nil || verdict != ECHFirstWriteTLSNon13 {
		t.Fatalf("TLS 1.2 verdict=%d err=%v", verdict, err)
	}

	if verdict, _, err := InspectFirstWrite([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil || verdict != ECHFirstWriteNonTLS {
		t.Fatalf("HTTP verdict=%d err=%v", verdict, err)
	}

	// Verify MaskECHClientHello output structure & Wire v2 AEAD decryption with full ClientHello AAD.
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
	if binary.BigEndian.Uint16(ext[1:3]) != echKDFHKDFSHA256 || binary.BigEndian.Uint16(ext[3:5]) != echAEADAES128GCM {
		t.Fatalf("unexpected ECH ciphersuite kdf=0x%04x aead=0x%04x", binary.BigEndian.Uint16(ext[1:3]), binary.BigEndian.Uint16(ext[3:5]))
	}
	pLen := int(binary.BigEndian.Uint16(ext[40:42]))
	if pLen < 144 || (pLen-16)%32 != 0 {
		t.Fatalf("RFC 9849 length invariant failed: pLen=%d", pLen)
	}

	_, echDataOffset, err := parsed.serializeWithECHOffset()
	if err != nil || echDataOffset < 0 {
		t.Fatalf("echDataOffset err=%v off=%d", err, echDataOffset)
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ext[8:40])
	if err != nil {
		t.Fatal(err)
	}
	shared, err := priv.ECDH(ephPub)
	if err != nil {
		t.Fatal(err)
	}
	salt := DeriveECHSpliceSalt(secret)
	aead, nonce, err := deriveECHAEAD(shared, salt[:], ext[8:40], priv.PublicKey().Bytes(), ext[5])
	if err != nil {
		t.Fatal(err)
	}
	aad, err := buildECHOuterAAD(masked, echDataOffset, pLen)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := aead.Open(nil, nonce[:], ext[42:42+pLen], aad)
	if err != nil {
		t.Fatalf("AEAD open failed: %v", err)
	}
	if pt[0] != echPayloadVersion || !bytes.Contains(pt, []byte("www.google.com")) {
		t.Fatalf("decrypted plaintext invalid: version=%d", pt[0])
	}

	// Refuse FakeIP targets.
	if _, err := MaskECHClientHello(ch13, priv.PublicKey(), secret, coverSNI,
		ECHSpliceTarget{AddrType: ECHAtypIPv4, IP: netip.MustParseAddr("198.18.0.10"), Port: 443}, time.Now()); err == nil {
		t.Fatal("expected FakeIP refusal")
	}
}

func TestClassifyServerHelloAndHRRMihomo(t *testing.T) {
	makeSH := func(rnd [32]byte, tls13 bool) []byte {
		sh := make([]byte, 0, 64)
		sh = append(sh, 0x03, 0x03)
		sh = append(sh, rnd[:]...)
		sh = append(sh, 0x00, 0x13, 0x01, 0x00)
		if tls13 {
			sh = append(sh, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
		} else {
			sh = append(sh, 0x00, 0x00)
		}
		rec := make([]byte, 5+4+len(sh))
		rec[0], rec[1], rec[2] = 0x16, 0x03, 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(4+len(sh)))
		rec[5] = 0x02
		rec[6], rec[7], rec[8] = byte(len(sh)>>16), byte(len(sh)>>8), byte(len(sh))
		copy(rec[9:], sh)
		return rec
	}
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	if !IsTLS13ServerHello(makeSH(rnd, true)) {
		t.Fatal("expected TLS 1.3 ServerHello")
	}
	hrr := makeSH(hrrMagicRandom, true)
	if IsTLS13ServerHello(hrr) || !IsTLS13HelloRetryRequest(hrr) {
		t.Fatal("HRR must classify as SHHRR, not SHTLS13")
	}

	// Alert classifies as SHAlert.
	alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40}
	if got := ClassifyServerHello(alert); got != SHAlert {
		t.Fatalf("alert record want SHAlert, got %d", got)
	}

	// Multi-record fragmented >4KB TLS 1.3 ServerHello.
	var longSH bytes.Buffer
	longSH.Write([]byte{0x03, 0x03})
	longSH.Write(rnd[:])
	longSH.Write([]byte{0x00, 0x13, 0x01, 0x00})
	exts := make([]byte, 0, 5020)
	exts = append(exts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	pad := make([]byte, 5000)
	exts = append(exts, 0x00, 0x15, byte(len(pad)>>8), byte(len(pad)))
	exts = append(exts, pad...)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(exts)))
	longSH.Write(u16[:])
	longSH.Write(exts)
	hsBody := longSH.Bytes()
	hs := make([]byte, 4+len(hsBody))
	hs[0] = 0x02
	hs[1], hs[2], hs[3] = byte(len(hsBody)>>16), byte(len(hsBody)>>8), byte(len(hsBody))
	copy(hs[4:], hsBody)
	wrap := func(p []byte) []byte {
		out := make([]byte, 5+len(p))
		out[0], out[1], out[2] = 0x16, 0x03, 0x03
		binary.BigEndian.PutUint16(out[3:5], uint16(len(p)))
		copy(out[5:], p)
		return out
	}
	frag1 := wrap(hs[:19])
	frag2 := wrap(hs[19:2500])
	frag3 := wrap(hs[2500:])
	if ClassifyServerHello(frag1) != SHIncomplete {
		t.Fatal("expected SHIncomplete on frag1")
	}
	if ClassifyServerHello(append(append([]byte{}, frag1...), frag2...)) != SHIncomplete {
		t.Fatal("expected SHIncomplete on frag1+frag2")
	}
	if !IsTLS13ServerHello(append(append(append([]byte{}, frag1...), frag2...), frag3...)) {
		t.Fatal("expected fragmented >4KB ServerHello to classify as SHTLS13")
	}

	// Security rejections (mux, 4-in-6, zoned IP, 2001:2::/48, duplicate extECH, empty SNI, IP coverSNI).
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ch13 := buildTestECHClientHello("www.google.com", true)
	badTargets := []ECHSpliceTarget{
		{AddrType: ECHAtypDomain, Domain: "v1.mux.cool", Port: 443},
		{AddrType: ECHAtypDomain, Domain: "v1.rvs.cool", Port: 443},
		{AddrType: ECHAtypDomain, Domain: "fc00::1%eth0", Port: 443},
		{AddrType: ECHAtypDomain, Domain: "[fc00::1]", Port: 443},
		{AddrType: ECHAtypIPv6, IP: netip.MustParseAddr("::ffff:198.18.0.1"), Port: 443},
		{AddrType: ECHAtypIPv6, IP: netip.MustParseAddr("2001:2::1"), Port: 443},
	}
	for _, tgt := range badTargets {
		if err := validateECHTarget(tgt); err == nil {
			t.Fatalf("expected validateECHTarget to reject %+v", tgt)
		}
	}
	if _, err := MaskECHClientHello(ch13, priv.PublicKey(), "sec", "1.1.1.1", ECHSpliceTarget{AddrType: ECHAtypDomain, Domain: "www.example.com", Port: 443}, time.Now()); err == nil {
		t.Fatal("expected IP coverSNI to be rejected")
	}
	dup := buildTestECHClientHello("www.example.com", true,
		echTLSExtension{typ: echExtEncryptedCH, data: []byte{1, 2}},
		echTLSExtension{typ: echExtEncryptedCH, data: []byte{3, 4}},
	)
	if _, err := parseECHClientHello(dup); err == nil {
		t.Fatal("expected duplicate extECH rejection")
	}
	emptySNI := buildTestECHClientHello("", true, echTLSExtension{typ: echExtServerName, data: []byte{0, 0}})
	if _, err := parseECHClientHello(emptySNI); err == nil {
		t.Fatal("expected empty SNI list rejection")
	}
}

func BenchmarkMihomoMaskECHClientHello(b *testing.B) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	serverPub := priv.PublicKey()
	salt := DeriveECHSpliceSalt("bench-secret-0123456789abcdef")
	raw := buildTestECHClientHello("origin.example.com", true)
	target := ECHSpliceTarget{AddrType: ECHAtypDomain, Domain: "origin.example.com", Port: 443}
	now := time.Now()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ch, err := parseECHClientHello(raw)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := MaskECHClientHelloParsed(ch, serverPub, salt[:], "cover.example.com", target, now); err != nil {
			b.Fatal(err)
		}
	}
}
