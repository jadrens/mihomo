package tls

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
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

	// Verify MaskECHClientHello output structure & Wire v4 EtM decryption with full ClientHello AAD.
	target := ECHSpliceTarget{AddrType: ECHAtypDomain, Domain: "www.google.com", Port: 443}
	wantUUID := [16]byte{0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	ts := time.Unix(1770000000, 0)
	masked, err := MaskECHClientHello(ch13, priv.PublicKey(), secret, coverSNI, target, wantUUID, ts)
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
	ctr, macKey, err := deriveECHEtM(shared, salt[:], ext[8:40], priv.PublicKey().Bytes(), ext[5])
	if err != nil {
		t.Fatal(err)
	}
	aad, err := buildECHOuterAAD(masked, echDataOffset, pLen)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := openECHPayloadEtM(ctr, macKey, aad, ext[42:42+pLen], nil)
	if err != nil {
		t.Fatalf("EtM open failed: %v", err)
	}
	if (pt[0] & echVersionHeaderMask) != echWireV4Marker {
		t.Fatalf("decrypted plaintext invalid: ver_flags=0x%02x", pt[0])
	}
	if (pt[0] & (echFlagSNIMatchesTarget | echFlagDefaultPort443 | echFlagTokenizedDomain)) != (echFlagSNIMatchesTarget | echFlagDefaultPort443 | echFlagTokenizedDomain) {
		t.Fatalf("expected SNIMatchesTarget|DefaultPort443|TokenizedDomain flags, got 0x%02x", pt[0])
	}
	gotTS24 := uint32(pt[1])<<16 | uint32(pt[2])<<8 | uint32(pt[3])
	if gotTS24 != (uint32(ts.Unix()) & 0x00ffffff) {
		t.Fatalf("3B ts24 mismatch: got 0x%06x want 0x%06x", gotTS24, uint32(ts.Unix())&0x00ffffff)
	}
	if gotShort := binary.BigEndian.Uint16(pt[4:6]); gotShort != DeriveECHUserShortID(wantUUID) {
		t.Fatalf("userShortID mismatch in Wire v4 plaintext: got 0x%04x want 0x%04x", gotShort, DeriveECHUserShortID(wantUUID))
	}
	dLen := int(pt[7])
	decDom, err := decodeDomainTokenized(pt[8 : 8+dLen])
	if err != nil || decDom != "www.google.com" {
		t.Fatalf("tokenized domain decode failed: dom=%q err=%v", decDom, err)
	}

	// Refuse FakeIP targets.
	if _, err := MaskECHClientHello(ch13, priv.PublicKey(), secret, coverSNI,
		ECHSpliceTarget{AddrType: ECHAtypIPv4, IP: netip.MustParseAddr("198.18.0.10"), Port: 443}, wantUUID, time.Now()); err == nil {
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
	if _, err := MaskECHClientHello(ch13, priv.PublicKey(), "sec", "1.1.1.1", ECHSpliceTarget{AddrType: ECHAtypDomain, Domain: "www.example.com", Port: 443}, [16]byte{}, time.Now()); err == nil {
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
		if _, err := MaskECHClientHelloParsed(ch, serverPub, salt[:], "cover.example.com", target, [16]byte{}, now); err != nil {
			b.Fatal(err)
		}
	}
}

func TestMihomoInPlaceREALITYUpgrade(t *testing.T) {
	srvStaticPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	salt := DeriveECHSpliceSalt("mihomo-in-place-secret")
	rawCH := buildTestECHClientHello("tls12.example.com", true, echTLSExtension{
		typ:  echExtKeyShare,
		data: append([]byte{0, 36, 0, 0x1d, 0, 32}, make([]byte, 32)...),
	})
	ch, err := parseECHClientHello(rawCH)
	if err != nil {
		t.Fatal(err)
	}
	target := ECHSpliceTarget{AddrType: ECHAtypDomain, Domain: "tls12.example.com", Port: 443}
	sess, err := MaskECHClientHelloSession(ch, srvStaticPriv.PublicKey(), salt[:], "cover.example.com", target, [16]byte{}, time.Now())
	if err != nil {
		t.Fatalf("MaskECHClientHelloSession: %v", err)
	}
	if len(sess.MaskedCH) < 40 {
		t.Fatal("expected valid masked ClientHello")
	}
	_, srvAuthKey, _, err := DeriveInPlaceUpgradeMaterial(sess.SharedECH, salt[:], sess.MaskedCH[5:])
	if err != nil {
		t.Fatal(err)
	}

	// Simulate Xray server responding to MaskedCH with in-place upgraded ServerHello + flight.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErrCh := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			srvErrCh <- aErr
			return
		}
		defer conn.Close()

		srvEphPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		sharedEB, _ := srvEphPriv.ECDH(sess.EphPriv.PublicKey())
		suite, _ := getTLS13Suite(tlsCipherChaCha20Poly1305)
		chHS := sess.MaskedCH[5:]
		overrideSecret, oErr := deriveInPlaceOverrideSecret(sharedEB, sess.SharedECH, salt[:], chHS, suite.hashLen)
		if oErr != nil {
			srvErrCh <- oErr
			return
		}

		// Build ServerHello with upgradeTag in Random[0:16].
		var rnd [32]byte
		copy(rnd[:16], sess.UpgradeTag[:])
		var shBody bytes.Buffer
		shBody.Write([]byte{0x03, 0x03})
		shBody.Write(rnd[:])
		shBody.WriteByte(byte(len(ch.sessionID)))
		shBody.Write(ch.sessionID)
		shBody.Write([]byte{0x13, 0x03, 0x00}) // TLS_CHACHA20_POLY1305_SHA256
		ksData := make([]byte, mlkem768CiphertextBytes+32)
		_, _ = rand.Read(ksData[:mlkem768CiphertextBytes])
		copy(ksData[mlkem768CiphertextBytes:], srvEphPriv.PublicKey().Bytes())
		var exts bytes.Buffer
		exts.Write([]byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04})
		var ksHdr [8]byte
		binary.BigEndian.PutUint16(ksHdr[0:2], tlsExtKeyShare)
		binary.BigEndian.PutUint16(ksHdr[2:4], uint16(4+len(ksData)))
		binary.BigEndian.PutUint16(ksHdr[4:6], tlsGroupX25519MLKEM768)
		binary.BigEndian.PutUint16(ksHdr[6:8], uint16(len(ksData)))
		exts.Write(ksHdr[:])
		exts.Write(ksData)
		var extLen [2]byte
		binary.BigEndian.PutUint16(extLen[:], uint16(exts.Len()))
		shBody.Write(extLen[:])
		shBody.Write(exts.Bytes())
		shHS := make([]byte, 4+shBody.Len())
		shHS[0] = tlsHSTypeServerHello
		shHS[1], shHS[2], shHS[3] = byte(shBody.Len()>>16), byte(shBody.Len()>>8), byte(shBody.Len())
		copy(shHS[4:], shBody.Bytes())

		th := suite.hashFn()
		th.Write(chHS)
		th.Write(shHS)
		transcriptSH := th.Sum(nil)

		eeHS := []byte{tlsHSTypeEncryptedExtensions, 0, 0, 2, 0, 0}
		_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
		tmpl := x509.Certificate{SerialNumber: &big.Int{}}
		certDER, _ := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, edPriv.Public().(ed25519.PublicKey), edPriv)
		mac := hmac.New(sha512.New, srvAuthKey[:])
		mac.Write(edPriv.Public().(ed25519.PublicKey))
		copy(certDER[len(certDER)-64:], mac.Sum(nil))
		certListLen := 3 + len(certDER) + 2
		certBodyLen := 1 + 3 + certListLen
		certHS := make([]byte, 4+certBodyLen)
		certHS[0] = tlsHSTypeCertificate
		certHS[1], certHS[2], certHS[3] = byte(certBodyLen>>16), byte(certBodyLen>>8), byte(certBodyLen)
		certHS[5], certHS[6], certHS[7] = byte(certListLen>>16), byte(certListLen>>8), byte(certListLen)
		certHS[8], certHS[9], certHS[10] = byte(len(certDER)>>16), byte(len(certDER)>>8), byte(len(certDER))
		copy(certHS[11:], certDER)

		th.Write(eeHS)
		th.Write(certHS)
		certVerifyTranscript := th.Sum(nil)
		var cvMsgBuf [162]byte
		sig, _ := edPriv.Sign(rand.Reader, buildCertVerifyInput(&cvMsgBuf, certVerifyTranscript), crypto.Hash(0))
		cvHS := make([]byte, 4+4+len(sig))
		cvHS[0] = tlsHSTypeCertificateVerify
		cvHS[3] = byte(4 + len(sig))
		binary.BigEndian.PutUint16(cvHS[4:6], tlsSigEd25519)
		binary.BigEndian.PutUint16(cvHS[6:8], uint16(len(sig)))
		copy(cvHS[8:], sig)
		th.Write(cvHS)
		transcriptCV := th.Sum(nil)

		tmpSched, _ := computeTLS13Schedule(suite, overrideSecret, transcriptSH, transcriptCV)
		sfHS := buildInPlaceFinishedMsg(tmpSched.serverFinished, transcriptCV, suite.hashFn)
		th.Write(sfHS)
		transcriptSF := th.Sum(nil)
		sched, _ := computeTLS13Schedule(suite, overrideSecret, transcriptSH, transcriptSF)

		srvHS, _ := newTLS13TrafficState(suite, sched.serverHS)
		cliHS, _ := newTLS13TrafficState(suite, sched.clientHS)
		srvApp, _ := newTLS13TrafficState(suite, sched.serverApp)
		cliApp, _ := newTLS13TrafficState(suite, sched.clientApp)

		var flight []byte
		shRec := make([]byte, 5+len(shHS))
		shRec[0], shRec[1], shRec[2] = tlsRecHandshake, 0x03, 0x03
		binary.BigEndian.PutUint16(shRec[3:5], uint16(len(shHS)))
		copy(shRec[5:], shHS)
		flight = append(flight, shRec...)
		flight = append(flight, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
		// Coalesce {EE, Cert, CV, Finished} into ONE encrypted handshake record!
		hsFlight := append(append(append(append([]byte(nil), eeHS...), certHS...), cvHS...), sfHS...)
		flight, _ = srvHS.sealRecordInto(flight, tlsRecHandshake, hsFlight, 200)
		// 0.5-RTT payload right behind ServerFinished!
		flight, _ = srvApp.sealRecordInto(flight, tlsRecAppData, []byte("0.5rtt-hi"), 0)
		if err := writeAllBytes(conn, flight); err != nil {
			srvErrCh <- err
			return
		}

		srvConn := &InPlaceTLS13Conn{
			raw:        conn,
			cipher:     tlsCipherChaCha20Poly1305,
			readState:  cliApp,
			writeState: srvApp,
		}
		// Read CCS + client Finished.
		for {
			rt, hdr, body, rerr := srvConn.readRawRecord()
			if rerr != nil {
				srvErrCh <- rerr
				return
			}
			if rt == tlsRecChangeCipherSpec {
				continue
			}
			it, pt, oerr := cliHS.openRecord(hdr[:], body)
			if oerr != nil || it != tlsRecHandshake || len(pt) < 4 || pt[0] != tlsHSTypeFinished {
				srvErrCh <- fmt.Errorf("bad client Finished: oerr=%v", oerr)
				return
			}
			break
		}
		buf := make([]byte, 64)
		n, rerr := srvConn.Read(buf)
		if rerr != nil || string(buf[:n]) != "hello-in-place" {
			srvErrCh <- fmt.Errorf("unexpected client app data: %q err=%v", string(buf[:n]), rerr)
			return
		}
		_ = srvConn.Close()
		srvErrCh <- nil
	}()

	cliRaw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()

	shBuf := make([]byte, 16384+5)
	total := 0
	for {
		n, rerr := cliRaw.Read(shBuf[total:])
		if n > 0 {
			total += n
			if ClassifyServerHello(shBuf[:total]) != SHIncomplete {
				break
			}
		}
		if rerr != nil {
			t.Fatalf("read SH: %v", rerr)
		}
	}
	matched, shRecLen := MatchInPlaceUpgradeTag(shBuf[:total], sess.UpgradeTag)
	if !matched {
		t.Fatal("expected MatchInPlaceUpgradeTag=true")
	}
	cliTLS, err := UpgradeClientInPlaceREALITY(cliRaw, shBuf[shRecLen:total], sess, shBuf[:shRecLen], 3*time.Second)
	if err != nil {
		t.Fatalf("UpgradeClientInPlaceREALITY: %v", err)
	}
	out := make([]byte, 64)
	n, err := cliTLS.Read(out)
	if err != nil || string(out[:n]) != "0.5rtt-hi" {
		t.Fatalf("expected 0.5-RTT payload, got %q err=%v", string(out[:n]), err)
	}
	if _, err := cliTLS.Write([]byte("hello-in-place")); err != nil {
		t.Fatal(err)
	}
	if _, err := cliTLS.Read(out); err != io.EOF {
		t.Fatalf("expected io.EOF after server close_notify, got %v", err)
	}
	if sErr := <-srvErrCh; sErr != nil {
		t.Fatalf("server error: %v", sErr)
	}
}

func TestMihomoInPlaceHardening(t *testing.T) {
	// Test timeout resume, plaintext Alert rejection, and non-deadlocking Close on InPlaceTLS13Conn.
	suite, _ := getTLS13Suite(tlsCipherAES128GCM)
	sKey := make([]byte, 32)
	cKey := make([]byte, 32)
	_, _ = rand.Read(sKey)
	_, _ = rand.Read(cKey)

	newPair := func(t *testing.T) (*InPlaceTLS13Conn, *InPlaceTLS13Conn, net.Conn) {
		ln, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatal(lErr)
		}
		defer ln.Close()
		cRaw, dErr := net.Dial("tcp", ln.Addr().String())
		if dErr != nil {
			t.Fatal(dErr)
		}
		sRaw, aErr := ln.Accept()
		if aErr != nil {
			_ = cRaw.Close()
			t.Fatal(aErr)
		}
		cRead, _ := newTLS13TrafficState(suite, sKey)
		cWrite, _ := newTLS13TrafficState(suite, cKey)
		sRead, _ := newTLS13TrafficState(suite, cKey)
		sWrite, _ := newTLS13TrafficState(suite, sKey)
		cli := &InPlaceTLS13Conn{raw: cRaw, cipher: tlsCipherAES128GCM, readState: cRead, writeState: cWrite}
		srv := &InPlaceTLS13Conn{raw: sRaw, cipher: tlsCipherAES128GCM, readState: sRead, writeState: sWrite}
		return cli, srv, sRaw
	}

	// 1. Mid-record read timeout resumes cleanly without desync.
	cli1, srv1, sRaw1 := newPair(t)
	defer cli1.Close()
	defer srv1.Close()
	encRec, err := srv1.writeState.sealRecordInto(nil, tlsRecAppData, []byte("split-resume-ok"), 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sRaw1.Write(encRec[:7])
	_ = cli1.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	out := make([]byte, 64)
	if _, rErr := cli1.Read(out); rErr == nil {
		t.Fatal("expected read timeout mid-record")
	}
	_, _ = sRaw1.Write(encRec[7:])
	_ = cli1.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, rErr := cli1.Read(out)
	if rErr != nil || string(out[:n]) != "split-resume-ok" {
		t.Fatalf("mid-record timeout resume failed: %q err=%v", string(out[:n]), rErr)
	}

	// 2. Post-handshake unauthenticated plaintext Alert & CCS rejected cleanly (not io.EOF).
	cli2, srv2, sRaw2 := newPair(t)
	defer cli2.Close()
	defer srv2.Close()
	_, _ = sRaw2.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00})
	if _, rErr := cli2.Read(out); rErr == nil || rErr == io.EOF {
		t.Fatalf("expected non-EOF error on plaintext alert, got %v", rErr)
	}

	// 3. Close() while writer is blocked must not deadlock.
	cli3, srv3, _ := newPair(t)
	defer srv3.Close()
	wDone := make(chan error, 1)
	go func() {
		chunk := make([]byte, 256*1024)
		for {
			if _, wErr := cli3.Write(chunk); wErr != nil {
				wDone <- wErr
				return
			}
		}
	}()
	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	_ = cli3.Close()
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("Close() deadlocked against active writer (%v)", time.Since(start))
	}
	<-wDone
}

type stubFailWriteConn struct {
	net.Conn
	writeErr error
	reads    [][]byte
}

func (c *stubFailWriteConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

func (c *stubFailWriteConn) Read(p []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.reads[0])
	c.reads = c.reads[1:]
	return n, nil
}

func (c *stubFailWriteConn) Close() error                     { return nil }
func (c *stubFailWriteConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *stubFailWriteConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *stubFailWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *stubFailWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubFailWriteConn) SetWriteDeadline(time.Time) error { return nil }

func TestMihomoInPlaceRound2Regressions(t *testing.T) {
	suite, _ := getTLS13Suite(tlsCipherAES128GCM)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	wState, _ := newTLS13TrafficState(suite, key)
	rState, _ := newTLS13TrafficState(suite, key)

	// 1. Write() returns (0, err) on write failure before flushing.
	wantErr := errors.New("write failure")
	c1 := &InPlaceTLS13Conn{
		raw:        &stubFailWriteConn{writeErr: wantErr},
		cipher:     tlsCipherAES128GCM,
		readState:  rState,
		writeState: wState,
	}
	n, err := c1.Write([]byte("payload"))
	if n != 0 || !errors.Is(err, wantErr) {
		t.Fatalf("Write returned n=%d err=%v, want n=0 err=%v", n, err, wantErr)
	}

	// 2. Mid-record EOF returns io.ErrUnexpectedEOF.
	c2 := &InPlaceTLS13Conn{
		raw:        &stubFailWriteConn{reads: [][]byte{{0x17, 0x03, 0x03, 0x00, 0x20, 0x01, 0x02}}},
		cipher:     tlsCipherAES128GCM,
		readState:  rState,
		writeState: wState,
	}
	if _, rErr := c2.Read(make([]byte, 32)); !errors.Is(rErr, io.ErrUnexpectedEOF) {
		t.Fatalf("Read truncated record returned %v, want io.ErrUnexpectedEOF", rErr)
	}

	// 3. Contended Close() still rejects subsequent Write() with net.ErrClosed.
	c3 := &InPlaceTLS13Conn{
		raw:        &stubFailWriteConn{},
		cipher:     tlsCipherAES128GCM,
		readState:  rState,
		writeState: wState,
	}
	c3.writeMu.Lock()
	_ = c3.Close()
	c3.writeMu.Unlock()
	if _, wErr := c3.Write([]byte("after close")); !errors.Is(wErr, net.ErrClosed) {
		t.Fatalf("Write after contended Close returned %v, want net.ErrClosed", wErr)
	}

	// 4. MaskECHClientHelloSession validates 32-byte salt upfront.
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ch, _ := parseECHClientHello(buildTestECHClientHello("www.example.com", true))
	tgt := ECHSpliceTarget{AddrType: ECHAtypDomain, Domain: "www.example.com", Port: 443}
	if _, err := MaskECHClientHelloSession(ch, priv.PublicKey(), []byte("short-salt"), "cover.example.com", tgt, [16]byte{}, time.Now()); err == nil {
		t.Fatal("expected MaskECHClientHelloSession to reject non-32-byte salt")
	}
}

func TestMaskECHCompactOrigECHMihomo(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := "mihomo-compact-ech-secret"
	coverSNI := "www.apple.com"
	wantUUID := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	now := time.Now().Truncate(time.Second)

	for idx, gLen := range chromeGREASEPayloadLens {
		origECH := make([]byte, echExtHeaderLen+gLen)
		origECH[0] = echTypeOuter
		binary.BigEndian.PutUint16(origECH[1:3], echKDFHKDFSHA256)
		binary.BigEndian.PutUint16(origECH[3:5], echAEADAES128GCM)
		origECH[5] = byte(0x20 + idx)
		binary.BigEndian.PutUint16(origECH[6:8], 32)
		_, _ = rand.Read(origECH[8:40])
		binary.BigEndian.PutUint16(origECH[40:42], uint16(gLen))
		_, _ = rand.Read(origECH[echExtHeaderLen:])

		chRaw := buildTestECHClientHello("www.google.com", true, echTLSExtension{typ: echExtEncryptedCH, data: origECH})
		masked, err := MaskECHClientHello(chRaw, priv.PublicKey(), secret, coverSNI,
			ECHSpliceTarget{AddrType: ECHAtypDomain, Domain: "www.google.com", Port: 443}, wantUUID, now)
		if err != nil {
			t.Fatalf("MaskECHClientHello (GREASE %d): %v", gLen, err)
		}
		parsed, err := parseECHClientHello(masked)
		if err != nil {
			t.Fatalf("parse masked: %v", err)
		}
		ext := parsed.extensions[parsed.echExtIdx].data
		pLen := int(binary.BigEndian.Uint16(ext[40:42]))
		if pLen < 144 || (pLen-16)%32 != 0 {
			t.Fatalf("RFC 9849 payload length %d not aligned", pLen)
		}
		_, echDataOffset, err := parsed.serializeWithECHOffset()
		if err != nil {
			t.Fatal(err)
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
		ctr, macKey, err := deriveECHEtM(shared, salt[:], ext[8:40], priv.PublicKey().Bytes(), ext[5])
		if err != nil {
			t.Fatal(err)
		}
		aad, err := buildECHOuterAAD(masked, echDataOffset, pLen)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := openECHPayloadEtM(ctr, macKey, aad, ext[42:42+pLen], nil)
		if err != nil {
			t.Fatalf("EtM open failed: %v", err)
		}
		wantFlags := echFlagHasOrigECH | echFlagCompactOrigECH | echFlagSNIMatchesTarget | echFlagDefaultPort443 | echFlagTokenizedDomain
		if (pt[0] & wantFlags) != wantFlags {
			t.Fatalf("expected flags 0x%02x set in Wire v4 plaintext, got ver_flags=0x%02x", wantFlags, pt[0])
		}
		dLen := int(pt[7])
		compPos := 8 + dLen + 1 // +1 for rawSNIIdx (SNIMatchesTarget omits origSNI, DefaultPort443 omits port)
		if pt[compPos] != byte(idx) || pt[compPos+1] != origECH[5] {
			t.Fatalf("compact origECH header mismatch: got code=%d cfg=%d want code=%d cfg=%d", pt[compPos], pt[compPos+1], idx, origECH[5])
		}
		if !bytes.Equal(pt[compPos+2:compPos+34], origECH[8:40]) || !bytes.Equal(pt[compPos+34:compPos+34+gLen], origECH[echExtHeaderLen:]) {
			t.Fatalf("compact origECH enc/payload mismatch for GREASE %d", gLen)
		}
	}
}
