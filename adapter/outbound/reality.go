package outbound

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	tlsC "github.com/metacubex/mihomo/component/tls"
)

type RealityOptions struct {
	PublicKey string `proxy:"public-key"`
	ShortID   string `proxy:"short-id,omitempty"`

	SupportX25519MLKEM768 bool   `proxy:"support-x25519mlkem768,omitempty"`
	EnableECHSplice       bool   `proxy:"enable-ech-splice,omitempty"`
	ECHSpliceSecret       string `proxy:"ech-splice-secret,omitempty"`
}

func (o RealityOptions) Parse() (*tlsC.RealityConfig, error) {
	if o.PublicKey != "" {
		if o.EnableECHSplice && len(o.ECHSpliceSecret) < 8 {
			return nil, errors.New("REALITY enable-ech-splice requires ech-splice-secret of at least 8 characters")
		}
		config := new(tlsC.RealityConfig)
		config.SupportX25519MLKEM768 = o.SupportX25519MLKEM768
		config.EnableECHSplice = o.EnableECHSplice
		if o.EnableECHSplice {
			config.ECHSpliceSecret = o.ECHSpliceSecret
			config.ECHSpliceSalt = tlsC.DeriveECHSpliceSalt(o.ECHSpliceSecret)
		}

		const x25519ScalarSize = 32
		publicKey, err := base64.RawURLEncoding.DecodeString(o.PublicKey)
		if err != nil || len(publicKey) != x25519ScalarSize {
			return nil, errors.New("invalid REALITY public key")
		}
		config.PublicKey, err = ecdh.X25519().NewPublicKey(publicKey)
		if err != nil {
			return nil, fmt.Errorf("fail to create REALITY public key: %w", err)
		}

		n := hex.DecodedLen(len(o.ShortID))
		if n > tlsC.RealityMaxShortIDLen {
			return nil, errors.New("invalid REALITY short id")
		}
		n, err = hex.Decode(config.ShortID[:], []byte(o.ShortID))
		if err != nil || n > tlsC.RealityMaxShortIDLen {
			return nil, errors.New("invalid REALITY short ID")
		}

		return config, nil
	}
	return nil, nil
}
