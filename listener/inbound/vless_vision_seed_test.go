package inbound_test

import (
	"strings"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/listener/inbound"
)

func TestInboundVlessVisionSeedDecodeAndValidation(t *testing.T) {
	decoder := structure.NewDecoder(structure.Option{
		TagName:          "inbound",
		WeaklyTypedInput: true,
		KeyReplacer:      structure.DefaultKeyReplacer,
	})

	t.Run("inbound default and per-user override", func(t *testing.T) {
		var opt inbound.VlessOption
		err := decoder.Decode(map[string]any{
			"name":        "vless-in",
			"listen":      "127.0.0.1",
			"port":        "0",
			"certificate": tlsCertificate,
			"private-key": tlsPrivateKey,
			"vision-seed": map[string]any{
				"regular-min":  0,
				"regular-max":  8,
				"long-min":     0,
				"long-max":     24,
				"delay-min-ms": 0,
				"delay-max-ms": 0,
				"interval-ms":  0,
				"packets":      8,
			},
			"users": []map[string]any{
				{"username": "u1", "uuid": userUUID, "flow": "xtls-rprx-vision"},
				{
					"username": "u2",
					"uuid":     userUUID,
					"flow":     "xtls-rprx-vision",
					"vision-seed": map[string]any{
						"packets": 3,
					},
				},
			},
		}, &opt)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inbound.NewVless(&opt); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("invalid inbound seed rejected", func(t *testing.T) {
		cases := []struct {
			name string
			opt  inbound.VlessOption
		}{
			{
				name: "non-vision user with default seed",
				opt: inbound.VlessOption{
					BaseOption:  inbound.BaseOption{NameStr: "vless-in", Listen: "127.0.0.1", Port: "0"},
					Certificate: tlsCertificate,
					PrivateKey:  tlsPrivateKey,
					VisionSeed:  &inbound.VisionSeedOption{Packets: 8},
					Users:       []inbound.VlessUser{{Username: "u1", UUID: userUUID}},
				},
			},
			{
				name: "negative user override",
				opt: inbound.VlessOption{
					BaseOption:  inbound.BaseOption{NameStr: "vless-in", Listen: "127.0.0.1", Port: "0"},
					Certificate: tlsCertificate,
					PrivateKey:  tlsPrivateKey,
					Users: []inbound.VlessUser{{
						Username:   "u1",
						UUID:       userUUID,
						Flow:       "xtls-rprx-vision",
						VisionSeed: &inbound.VisionSeedOption{RegularMin: -1, Packets: 8},
					}},
				},
			},
			{
				name: "invalid empty users default seed",
				opt: inbound.VlessOption{
					BaseOption:  inbound.BaseOption{NameStr: "vless-in", Listen: "127.0.0.1", Port: "0"},
					Certificate: tlsCertificate,
					PrivateKey:  tlsPrivateKey,
					VisionSeed:  &inbound.VisionSeedOption{Packets: 99},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := inbound.NewVless(&tc.opt); err == nil || !strings.Contains(err.Error(), "vision-seed") {
					t.Fatalf("expected vision-seed error, got %v", err)
				}
			})
		}
	})
}

func TestInboundVless_TLS_VisionSeed(t *testing.T) {
	seed := &inbound.VisionSeedOption{
		RegularMin: 0,
		RegularMax: 8,
		LongMin:    0,
		LongMax:    24,
		DelayMinMs: 1,
		DelayMaxMs: 2,
		IntervalMs: 2,
		Packets:    8,
	}
	outSeed := &outbound.VisionSeedOptions{
		RegularMin: 0,
		RegularMax: 8,
		LongMin:    0,
		LongMax:    24,
		DelayMinMs: 1,
		DelayMaxMs: 2,
		IntervalMs: 2,
		Packets:    8,
	}

	inboundOptions := inbound.VlessOption{
		Certificate: tlsCertificate,
		PrivateKey:  tlsPrivateKey,
		VisionSeed:  seed,
	}
	outboundOptions := outbound.VlessOption{
		TLS:         true,
		Fingerprint: tlsFingerprint,
		Flow:        "xtls-rprx-vision",
		VisionSeed:  outSeed,
	}
	testInboundVless(t, inboundOptions, outboundOptions)
}
