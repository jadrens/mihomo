package outbound

import (
	"reflect"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/transport/vless/vision"
)

func TestVlessVisionSeedDecode(t *testing.T) {
	decoder := structure.NewDecoder(structure.Option{
		TagName:          "proxy",
		WeaklyTypedInput: true,
		KeyReplacer:      structure.DefaultKeyReplacer,
	})

	baseMap := func(extra map[string]any) map[string]any {
		m := map[string]any{
			"name":   "vless-seed-test",
			"server": "192.0.2.1",
			"port":   443,
			"uuid":   "00000000-0000-4000-8000-000000000001",
			"flow":   "xtls-rprx-vision",
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	t.Run("kebab-case", func(t *testing.T) {
		var option VlessOption
		err := decoder.Decode(baseMap(map[string]any{
			"vision-seed": map[string]any{
				"regular-min":  1,
				"regular-max":  8,
				"long-min":     4,
				"long-max":     24,
				"delay-min-ms": 2,
				"delay-max-ms": 5,
				"interval-ms":  7,
				"packets":      8,
			},
		}), &option)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := NewVless(option)
		if err != nil {
			t.Fatal(err)
		}
		want := &vision.SeedConfig{
			RegularMin: 1, RegularMax: 8,
			LongMin: 4, LongMax: 24,
			DelayMinMs: 2, DelayMaxMs: 5,
			IntervalMs: 7, Packets: 8,
		}
		if !reflect.DeepEqual(proxy.client.VisionSeed, want) {
			t.Fatalf("VisionSeed = %+v, want %+v", proxy.client.VisionSeed, want)
		}
	})

	t.Run("scheme", func(t *testing.T) {
		var option VlessOption
		err := decoder.Decode(baseMap(map[string]any{
			"vision-seed": map[string]any{
				"scheme": []string{"stop=6", "0=70-95", "1=180-320,850-1050,c"},
			},
		}), &option)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := NewVless(option)
		if err != nil {
			t.Fatal(err)
		}
		want := &vision.SeedConfig{
			Scheme: []string{"stop=6", "0=70-95", "1=180-320,850-1050,c"},
		}
		if !reflect.DeepEqual(proxy.client.VisionSeed, want) {
			t.Fatalf("VisionSeed = %+v, want %+v", proxy.client.VisionSeed, want)
		}
	})

	t.Run("underscore", func(t *testing.T) {
		var option VlessOption
		err := decoder.Decode(baseMap(map[string]any{
			"vision_seed": map[string]any{
				"regular_min":  0,
				"regular_max":  8,
				"long_min":     0,
				"long_max":     24,
				"delay_min_ms": 0,
				"delay_max_ms": 0,
				"interval_ms":  0,
				"packets":      8,
			},
		}), &option)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := NewVless(option)
		if err != nil {
			t.Fatal(err)
		}
		if proxy.client.VisionSeed == nil || proxy.client.VisionSeed.Packets != 8 {
			t.Fatalf("unexpected VisionSeed = %+v", proxy.client.VisionSeed)
		}
	})

	t.Run("omitted", func(t *testing.T) {
		var option VlessOption
		if err := decoder.Decode(baseMap(nil), &option); err != nil {
			t.Fatal(err)
		}
		proxy, err := NewVless(option)
		if err != nil {
			t.Fatal(err)
		}
		if proxy.client.VisionSeed != nil {
			t.Fatalf("expected nil VisionSeed, got %+v", proxy.client.VisionSeed)
		}
	})

	t.Run("empty map rejected", func(t *testing.T) {
		var option VlessOption
		if err := decoder.Decode(baseMap(map[string]any{
			"vision-seed": map[string]any{},
		}), &option); err != nil {
			t.Fatal(err)
		}
		if _, err := NewVless(option); err == nil || !strings.Contains(err.Error(), "vision-seed") {
			t.Fatalf("expected vision-seed validation error, got %v", err)
		}
	})
}

func TestVlessVisionSeedValidation(t *testing.T) {
	baseOption := func(flow string, seed *VisionSeedOptions) VlessOption {
		return VlessOption{
			Name:       "vless-seed-validation",
			Server:     "192.0.2.1",
			Port:       443,
			UUID:       "00000000-0000-4000-8000-000000000001",
			Flow:       flow,
			VisionSeed: seed,
		}
	}

	if _, err := NewVless(baseOption("xtls-rprx-vision-udp443", &VisionSeedOptions{Packets: 8})); err != nil {
		t.Fatalf("unexpected error for xtls-rprx-vision-udp443: %v", err)
	}

	cases := []struct {
		name string
		flow string
		seed *VisionSeedOptions
	}{
		{"non-vision flow", "", &VisionSeedOptions{Packets: 8}},
		{"negative regular-min", "xtls-rprx-vision", &VisionSeedOptions{RegularMin: -1, Packets: 8}},
		{"negative delay-min-ms", "xtls-rprx-vision", &VisionSeedOptions{DelayMinMs: -1, Packets: 8}},
		{"unordered padding", "xtls-rprx-vision", &VisionSeedOptions{RegularMin: 7, RegularMax: 3, Packets: 8}},
		{"padding bound", "xtls-rprx-vision", &VisionSeedOptions{LongMax: 2049, Packets: 8}},
		{"unordered delay", "xtls-rprx-vision", &VisionSeedOptions{DelayMinMs: 5, DelayMaxMs: 3, Packets: 8}},
		{"delay bound", "xtls-rprx-vision", &VisionSeedOptions{DelayMaxMs: 101, Packets: 8}},
		{"interval bound", "xtls-rprx-vision", &VisionSeedOptions{IntervalMs: 101, Packets: 8}},
		{"packets lower bound", "xtls-rprx-vision", &VisionSeedOptions{Packets: 0}},
		{"packets upper bound", "xtls-rprx-vision", &VisionSeedOptions{Packets: 65}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewVless(baseOption(tc.flow, tc.seed)); err == nil || !strings.Contains(err.Error(), "vision-seed") {
				t.Fatalf("expected vision-seed error, got %v", err)
			}
		})
	}
}
