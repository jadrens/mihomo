package inbound

import (
	"errors"
	"math"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_vless"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/vless/vision"
)

type VlessOption struct {
	BaseOption
	Users           []VlessUser       `inbound:"users"`
	VisionSeed      *VisionSeedOption `inbound:"vision-seed,omitempty"`
	Decryption      string            `inbound:"decryption,omitempty"`
	WsPath          string        `inbound:"ws-path,omitempty"`
	XHTTPConfig     XHTTPConfig   `inbound:"xhttp-config,omitempty"`
	GrpcServiceName string        `inbound:"grpc-service-name,omitempty"`
	Certificate     string        `inbound:"certificate,omitempty"`
	PrivateKey      string        `inbound:"private-key,omitempty"`
	ClientAuthType  string        `inbound:"client-auth-type,omitempty"`
	ClientAuthCert  string        `inbound:"client-auth-cert,omitempty"`
	EchKey          string        `inbound:"ech-key,omitempty"`
	AllowInsecure   bool          `inbound:"allow-insecure,omitempty"`
	ShadowTLS       ShadowTLS     `inbound:"shadow-tls,omitempty"`
	ResTLS          ResTLS        `inbound:"res-tls,omitempty"`
	JLSConfig       JLSConfig     `inbound:"jls-config,omitempty"`
	RealityConfig   RealityConfig `inbound:"reality-config,omitempty"`
	MuxOption       MuxOption     `inbound:"mux-option,omitempty"`
}

type VlessUser struct {
	Username   string            `inbound:"username,omitempty"`
	UUID       string            `inbound:"uuid"`
	Flow       string            `inbound:"flow,omitempty"`
	VisionSeed *VisionSeedOption `inbound:"vision-seed,omitempty"`
}

type VisionSeedOption struct {
	RegularMin int      `inbound:"regular-min,omitempty"`
	RegularMax int      `inbound:"regular-max,omitempty"`
	LongMin    int      `inbound:"long-min,omitempty"`
	LongMax    int      `inbound:"long-max,omitempty"`
	DelayMinMs int      `inbound:"delay-min-ms,omitempty"`
	DelayMaxMs int      `inbound:"delay-max-ms,omitempty"`
	IntervalMs int      `inbound:"interval-ms,omitempty"`
	Packets    int      `inbound:"packets,omitempty"`
	Scheme     []string `inbound:"scheme,omitempty"`
}

func (o *VisionSeedOption) Build(flow string) (*vision.SeedConfig, error) {
	if o == nil {
		return nil, nil
	}
	values := []int{
		o.RegularMin, o.RegularMax,
		o.LongMin, o.LongMax,
		o.DelayMinMs, o.DelayMaxMs,
		o.IntervalMs, o.Packets,
	}
	for _, v := range values {
		if v < 0 || v > math.MaxUint32 {
			return nil, errors.New("VLESS vision-seed values must be non-negative 32-bit integers")
		}
	}
	cfg := &vision.SeedConfig{
		RegularMin: uint32(o.RegularMin),
		RegularMax: uint32(o.RegularMax),
		LongMin:    uint32(o.LongMin),
		LongMax:    uint32(o.LongMax),
		DelayMinMs: uint32(o.DelayMinMs),
		DelayMaxMs: uint32(o.DelayMaxMs),
		IntervalMs: uint32(o.IntervalMs),
		Packets:    uint32(o.Packets),
		Scheme:     append([]string(nil), o.Scheme...),
	}
	if err := cfg.Validate(flow); err != nil {
		return nil, err
	}
	return cfg, nil
}

type XHTTPConfig struct {
	Path                 string `inbound:"path,omitempty"`
	Host                 string `inbound:"host,omitempty"`
	Mode                 string `inbound:"mode,omitempty"`
	XPaddingBytes        string `inbound:"x-padding-bytes,omitempty"`
	XPaddingObfsMode     bool   `inbound:"x-padding-obfs-mode,omitempty"`
	XPaddingKey          string `inbound:"x-padding-key,omitempty"`
	XPaddingHeader       string `inbound:"x-padding-header,omitempty"`
	XPaddingPlacement    string `inbound:"x-padding-placement,omitempty"`
	XPaddingMethod       string `inbound:"x-padding-method,omitempty"`
	UplinkHTTPMethod     string `inbound:"uplink-http-method,omitempty"`
	SessionPlacement     string `inbound:"session-placement,omitempty"`
	SessionKey           string `inbound:"session-key,omitempty"`
	SeqPlacement         string `inbound:"seq-placement,omitempty"`
	SeqKey               string `inbound:"seq-key,omitempty"`
	UplinkDataPlacement  string `inbound:"uplink-data-placement,omitempty"`
	UplinkDataKey        string `inbound:"uplink-data-key,omitempty"`
	UplinkChunkSize      string `inbound:"uplink-chunk-size,omitempty"`
	NoSSEHeader          bool   `inbound:"no-sse-header,omitempty"`
	ScStreamUpServerSecs string `inbound:"sc-stream-up-server-secs,omitempty"`
	ScMaxBufferedPosts   string `inbound:"sc-max-buffered-posts,omitempty"`
	ScMaxEachPostBytes   string `inbound:"sc-max-each-post-bytes,omitempty"`
}

func (o XHTTPConfig) Build() LC.XHTTPConfig {
	return LC.XHTTPConfig{
		Path:                 o.Path,
		Host:                 o.Host,
		Mode:                 o.Mode,
		NoSSEHeader:          o.NoSSEHeader,
		XPaddingBytes:        o.XPaddingBytes,
		XPaddingObfsMode:     o.XPaddingObfsMode,
		XPaddingKey:          o.XPaddingKey,
		XPaddingHeader:       o.XPaddingHeader,
		XPaddingPlacement:    o.XPaddingPlacement,
		XPaddingMethod:       o.XPaddingMethod,
		UplinkHTTPMethod:     o.UplinkHTTPMethod,
		SessionPlacement:     o.SessionPlacement,
		SessionKey:           o.SessionKey,
		SeqPlacement:         o.SeqPlacement,
		SeqKey:               o.SeqKey,
		UplinkDataPlacement:  o.UplinkDataPlacement,
		UplinkDataKey:        o.UplinkDataKey,
		UplinkChunkSize:      o.UplinkChunkSize,
		ScStreamUpServerSecs: o.ScStreamUpServerSecs,
		ScMaxBufferedPosts:   o.ScMaxBufferedPosts,
		ScMaxEachPostBytes:   o.ScMaxEachPostBytes,
	}
}

func (o VlessOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type Vless struct {
	*Base
	config *VlessOption
	l      C.MultiAddrListener
	vs     LC.VlessServer
}

func NewVless(options *VlessOption) (*Vless, error) {
	base, err := NewBase(&options.BaseOption)
	if err != nil {
		return nil, err
	}
	var defaultSeed *vision.SeedConfig
	if len(options.Users) == 0 && options.VisionSeed != nil {
		defaultSeed, err = options.VisionSeed.Build("xtls-rprx-vision")
		if err != nil {
			return nil, err
		}
	}
	users := make([]LC.VlessUser, len(options.Users))
	for i, v := range options.Users {
		seedOpt := v.VisionSeed
		if seedOpt == nil {
			seedOpt = options.VisionSeed
		}
		seedCfg, err := seedOpt.Build(v.Flow)
		if err != nil {
			return nil, err
		}
		users[i] = LC.VlessUser{
			Username:   v.Username,
			UUID:       v.UUID,
			Flow:       v.Flow,
			VisionSeed: seedCfg,
		}
	}
	return &Vless{
		Base:   base,
		config: options,
		vs: LC.VlessServer{
			Enable:          true,
			Listen:          base.RawAddress(),
			Users:           users,
			VisionSeed:      defaultSeed,
			Decryption:      options.Decryption,
			WsPath:          options.WsPath,
			XHTTPConfig:     options.XHTTPConfig.Build(),
			GrpcServiceName: options.GrpcServiceName,
			Certificate:     options.Certificate,
			PrivateKey:      options.PrivateKey,
			ClientAuthType:  options.ClientAuthType,
			ClientAuthCert:  options.ClientAuthCert,
			EchKey:          options.EchKey,
			AllowInsecure:   options.AllowInsecure,
			ShadowTLS:       options.ShadowTLS.Build(),
			ResTLS:          options.ResTLS.Build(),
			JLSConfig:       options.JLSConfig.Build(),
			RealityConfig:   options.RealityConfig.Build(),
			MuxOption:       options.MuxOption.Build(),
		},
	}, nil
}

// Config implements constant.InboundListener
func (v *Vless) Config() C.InboundConfig {
	return v.config
}

// Address implements constant.InboundListener
func (v *Vless) Address() string {
	var addrList []string
	if v.l != nil {
		for _, addr := range v.l.AddrList() {
			addrList = append(addrList, addr.String())
		}
	}
	return strings.Join(addrList, ",")
}

// Listen implements constant.InboundListener
func (v *Vless) Listen(tunnel C.Tunnel) error {
	var err error
	v.l, err = sing_vless.New(v.vs, v.ListenConfig(), tunnel, v.Additions()...)
	if err != nil {
		return err
	}
	log.Infoln("Vless[%s] proxy listening at: %s", v.Name(), v.Address())
	return nil
}

// Close implements constant.InboundListener
func (v *Vless) Close() error {
	return v.l.Close()
}

var _ C.InboundListener = (*Vless)(nil)
