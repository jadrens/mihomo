<h1 align="center">
  <img src="Meta.png" alt="Meta Kennel" width="200">
  <br>Meta Kernel<br>
</h1>

<h3 align="center">Another Mihomo Kernel.</h3>

<p align="center">
  <a href="https://goreportcard.com/report/github.com/MetaCubeX/mihomo">
    <img src="https://goreportcard.com/badge/github.com/MetaCubeX/mihomo?style=flat-square">
  </a>
  <img src="https://img.shields.io/github/go-mod/go-version/MetaCubeX/mihomo/Alpha?style=flat-square">
  <a href="https://github.com/MetaCubeX/mihomo/releases">
    <img src="https://img.shields.io/github/release/MetaCubeX/mihomo/all.svg?style=flat-square">
  </a>
  <a href="https://github.com/MetaCubeX/mihomo">
    <img src="https://img.shields.io/badge/release-Meta-00b4f0?style=flat-square">
  </a>
</p>

## Features

- Local HTTP/HTTPS/SOCKS server with authentication support
- VMess, VLESS, Shadowsocks, Trojan, Snell, TUIC, Hysteria protocol support
- Built-in DNS server that aims to minimize DNS pollution attack impact, supports DoH/DoT upstream and fake IP.
- Rules based off domains, GEOIP, IPCIDR or Process to forward packets to different nodes
- Remote groups allow users to implement powerful rules. Supports automatic fallback, load balancing or auto select node
  based off latency
- Remote providers, allowing users to get node lists remotely instead of hard-coding in config
- Netfilter TCP redirecting. Deploy Mihomo on your Internet gateway with `iptables`.
- Comprehensive HTTP RESTful API controller

## Dashboard

A web dashboard with first-class support for this project has been created; it can be checked out at [metacubexd](https://github.com/MetaCubeX/metacubexd).

## Configration example

Configuration example is located at [/docs/config.yaml](https://github.com/MetaCubeX/mihomo/blob/Alpha/docs/config.yaml).

## Docs

Documentation can be found in [mihomo Docs](https://wiki.metacubex.one/).

## For development

Requirements:
[Go 1.20 or newer](https://go.dev/dl/)

Build mihomo:

```shell
git clone https://github.com/MetaCubeX/mihomo.git
cd mihomo && go mod download
go build
```

Set go proxy if a connection to GitHub is not possible:

```shell
go env -w GOPROXY=https://goproxy.io,direct
```

Build with gvisor tun stack:

```shell
go build -tags with_gvisor
```

### IPTABLES configuration

Work on Linux OS which supported `iptables`

```yaml
# Enable the TPROXY listener
tproxy-port: 9898

iptables:
  enable: true # default is false
  inbound-interface: eth0 # detect the inbound interface, default is 'lo'
```

## Debugging

Check [wiki](https://wiki.metacubex.one/api/#debug) to get an instruction on using debug
API.

## Credits

- [Dreamacro/clash](https://github.com/Dreamacro/clash)
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- [riobard/go-shadowsocks2](https://github.com/riobard/go-shadowsocks2)
- [v2ray/v2ray-core](https://github.com/v2ray/v2ray-core)
- [WireGuard/wireguard-go](https://github.com/WireGuard/wireguard-go)
- [yaling888/clash-plus-pro](https://github.com/yaling888/clash)

## License

This software is released under the GPL-3.0 license.

**In addition, any downstream projects not affiliated with `MetaCubeX` shall not contain the word `mihomo` in their names.**

## Fork 日志

- **上游仓库**：[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)（`Alpha`）
- **最近同步**：2026-12-09（已包含上游 `Alpha` @ `8800161` 全部提交）

### 变更记录（`Alpha` 分支）

- **2026-12-09**（`3ca8e06`）：ECH-Splice 客户端升级至紧凑 Wire v4（EtM 8B tag、2B short ID、域名分词与 GREASE bucket 对齐）。
- **2026-12-08**（`6d7a2d0`）：ECH-Splice 客户端升级至紧凑 Wire v3（4B 时间戳、SNI 去重、VLESS UUID）。
- **2026-12-08**（`a2b2a06`, `e9f4147`）：`sing-quic` replace 指向 `github.com/jadrens/sing-quic`，补充 Hysteria2 0-RTT 拒绝恢复与禁用 UDP 测试。
- **2026-12-08**（`f6091eb`）：Hysteria2 新增可选 `enable-zero-rtt` 客户端开关。
- **2026-12-08**（`26516c4`, `e520b70`）：VLESS + ECH-Splice 支持 0-RTT 原地 REALITY TLS 1.3 + Vision 升级，并加固 Vision 分帧与错误处理。
- **2026-12-07**（`a65a357`, `77be8be`, `7a092a2`, `ba712b7`, `516e7d0`, `c2d0e24`）：新增可选 REALITY ECH-Splice 客户端（`reality-opts.enable-ech-splice`、FakeIP/PSK 防护、TLS 1.2 回退、熔断器与零拷贝 relay），并优化 UDP/XUDP、Vision 与 REALITY TLS 性能。
- **2026-12-07**（`57cc0d9`, `3f7c717`）：新增兼容 Xray 的 VLESS Vision Seed 分段填充及可配置前缀整形方案。
- **2026-12-02**（`bf2cdbe`）：修复 XTLS Vision 在内层 TLS 1.3 record 边界切换直写的时机。
- **2026-11-03 ~ 2026-11-08**（`020ec29`, `47a7633`）：保留本地 fork 改动（TUN 配置、Android listener 与文档调整）及托管适配。
