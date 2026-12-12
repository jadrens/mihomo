# Mihomo 分支指南（jadrens/mihomo）

> **分支提示**：当前 `main` 分支沿袭自上游仓库结构，为 GitHub 默认首页分支，**不包含 Go 内核源码**。所有实际源码、定制开发、配置文件示例与构建入口均位于 **[`Alpha`](https://github.com/jadrens/mihomo/tree/Alpha)** 分支，克隆与编译请务必指定 `-b Alpha`：
>
> ```shell
> git clone -b Alpha https://github.com/jadrens/mihomo.git
> ```

本仓库为 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 的定制增强分支，核心代码位于 [`Alpha`](https://github.com/jadrens/mihomo/tree/Alpha) 分支（已同步上游 `Alpha` @ `8800161`，2026-12-04），并与服务端配套分支 [`jadrens/Xray-core`](https://github.com/jadrens/Xray-core) 在传输与协议层深度互通。Hysteria2 相关 QUIC 扩展通过 [`go.mod`](https://github.com/jadrens/mihomo/blob/Alpha/go.mod) 中的 `replace` 指向定制依赖 [`github.com/jadrens/sing-quic`](https://github.com/jadrens/sing-quic)。

> **设计原则**：所有新增协议特性与 TUN 配置开关均默认关闭（**opt-in**）。未显式启用时，内核行为与配置格式与上游 Mihomo `Alpha` 保持一致；安全边界修复、Android/Linux 进程识别修复及热路径性能优化则默认启用。

---

## 目录

- [特性总览](#特性总览)
- [1. REALITY ECH-Splice 客户端（Wire v4 与 0-RTT 原地升级）](#1-reality-ech-splice-客户端wire-v4-与-0-rtt-原地升级)
- [2. VLESS Vision Seed（可控节奏填充与前缀整形 Scheme）](#2-vless-vision-seed可控节奏填充与前缀整形-scheme)
- [3. Hysteria2 增强（QUIC 0-RTT 与智能端口跳跃）](#3-hysteria2-增强quic-0-rtt-与智能端口跳跃)
- [4. TUN 网卡 IPv4 地址独立配置（tun.inet4-address）](#4-tun-网卡-ipv4-地址独立配置tuninet4-address)
- [5. Android 与 Linux 本地适配及进程识别修复](#5-android-与-linux-本地适配及进程识别修复)
- [6. 默认启用的安全加固与热路径性能优化](#6-默认启用的安全加固与热路径性能优化)
- [7. 仓库分支说明](#7-仓库分支说明)
- [8. 编译与测试指南](#8-编译与测试指南)
- [9. 许可协议与致谢](#9-许可协议与致谢)

---

## 特性总览

| 模块 / 特性 | 配置入口 | 默认状态 | 核心作用 |
| --- | --- | --- | --- |
| **REALITY ECH-Splice 客户端** | `reality-opts.enable-ech-splice` + `ech-splice-secret` | 关闭（opt-in） | 与 `jadrens/Xray-core` Wire v4 互通，对 TCP 上的 TLS 1.3 流量免除外层 REALITY 握手，支持 0-RTT 原地升级与零拷贝转发 |
| **VLESS Vision Seed** | 节点/入站 `vision-seed` 与 `users[].vision-seed` | 关闭（opt-in） | 兼容 Xray 的 Vision 初始帧可控随机填充、发包延时节奏与 AnyTLS 风格 `scheme` 前缀整形，单向兼容 |
| **Hysteria2 0-RTT 与智能跳跃** | `enable-zero-rtt`、`hop-no-reply`、`hop-prefer` | 关闭（opt-in） | 启用 QUIC 0-RTT 建连（支持 `Err0RTTRejected` 自动恢复）；新增无回包快跳与主端口优先退避回切 |
| **TUN IPv4 地址分离** | `tun.inet4-address` | 未配时沿用上游推导 | 将 TUN 网卡 IPv4 地址与 `dns.fake-ip-range` 解耦，兼顾 WebRTC 与 Chrome 本地网络检测 |
| **Android / Linux 本地适配** | 内置（无需配置） | **默认启用** | Android 无 `include/exclude-package` 时不强制读取 `packages.xml`；修复双栈 socket IPv4 进程识别 |
| **安全加固与热路径优化** | 内置（无需配置） | **默认启用** | Vision 内层 TLS 1.3 记录边界直写切换、自研缓冲合并 XUDP、UDP 转发与 `deadline` 缓存、REALITY TLS 路径优化 |

---

## 1. REALITY ECH-Splice 客户端（Wire v4 与 0-RTT 原地升级）

### 定位与互通

该特性作为客户端与 [`jadrens/Xray-core`](https://github.com/jadrens/Xray-core) 服务端的 **REALITY ECH-Splice** 完整互通，针对 TCP 上的内层 TLS 1.3 流量消除双层 TLS 握手及外层加解密开销：
- 客户端在建立连接后等待首包（`200ms` 超时）；若首包为完整的 TLS 1.3 `ClientHello`，直接将其 SNI 改写为伪装域名（`servername`），并将加密后的目标地址、端口与路由元数据嵌入 RFC 9849 ECH 扩展（`0xfe0d`），跳过外层 REALITY 握手直连服务端。
- 确认目标站支持 TLS 1.3 后，后续数据经 `N.Relay` 走零拷贝直通转发；若未命中或触发回退，同一节点配置自动走标准 VLESS-REALITY-Vision 流程。

### Wire v4 协议特性

- **认证加密**：采用 `AES-128-CTR + HMAC-SHA256[:8]`（Encrypt-then-MAC 8 字节认证标签），结合 X25519 临时密钥与 HKDF-SHA256，密钥派生绑定 `ech-splice-secret`（内部通过 `"xray-reality-ech-splice-v4:"` 派生盐值）及外层 `ClientHello` AAD。
- **紧凑元数据结构**：包含 3 字节取模时间戳（`ts24`）、2 字节由 VLESS UUID 规范化派生的用户短 ID（与 Xray `DeriveUserShortID` 字节级一致）、SNI 去重、443 默认端口省略、128 槽静态域名分词器（`0x80..0xFF`）、Chrome GREASE `origECH` 紧凑编码，以及 `{144, 176, 208, 240}` 字节 GREASE 长度桶填充。

### 0-RTT 原地 REALITY TLS 1.3 + Vision 升级

当目标站不支持 TLS 1.3（如仅支持 TLS 1.2）或返回 `HelloRetryRequest`（HRR）时：
- 服务端向客户端回传带有 `UpgradeTag` 的合成 TLS 1.3 `ServerHello`；
- Mihomo 识别后在**当前 TCP 连接上直接执行 0-RTT 原地 REALITY TLS 1.3 握手**并封装 Vision 帧（同时自动禁用 XTLS 直通），无需断开连接重拨，避免额外 RTT 损耗。

### 自动回退与熔断器

- **自动回退标准 REALITY**：非 TLS 首包、已知明文端口（`21, 22, 23, 25, 80, 110, 143, 587, 3306, 5432, 6379, 11211, 27017`）、TLS PSK / EarlyData、服务端先发超时（`200ms`）、目标站不返回 TLS 1.3 且未触发原地升级时，自动无缝回退至标准 VLESS-REALITY。
- **目标缓存**：已知非 TLS 1.3 目标缓存 `10 分钟`（直接走标准 REALITY 并禁用 XTLS）；跳过直通目标实行 `30 秒` 至 `10 分钟` 指数退避（每类缓存上限 `4096` 条）。
- **ServerHello 后熔断器**：实时监测 `ServerHello` 之后的致命或加密 TLS Alert 及 `5 秒` 内早期断连；若 `30 秒` 内连续失败 `2 次` 即触发熔断（按 `30 秒` 至 `5 分钟` 指数退避），暂跳过直通以防密钥/配置不一致或中间劫持导致连接持续异常。

### 配置字段与节点前置条件

在 `proxies:` 下 VLESS 节点的 `reality-opts:` 中配置：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `enable-ech-splice` | `bool` | 启用开关，默认 `false` |
| `ech-splice-secret` | `string` | 共享预置密钥，启用时**必填且长度至少 8 个字符**，须与 Xray 服务端 `spliceSecret` 一致 |

**节点与全局前置要求：**
1. **节点要求**：必须满足 `type: vless`、`tls: true`、`servername` 为非空域名（不可为 IP 字面量）、`reality-opts.public-key` 有效、`network` 留空或为 `tcp`、未设置 `encryption`（不与 VLESS PQ 加密混用）、并设置 `client-fingerprint`。
2. **FakeIP 强制要求**：客户端必须在 `dns` 中启用 `enhanced-mode: fake-ip`（显式拒绝 `redir-host` 模式；若未开启 `fake-ip`，ECH-Splice 会自动跳过并走标准 REALITY）。若遇到未解析出域名的 FakeIP（或 FakeIP 广播地址），将被**直接阻断（hard-block）**，防止 FakeIP 泄露。

### 配置示例

```yaml
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - https://dns.google/dns-query

proxies:
  - name: "vless-reality-ech-splice"
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: REPLACE_WITH_SERVER_PUBLIC_KEY
      short-id: 0123456789abcdef
      enable-ech-splice: true
      ech-splice-secret: replace-with-strong-shared-secret
```

---

## 2. VLESS Vision Seed（可控节奏填充与前缀整形 Scheme）

### 核心特性

兼容 [`jadrens/Xray-core`](https://github.com/jadrens/Xray-core) 的 Vision Seed 能力，支持在 VLESS Vision 连接初期对前若干帧执行随机填充、发包延时/间隔控制或逐包前缀长度整形（AnyTLS 风格 `scheme`）。输出完全保持标准 Vision 线协议格式，**单向独立生效，对端无需配置或升级**。

- **双向支持**：既可用于 **VLESS 出站节点**（`proxies:` 中的 `vision-seed`），也可用于 **VLESS 入站**（`listeners:` 下 `type: vless` 的全局 `vision-seed` 以及单用户 `users[].vision-seed` 覆盖）。
- **键名风格**：所有字段均支持 kebab-case（推荐）与 snake_case。

### 字段与校验范围（`vision-seed:`）

> **前提条件**：必须配合 `flow: xtls-rprx-vision` 或 `flow: xtls-rprx-vision-udp443` 使用，否则配置加载时直接校验失败。

| 字段 | 类型 | 合法范围与约束 | 说明 |
| --- | --- | --- | --- |
| `regular-min` / `regular-max` | `int` | `0–2048` 字节，且 `min <= max` | 普通帧随机填充字节范围 |
| `long-min` / `long-max` | `int` | `0–2048` 字节，且 `min <= max` | 长填充帧随机填充字节范围 |
| `delay-min-ms` / `delay-max-ms` | `int` | `0–100` ms，且 `min <= max` | 单帧发送随机附加延时 |
| `interval-ms` | `int` | `0–100` ms | 连续整形帧之间的最小发送间隔 |
| `packets` | `int` | 未配置 `scheme` 时 `1–64`；配置 `scheme` 时 `0–64` | 参与整形/填充的写帧数量；配合 `scheme` 且为 `0` 时沿用 `stop`（或默认 `8`） |
| `scheme` | `[]string` | 见下方规则语法 | AnyTLS 风格逐包长度整形规则列表 |

**`scheme` 规则语法：**
- `stop=<N>`：写入计数达到 `N` 前启用整形（`1–64`，省略且 `packets=0` 时默认 `8`）。
- `0=<min>-<max>`：可选前置虚拟 Vision 帧（单个 `21–4096` 字节范围，不能含逗号或 `c`）。
- `<idx>=<item1>,<item2>,...`：`idx` 为 `1–63` 的写入序号，每条规则最多 `8` 项；每项为目标帧长范围 `<min>-<max>`（`21–4096` 字节）或检查点 `c`（待发载荷耗尽后终止后续纯填充项）。单次写入最多拆分 `4` 段载荷。

### 配置示例

**出站示例（节奏填充 & Scheme 整形）：**

```yaml
proxies:
  - name: "vless-vision-paced"
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    flow: xtls-rprx-vision
    servername: www.example.com
    client-fingerprint: chrome
    vision-seed:
      regular-min: 4
      regular-max: 16
      long-min: 24
      long-max: 96
      delay-min-ms: 1
      delay-max-ms: 5
      interval-ms: 7
      packets: 8

  - name: "vless-vision-scheme"
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    flow: xtls-rprx-vision
    servername: www.example.com
    client-fingerprint: chrome
    vision-seed:
      delay-min-ms: 0
      delay-max-ms: 2
      interval-ms: 3
      scheme:
        - "stop=6"
        - "0=70-95"
        - "1=180-320,850-1050,c,70-110"
```

**入站示例（`listeners:` 下全局默认 + 用户级覆盖）：**

```yaml
listeners:
  - name: vless-in-1
    type: vless
    listen: 0.0.0.0
    port: 10817
    vision-seed:
      regular-min: 4
      regular-max: 16
      packets: 8
    users:
      - username: alice
        uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68
        flow: xtls-rprx-vision
      - username: bob
        uuid: 11111111-2222-3333-4444-555555555555
        flow: xtls-rprx-vision
        vision-seed:
          scheme:
            - "stop=6"
            - "0=70-95"
            - "1=180-320,850-1050,c"
```

---

## 3. Hysteria2 增强（QUIC 0-RTT 与智能端口跳跃）

该部分功能由定制库 [`github.com/jadrens/sing-quic`](https://github.com/jadrens/sing-quic) 驱动（已在 [`go.mod`](https://github.com/jadrens/mihomo/blob/Alpha/go.mod) 中配置 `replace`）。

### 3.1 QUIC 0-RTT 模式（`enable-zero-rtt`）

- **配置项**：在 `type: hysteria2` 节点下设置 `enable-zero-rtt: true`（默认 `false`）。
- **工作机制**：开启后 Mihomo 自动为该节点启用 `ClientSessionCache`（`tls.NewLRUClientSessionCache(0)`）缓存服务端下发的 TLS 会话票据，在后续建连中携带 0-RTT 早期数据，并在服务端拒绝 0-RTT（`Err0RTTRejected`）时自动完成握手恢复与数据重放。
- **服务端配合**：当对接 `jadrens/Xray-core` Hysteria 服务端时，服务端需同步启用 `hysteriaSettings.enableZeroRtt: true` 与 `tlsSettings.enableSessionResumption: true`。

### 3.2 智能端口跳跃（`hop-no-reply` 与 `hop-prefer`）

在配置了多端口跳跃范围（`ports:`）的 Hysteria2 节点上，新增两项精细控制选项：

1. **`hop-no-reply`（无回包快速切端口）**：当持续发出数据包但长期没有收到任何响应时，无需等待 `hop-interval` 周期，立即主动跳转到下一个端口。
   - `timeout`（`int`，单位毫秒，`0` = 关闭）：超过该毫秒数未收到任何回包即触发判定。
   - `packets`（`uint64`，`0` = 默认 `3`）：判定期间内至少已发送的出站报文数量阈值。
2. **`hop-prefer`（主端口优先与退避回切）**：优先固定在某一个“主端口”（例如 `443`）上收发数据；平时不随 `hop-interval` 随机乱跳，仅当该端口无响应时才切向 `ports` 池，之后按指数退避尝试切回主端口。
   - `port`（`uint16`，`0` = 关闭）：首选主端口号。
   - `retry`（`int`，单位秒，默认 `300`）：首次尝试回切主端口的等待时间。
   - `retry-max`（`int`，单位秒，默认 `3600`）：连续失败时指数退避的最大等待上限。

### 配置示例

```yaml
proxies:
  - name: "hy2-0rtt-smart-hop"
    type: hysteria2
    server: example.com
    port: 443
    ports: 20000-30000
    hop-interval: 30
    hop-no-reply:
      timeout: 3000
      packets: 5
    hop-prefer:
      port: 443
      retry: 300
      retry-max: 3600
    password: your-hysteria2-password
    sni: example.com
    enable-zero-rtt: true
```

---

## 4. TUN 网卡 IPv4 地址独立配置（`tun.inet4-address`）

### 背景说明

上游 Mihomo 固定从 `dns.fake-ip-range` 的首地址截取 `/30` 作为 TUN 网卡 IPv4 地址（默认 `198.18.0.1/30`），这在两个场景下存在冲突：
- **TUN 网卡地址**（被 WebRTC host candidate、本地客户端读取）：希望是普通私网地址（如 `10.x.x.x` / `172.16-31.x.x`），避免 `198.18.0.0/15` 保留段触发风控。
- **FakeIP 网段**（浏览器/客户端连接目标）：Chrome Local Network Access 会将常见私网段视作本地网络，因此需要继续使用 `198.18.0.1/16` 这类非私网/保留地址。

本分支取消了 [`config/config.go`](https://github.com/jadrens/mihomo/blob/Alpha/config/config.go) 中对 `tun.inet4-address` 的注释屏蔽，支持单独指定 TUN 网卡的 IPv4 前缀（另见详细专题文档 [`README.fork.md`](https://github.com/jadrens/mihomo/blob/Alpha/README.fork.md)）。

### 校验规则

- **不配置 `tun.inet4-address`**：行为与上游完全一致（沿用 `fake-ip-range` 首地址的 `/30`）。
- **显式配置时**：
  1. 必须全部为 **IPv4 前缀**，且掩码长度不得小于 `/30`（禁止 `/31`、`/32`）。
  2. 所写的地址及它的**下一个地址**（同时用于 Linux 路由网关、system/mixed 栈 NAT 与 DNS 劫持地址 `:53`）**必须都是主机地址**，不能是网络地址或广播地址（例如 `10.233.0.1/30` 合法，`10.233.0.2/30` 会因下一个地址 `.3` 是广播地址而被直接拒绝）。
  3. 在 `fake-ip` 模式下，不得与 `fake-ip-range` 可分配地址池重叠（唯一例外是落在其前 4 个保留地址内，如 `198.18.0.1/30`）。
  4. 若填写多个前缀，`listener/config/tun.go` 会排序取最小前缀生效，因此配置解析阶段会对每一个前缀执行上述检查。

### 配置示例

```yaml
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16

tun:
  enable: true
  stack: system
  inet4-address:
    - 10.233.0.1/30
```

> 更多关于 Chrome 局域网判定网段、常见错误排查与无 root `unshare` 命名空间验证步骤，请查阅 [`README.fork.md`](https://github.com/jadrens/mihomo/blob/Alpha/README.fork.md)（完整示例配置见 [`docs/config.yaml`](https://github.com/jadrens/mihomo/blob/Alpha/docs/config.yaml)）。

---

## 5. Android 与 Linux 本地适配及进程识别修复

1. **Android 非 Root VpnService TUN 兼容**（[`listener/sing_tun/server_android.go`](https://github.com/jadrens/mihomo/blob/Alpha/listener/sing_tun/server_android.go)）
   - 当未配置 `include-package` 且未配置 `exclude-package` 时，跳过读取受 root 权限保护的 `/data/system/packages.xml`，使普通 Android App 通过 `VpnService` 传递 TUN fd 运行 Mihomo 内核时能够正常启动。
2. **Android / Linux 进程识别优化与双栈修复**（[`component/process/process_linux.go`](https://github.com/jadrens/mihomo/blob/Alpha/component/process/process_linux.go)）
   - **Android UID 包名直查**：获取到 socket UID 后优先通过 `DefaultPackageNameResolver` 解析应用包名，避免触发昂贵的 `/proc/<pid>/fd` 全量扫描。
   - **双栈 `AF_INET6` socket IPv4 查询修复**：在 Android Java socket 及常见 Linux 双栈监听中，IPv4 连接往往落入 `AF_INET6` 套接字并以 IPv4-mapped IPv6 地址存在；`resolveSocketByNetlink` 在 `AF_INET` 未命中（`ErrNotFound`）时自动回查 `AF_INET6`，并保留 netlink 与 procfs 的组合错误上下文以便诊断。

---

## 6. 默认启用的安全加固与热路径性能优化

以下改进无需额外配置开关，默认自动生效：

1. **XTLS Vision 内层 TLS 1.3 记录边界切换修复**（[`transport/vless/vision/record.go`](https://github.com/jadrens/mihomo/blob/Alpha/transport/vless/vision/record.go)、[`transport/vless/vision/conn.go`](https://github.com/jadrens/mihomo/blob/Alpha/transport/vless/vision/conn.go)）
   - 跨写操作与 `ReshapeBuffer` 跟踪内层 TLS 记录长度，仅在完整的 TLS 1.3 应用数据记录结束边界处发出 `commandPaddingDirect`，并将同批后续尾字节改走直连 TCP，杜绝单个 TLS 记录被拆跨外层 TLS 与直通连接；同步优化 Vision 解包路径与 `close_notify` 处理。
2. **自研缓冲合并 XUDP**（[`transport/vless/xudp.go`](https://github.com/jadrens/mihomo/blob/Alpha/transport/vless/xudp.go)）
   - VLESS XUDP 出站改用本分支实现的 `XUDPConn`（16 KiB `bufio.Reader` + 单次写入合并编码 + `UDPAddr` 缓存），与 `sing-vmess` 和 Xray XUDP 协议完全兼容，显著降低高频小包的系统调用与内存分配。
3. **UDP 转发与 `deadline` 热路径优化**（[`tunnel/connection.go`](https://github.com/jadrens/mihomo/blob/Alpha/tunnel/connection.go)、[`tunnel/tunnel.go`](https://github.com/jadrens/mihomo/blob/Alpha/tunnel/tunnel.go)、[`common/net/deadline/packet_enhance.go`](https://github.com/jadrens/mihomo/blob/Alpha/common/net/deadline/packet_enhance.go)）
   - `packetSender` 与 `handleUDPToLocal` 增设 1-entry 目标映射及 `UDPAddr` 缓存，将 `SetReadDeadline` 刷新节流至每 `2 秒` 一次，`senderCapacity` 从 `128` 提升至 `256`，减少 `metadata.Clone()` 堆拷贝。
   - `enhancePacketConn` 用常驻 `readLoop` 协程及复用 `enhanceReadResult` 取代每包新建 goroutine 与堆结构体。
4. **REALITY TLS 与证书池优化**（[`component/tls/reality.go`](https://github.com/jadrens/mihomo/blob/Alpha/component/tls/reality.go)、[`transport/vmess/tls.go`](https://github.com/jadrens/mihomo/blob/Alpha/transport/vmess/tls.go)、[`component/ca/config.go`](https://github.com/jadrens/mihomo/blob/Alpha/component/ca/config.go)）
   - 非 `X25519MLKEM768` 的 REALITY 握手避免重复构造握手状态；REALITY 路径跳过不必要的 `ToStdConfig()` 转换；`ca.GetCertPool()` 优先走 `RLock` 无写锁快路径。

---

## 7. 仓库分支说明

| 分支 | 状态 | 说明 |
| --- | --- | --- |
| [`Alpha`](https://github.com/jadrens/mihomo/tree/Alpha) | **主定制与推荐使用分支** | 基于上游 `MetaCubeX/mihomo` `Alpha`（`@ 8800161`），包含上述全部定制特性与修复；**克隆与编译必须基于此分支** |
| `main` | GitHub 默认首页分支 | 沿袭上游仓库默认分支历史结构，仅用于展示本指南与说明（不含 Go 内核源码） |
| [`Meta`](https://github.com/jadrens/mihomo/tree/Meta) | 上游同步分支 | 与上游 `Meta` 保持同步，不含本分支定制改动 |
| [`feat/reality-ech-splice`](https://github.com/jadrens/mihomo/tree/feat/reality-ech-splice) | 历史特性分支（已合并） | 早期 ECH-Splice 开发分支，已并入 `Alpha` 且落后于当前 `Alpha` |
| [`fix/vision-tls-record-boundary`](https://github.com/jadrens/mihomo/tree/fix/vision-tls-record-boundary) | 历史修复分支（已合并） | Vision 内层 TLS 1.3 边界修复分支，已并入 `Alpha` |

---

## 8. 编译与测试指南

### 克隆代码

请务必检出 **`Alpha`** 分支（而非默认 `main` 分支）：

```shell
git clone -b Alpha https://github.com/jadrens/mihomo.git
cd mihomo
```

### 环境要求

- **Go 1.26**（CI 构建版本见 [`.github/workflows/build.yml`](https://github.com/jadrens/mihomo/blob/Alpha/.github/workflows/build.yml)，[`go.mod`](https://github.com/jadrens/mihomo/blob/Alpha/go.mod) 最低声明 Go 1.20+）

### 编译命令

```shell
# 推荐：启用 gVisor TUN 栈构建（与 Makefile 及官方发布一致）
CGO_ENABLED=0 go build -tags with_gvisor -trimpath -ldflags="-s -w -buildid=" -o mihomo .

# 或直接使用 Makefile 交叉编译指定目标平台
make linux-amd64
make android-arm64
```

如无法直连 GitHub / Go 模块代理，可按需设置 `GOPROXY`：

```shell
go env -w GOPROXY=https://goproxy.io,direct
```

### 运行分支新增特性单元测试

```shell
go test ./adapter/outbound/... ./component/tls/... ./component/process/... ./config/... ./listener/inbound/... ./transport/vless/... ./common/net/deadline/...
```

---

## 9. 许可协议与致谢

- 许可协议：This software is released under the [GPL-3.0 license](https://github.com/jadrens/mihomo/blob/Alpha/LICENSE).
- 上游品牌声明：

  > **In addition, any downstream projects not affiliated with `MetaCubeX` shall not contain the word `mihomo` in their names.**

- 相关项目与文档：
  - 上游核心：[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) | [mihomo Docs](https://wiki.metacubex.one/) | [metacubexd](https://github.com/MetaCubeX/metacubexd)
  - 配套分支：[jadrens/Xray-core](https://github.com/jadrens/Xray-core)（服务端 ECH-Splice / Vision Seed / Hysteria 0-RTT）| [jadrens/sing-quic](https://github.com/jadrens/sing-quic)
  - 原上游致谢：[Dreamacro/clash](https://github.com/Dreamacro/clash)、[SagerNet/sing-box](https://github.com/SagerNet/sing-box)、[riobard/go-shadowsocks2](https://github.com/riobard/go-shadowsocks2)、[v2ray/v2ray-core](https://github.com/v2ray/v2ray-core)、[WireGuard/wireguard-go](https://github.com/WireGuard/wireguard-go)、[yaling888/clash](https://github.com/yaling888/clash)
