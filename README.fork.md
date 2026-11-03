# 分支说明：tun 网卡地址与 fake-ip 分离

本分支基于 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 的 `Alpha` 分支，只增加了一项功能：
**`tun.inet4-address` 可单独配置**，让 tun 网卡的 IPv4 地址不再强制取自 `dns.fake-ip-range`。

上游的使用文档、配置说明请看 [README.md](README.md) 和 [docs/config.yaml](docs/config.yaml)，这里只记录本分支的差异和维护方法。

## 为什么需要

上游行为：tun 网卡的 IPv4 地址固定取 `fake-ip-range` 的首地址并改为 /30，默认就是 `198.18.0.1/30`，用户无法修改。

问题出在两个对地址类型要求相反的场景：

| 地址 | 会被谁看到 | 要求 |
|---|---|---|
| tun 网卡地址 | WebRTC 的 host candidate、读取网卡列表的客户端 | 必须像普通局域网地址：公网地址或 198.18 这类保留地址都可能触发风控 |
| fake-ip | 浏览器、客户端连接的目标地址 | 不能是私网：浏览器会对私网目标区别对待（Chrome 的 Local Network Access），客户端也可能检测到 |

上游的设计把两者放在同一个网段里，无法同时满足。本分支把 tun 网卡地址单独拿出来配置。

### 浏览器如何判断"私网"

Chrome 的分类表在 Chromium 源码 `services/network/public/cpp/ip_address_space_util.cc`，以下网段被视为本地（local/loopback），其余全部按公网（public）处理：

- IPv4：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`
- IPv6：`::/128`、`::1/128`、`fc00::/7`、`fe80::/10`、`fec0::/10`、`2001:db8::/32`、`3fff::/20`

`198.18.0.0/15` 不在表里，所以默认的 fake-ip 网段在 Chrome 看来是公网。（2026-10 核对的 main 分支；Chrome 改表后需要重新确认。）

## 配置

```yaml
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16   # 保持默认即可，Chrome 按公网处理

tun:
  enable: true
  inet4-address:
    - 10.233.0.1/30              # WebRTC 暴露出去的是普通内网地址
```

规则：

- **不配置** `inet4-address`：行为与上游完全一致（取 `fake-ip-range` 首地址 + /30）。
- **配置了**：
  - 必须是 IPv4 前缀，否则启动报错。
  - 开启 fake-ip 时，不能和 fake-ip 池可分配的地址重叠，否则启动报错。唯一例外是落在 fake-ip 网段前 4 个地址内（例如 `198.18.0.1/30`），因为 fake-ip 池从第 5 个地址开始分配。
  - 非 fake-ip 模式不做重叠检查。
  - 前缀至少 /30，且**写的地址和它的下一个地址都必须是主机地址**（不能是网络地址或广播地址），否则启动/重载报错。/30 里只有 `x.x.x.1/30` 这种写法合法（`.4n+1`）；`10.233.0.2/30` 会被拒绝，因为下一个地址 `.3` 是广播地址。
- 写的地址是 tun 网卡地址（system / mixed 栈在它上面监听）；**下一个地址**（例如 `10.233.0.2`）同时是：Linux 自动路由的网关（`ip route ... via`）、system / mixed 栈的 NAT 地址、DNS 劫持地址（`:53`）、sing-tun 设置给系统的 DNS 服务器（resolvectl 等）、auto-redirect 的 DNS 重定向目标。
- 写多个前缀时，起作用的"第一个"是**排序后最小的那个**（`listener/config/tun.go` 的 `Sort()` 会重排），不一定是你写在最前面的，所以每个前缀都按上面的规则检查。

### 选地址的建议

- tun 地址选一个**冷门的私网 /30**，避开真实局域网和 Docker（Docker 默认占用 `172.17.0.0/16`，自定义网络会继续往 `172.18`、`172.19`… 分配）。
- fake-ip 不要换成 `100.64.0.0/10`，它在 Chrome 里也算本地网络。
- IPv6：tun 的 `inet6-address` 默认 `fdfe:dcba:9876::1/126`，是私网（ULA），符合要求；但如果启用了 `fake-ip-range6`，文档示例的 `fdfe:…` 也是 ULA，会被 Chrome 当成本地网络，需要换到 `fc00::/7`、`2001:db8::/32` 等表内网段以外。

### 已知限制

- 自定义了 `tun.route-address` 时，需要自己把 fake-ip 网段加进去（上游也是如此，不是本分支引入的）。
- RESTful API 的 `PATCH /configs` 还不能修改 `inet4-address`（`hub/route/configs.go` 中仍是注释状态）；就算以后开放，那条路径也不经过上面的重叠检查。
- `listeners:` 里 `type: tun` 的入站本来就能单独配 `inet4-address`，与本分支无关。

## 改动清单

| 文件 | 改动 |
|---|---|
| `config/config.go` | `RawTun` 取消注释 `Inet4Address` 字段（gofmt 顺带重排了上方 `MTU`/`GSO`/`GSOMaxSize` 三行的对齐）；`parseTun` 改为"显式配置优先，未配置时按原逻辑推导"，并增加 IPv4 / 重叠检查 |
| `config/tun_test.go` | 新增，覆盖默认推导、私网地址、保留段、重叠报错、非 fake-ip 模式、IPv6 报错、网络/广播地址与 /31、/32 报错；同时断言 fake-ip 池第一个分配的地址是 `.4` |
| `docs/config.yaml` | tun 段落增加 `inet4-address` 的注释示例 |
| `README.fork.md` | 本文件 |

## 维护：同步上游

推荐把本分支的改动保持为 `origin/Alpha` 之上的少量提交，用 rebase 同步，方便以后看差异或向上游提 PR：

```shell
git fetch origin
git rebase origin/Alpha
# 有冲突：按下面的“冲突热点”处理，然后 git add <文件> && git rebase --continue
go build ./... && go test ./config/ -run TestParseTunInet4Address -v
```

如果分支推到了自己的远程仓库，rebase 后需要 `git push --force-with-lease`。

### 先检查上游是否已经实现

```shell
git log origin/Alpha --oneline -S 'yaml:"inet4-address"' -- config/config.go
git grep -n 'Inet4Address' origin/Alpha -- config/config.go
```

如果上游 `RawTun` 里的 `Inet4Address` 已经取消注释，对比上游的实现后，可以直接放弃本分支的 `config/config.go` 改动。

### 冲突热点

1. **`RawTun` 结构体**（`config/config.go`，`MTU` / `GSO` / `Inet4Address` 那几行）
   上游在附近加字段时容易冲突。保留上游的新字段，并保证 `Inet4Address` 那行是**未注释**的，然后运行 `gofmt -w config/config.go`。
2. **`parseTun` 开头**（`config/config.go`）
   如果上游改了 tun 地址的推导方式（例如不再用 `fake-ip-range`、不再是 /30），把上游的新推导逻辑放进 `if len(inet4Address) == 0 { ... }` 分支里，保持"显式配置优先"。
3. **`LC.Tun{...}` 里的 `Inet4Address:` 赋值**
   必须是 `inet4Address`，不能是上游的 `[]netip.Prefix{tunAddressPrefix}`。
4. **`docs/config.yaml` 的 tun 段落**
   纯注释，保留上游内容，再把 `inet4-address` 两行加回去即可。

### 需要留意的上游变化（不一定冲突，但会破坏前提）

- **`component/fakeip/pool.go` 中 `first` 的计算**：重叠检查假设 fake-ip 池跳过前 4 个地址。上游如果改了这一点，`config/tun_test.go` 开头的断言会失败，需要同步调整 `parseTun` 中的 `reserved` 计算。
- **`listener/sing_tun/server.go` 中 DNS 劫持地址的取法**（目前是 `a.Addr().Next()`）：变化后需要更新本文的说明。
- **sing-tun 的 system 栈对地址数量的要求**（`stack_system.go` 里的 `HasNextAddress` 检查）。

## 验证

单元测试：

```shell
go test ./config/ -run TestParseTunInet4Address -v
```

实际运行（Linux，默认网卡名 `Meta`）：

```shell
ip -4 addr show Meta      # 应显示配置的地址，例如 10.233.0.1/30
```

WebRTC：Chrome 默认会把 host candidate 混淆成 `xxx.local`，只有网页拿到摄像头/麦克风权限，或非浏览器客户端直接读取网卡列表时才会暴露真实地址。测试时给 WebRTC 检测页授予摄像头权限，或者打开 `chrome://webrtc-internals` 查看 candidate，确认出现的是 tun 的私网地址而不是 `198.18.x.x`。

不想动正在运行的服务时，可以在用户 + 网络命名空间里完整跑一遍（不需要 root，不影响宿主路由）：

```shell
go build -tags with_gvisor -o /tmp/mihomo-test .
unshare -rn bash -c '
  ip link set lo up
  ip link add wlan0 type dummy && ip addr add 172.31.1.2/16 dev wlan0 && ip link set wlan0 up
  ip route add default via 172.31.0.1 dev wlan0
  /tmp/mihomo-test -d <测试配置目录> & sleep 4
  ip -4 addr show <tun 设备名>; ip -4 route show table 2022 | head -3
  dig +short @<下一个地址> <hosts 里配置的域名>
  kill %1'
```

## 排错

| 现象 | 原因 |
|---|---|
| `Start TUN listening error: configure tun interface: add route 0: invalid argument` | 下一个地址是广播地址（如 `x.x.x.2/30`），内核拒绝把它当路由网关。新版本会在解析配置时直接报错；旧版本二进制会在每次重建 tun 时（启动、重载、面板 `PATCH /configs` 开关 TUN）重复出现这条错误 |
| `need one more IPv4 address in first prefix for system stack` | 前缀是 /32 或地址是广播地址，system / mixed 栈没有 NAT 地址可用。新版本同样在解析阶段拦截 |
| 配置错误时面板一直刷 `default interface changed by monitor` | 每次重建 tun 都会新建网卡监视器并打印这条；它和失败同时出现，是结果不是原因 |
