# SuperV：从「只有百度能开」到 TUN→SOCKS→SS2022 全栈打通

> 记录一次按第一性原理排障的过程：不是给微信等直连 TCP App开白名单，而是把「所有 IP 流量如何出站」这条链路补齐。  
> 验收机：iPhone 16 Pro · 节点：标准 SS2022 节点（`2022-blake3-aes-256-gcm`）

## 1. 问题表象

早期 SuperV MVP 的形态是：

```text
App HTTP(S) → 系统 HTTP 代理 → 127.0.0.1:18888 LocalHTTPProxy → SS2022 → 节点
```

同时 `NEPacketTunnel` 声明了默认 IPv4 路由，但 **utun 上的包没有用户态栈消费**（只有空 drain 或直接丢掉）。

后果很「分裂」：

| 流量类型 | 行为 |
|----------|------|
| 遵守系统 HTTP 代理的客户端（Safari / URLSession） | 能走 LocalHTTPProxy，百度等可通 |
| 自己建 TCP/QUIC 的 App（微信、IM、游戏等直连 TCP/QUIC App） | 包进了 utun → 黑洞 → 「有 VPN 却没网」 |
| Google 等 | 还夹杂 Happy Eyeballs / QUIC / 节点可达性，容易误判成「协议写错了」 |

用户的要求很明确：**不要三选一，要像市面 VPN 一样——连着就能用。**

## 2. 第一性原理：目标数据面

市面客户端（Clash / Surge / Shadowrocket 一类）的本质不是「给 App 开例外」，而是：

```text
设备发出的 IP 包
  → utun（Packet Tunnel）
  → 用户态 TCP/IP（hev-socks5-tunnel / gVisor / …）
  → 本地 SOCKS5
  → 出站协议（SS / SS2022 / …）
  → 节点
```

因此 SuperV 的目标栈定为：

```text
utun fd
  → Tun2SocksKit / hev
  → 127.0.0.1:18889 LocalSOCKS5（BSD）
  → UpstreamBridge（SS2022 / AEAD / socks5 / http）
  → 节点（优先蜂窝拨号，避开公司 Wi‑Fi ENETUNREACH）
```

L7 的 `NEProxySettings` + `LocalHTTPProxy:18888` **可以保留**，作为 WebKit 的快路径与探针通道，但 **不能再当作唯一出站路径**；否则一旦关掉系统代理去「验证 L3」，整机立刻黑网。

## 3. 排障时间线（按因果，不按文件）

### 3.1 SS2022 本身：空 payload 会死等

在严格校验首包的 SS2022 节点上实测验证过：

- `initialPayload` 为空（只有 padding）→ 服务端长期不回，握手假死  
- 带真实应用层字节（例如 TLS ClientHello / HTTP 请求）→ 立刻有响应  

所以 CONNECT 路径必须是：

1. 先回客户端 `HTTP 200` / SOCKS 成功  
2. 缓冲首包（≥16B 更稳）  
3. 再 `beginClient(..., initialPayload:)` 拨节点  

这是 **节点/协议语义**，不是某个 App 的特殊逻辑。

### 3.2 节点拨号：公司 Wi‑Fi 不可达

对节点端口，阿里内网 Wi‑Fi 常见 `ENETUNREACH`；5G 正常。出站 `NWConnection` 采用 **cellular 优先、失败再 fallback**，并把节点解析成 IPv4，写入：

- `tunnelRemoteAddress`  
- `/32` excludedRoutes  
- `upstreamDialHost`  

避免 Happy Eyeballs 把上游 TCP 吸进 utun。

### 3.3 utun fd：hev 必须拿到真 fd

`Socks5Tunnel.run` 若扫不到 utun，直接 `exit -1`，L3 名存实亡。

做法：

1. `packetFlow` KVC `socket.fileDescriptor`  
2. `getsockopt(..., UTUN_OPT_IFNAME)` 扫 `utun*`  
3. 再退回 Tun2SocksKit 自带 scan  
4. **显式把 fd 传给** `run(withConfig:fileDescriptor:)`（Vendor 里补了重载）

设备上稳定看到类似：`hev running fd=5 via=getsockopt-utun18`。

### 3.4 致命：串行队列 + 阻塞 SOCKS = hev 建连饿死

第一版 LocalSOCKS5 用 `NWListener`，且和 bridge 共用 **串行** `DispatchQueue`。  
`accept` 与阻塞式 handshake 抢同一队列时，hev 的 SYN 进不来 → `socksAccept` 一直为 0，hev 却仍有 `up` 包计数（包进了 tun，会话建不起）。

修正：

- 监听改为 **BSD `socket/bind/listen`**（hev 是 POSIX 客户端）  
- `accept` 专用串行队列，**绝不做阻塞 I/O**  
- 每条连接丢到 **concurrent serve 队列**  
- 客户端侧用 `UpstreamBridge.startStream(clientFD:)`，不再硬塞 `NWConnection`

之后出现过 `socksAccept=38`，说明 hev→SOCKS CONNECT 已真实发生。

### 3.5 假阴性：POSIX 环回探针的坑

在 NE 里试过把 SOCKS 绑到蜂窝单播 / `10.8.0.2`，POSIX `connect` 大量 `ETIMEDOUT(60)`。  
同一时刻 **`NWConnection` 打 LocalHTTPProxy 完全正常**（扩展内 SS2022 handshake OK）。

结论要写清楚：

- 「NW 能出站」≠「hev 的 POSIX 连 127.0.0.1 SOCKS 一定失败」——绑定与时序要对  
- 最终 SOCKS 固定绑 **`127.0.0.1:18889`**  
- `tunMode` 里同时记 `posix=` / `lo=` / `nw=`，避免再被单一探针误导  

### 3.6 验收方法论：WDA 会杀掉 PacketTunnel

用 WebDriverAgent **再开一个带 `bundleId` 的 session（例如 Safari）** 时，`testmanagerd` 会 terminate：

- `dev.superv.app`  
- **以及** `dev.superv.app.PacketTunnel`  

于是出现「刚才还通，一切换 App / 一自动化就挂」的假回归。

正确验收：

1. WDA **只**负责在 SuperV 里点「连接」  
2. Safari 用 `xcrun devicectl device process launch --payload-url 'https://…'`  
3. 截图用 `devicectl device capture screenshot`  
4. 读诊断用 App Group：`tunMode` / `socksAcceptCount` / `lastTunnelDiag`

### 3.7 回归：为了「证明 L3」关掉 HTTP 代理

有一轮为了逼流量进 tun，临时 `proxySettings = nil`。  
在 hev→SOCKS 尚未稳定时，等于 **关掉唯一还能工作的 L7 快路径**，百度/Google 一起挂——这是自伤，不是协议倒退。

原则：

- L7 代理：保 WebKit / 探针  
- L3 hev：保「不认 HTTP 代理的 App」  
- 二者可以并存；用 `tunMode` + `socksAccept` 证明 L3，而不是靠拆掉 L7  

另一处自伤：探针偶发失败就 **`hev skipped`**。已改为探针只记账，**有 utun fd 就启动 hev**。

## 4. 最终架构（代码落点）

| 组件 | 职责 |
|------|------|
| `PacketTunnelProvider` | 路由/DNS/排除列表、起 HTTP+SOCKS、解析 utun fd、跑 hev、`tunMode` |
| `LocalHTTPProxy` | L7 CONNECT / 绝对 URI；SS2022 early-200 + ClientHello 作 initialPayload |
| `LocalSOCKS5Server` | hev 用的 BSD SOCKS5；TCP CONNECT → Bridge；UDP ASSOCIATE 先 ACK |
| `UpstreamBridge` | 统一出站：SS2022 / AEAD / upstream socks5 / http；支持 `NWConnection` 与 `clientFD` |
| `Tun2SocksKit`（`Vendor/`） | hev 封装；增加显式 `fileDescriptor` API |
| `TunnelProbe` + App Group | 扩展内权威探针；UI 展示 L3 栈状态 |

关键约束：

- **不要**在 IPv6 用户态未就绪时宣称 IPv6 default route（Happy Eyeballs 黑洞）  
- DNS 用国内公共解析并 `/32` exclude，直到 SOCKS UDP 真中继就绪  
- 节点 IP `/32` exclude，防止上游 TCP 进隧道  

## 5. 验证结论（本稿对应构建）

在 16 Pro、不杀扩展的验收方式下：

- 隧道进程存活：`PacketTunnel.appex`  
- `tunMode`：`hev running` + `posix/nw socksOK@127.0.0.1`  
- Safari：**百度首页、Google 首页均可打开**（状态栏 VPN 标识可见）  
- SS2022：`handshake OK dial=<节点 IPv4>`  

微信等直连 TCP App等「非 HTTP 代理」流量，依赖同一条 L3 链；应用层不再做白名单。

## 6. 过程上的教训（给以后的自己）

1. **先画数据面，再改代码。** 「某个 App 不能联网」通常是某类套接字没进栈，不是要给 App 开洞。  
2. **探针要分层。** 节点 TCP、SS 握手、本地 SOCKS（POSIX vs NW）、hev 包计数、`socksAccept` 不能混成一个 `OK` 字符串。  
3. **自动化也会改系统状态。** WDA 杀扩展会造成假回归；证据链要固定工具。  
4. **不要用拆除工作路径的方式「证明」新路径。** L7/L3 应并行，用指标证明 L3，而不是先弄死 L7。  
5. **并发模型是协议栈的一部分。** 用户态代理里，accept 队列被阻塞 = 整条 L3 静默失败。  
6. **回归要可回滚。** 「探针失败就跳过 hev」这种策略开关，比十行业务代码更容易把刚打通的会话打挂。

## 7. 仍开放的协议债

- SOCKS **UDP ASSOCIATE** 真中继 + SS2022/AEAD UDP 封装（当前 DNS 靠排除路由旁路）  
- 纯 L3 下关闭 `NEProxySettings` 的长稳压测  
- IPv6 端到端用户态路径（现在主动不劫持 v6 default）  

---

*SuperV · Packet Tunnel / Tun2SocksKit / SS2022 · 2026-12-07*
