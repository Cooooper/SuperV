<p align="center">
  <a href="README.md">English</a> |
  <b>简体中文</b> |
  <a href="README.ja.md">日本語</a> |
  <a href="README.fr.md">Français</a>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV — 原生 Swift iOS / macOS VPN 客户端" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="macOS CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/Swift-5-F05138.svg" alt="Swift 5">
  <img src="https://img.shields.io/badge/Platforms-iOS_%7C_macOS-2ea44f.svg" alt="Platforms">
</p>

<h3 align="center">用纯 Swift + SwiftUI 写的原生 iOS / macOS VPN 客户端：自带纯 Swift 版 Shadowsocks 2022（BLAKE3）、完整 L3 TUN + L7 HTTP 双通路、支持 Clash &amp; Surge 订阅，专为扛住 iOS PacketTunnel 50 MB 内存死线而生。</h3>

<p align="center">
  <a href="#为什么写-superv"><b>为什么做它</b></a> ·
  <a href="#流量怎么走"><b>架构图</b></a> ·
  <a href="#支持的协议与订阅"><b>支持协议</b></a> ·
  <a href="#编译与运行"><b>编译运行</b></a> ·
  <a href="docs/tun-socks-ss2022-first-principles.md"><b>第一性原理排障长文</b></a> ·
  <a href="ROADMAP.md"><b>路线图</b></a>
</p>

---

## 为什么写 SuperV？

市面上绝大多数开源的 iOS / macOS 代理客户端，底层都塞了一个庞大的 Go 或 Rust 内核进 NetworkExtension。在 macOS 上问题不大，但一到 **iOS** 上，苹果对 `PacketTunnelProvider` 卡死了 **50 MB 内存上限**——Go GC 稍微一抖动或者并发连接一多，扩展直接被系统杀掉、VPN 莫名其妙断开。

**SuperV 走了一条极简、透明、完全原生的路**：
- **不塞 Go / Rust 重内核**：从 UI 到加密出站全部用清晰可读的 **Swift + SwiftUI** 写成，仅用极轻量的 C 版 `hev-socks5-tunnel`（`Tun2SocksKit`）承接 L3 收发包，稳稳压在 50 MB 内存线以内。
- **纯 Swift 实现 Shadowsocks 2022（SIP023）+ BLAKE3**：仓库里直接带了零依赖的 `Blake3.swift`、`Shadowsocks2022.swift` 和 `ShadowsocksAEAD.swift`，同时支持 HTTP / HTTPS / SOCKS5。
- **微信等不认系统 HTTP 代理的 App 也能直接通**：同时跑通 **L7 本地 HTTP 代理（`127.0.0.1:18888`）** 和 **L3 完整 `utun` → `hev` → BSD SOCKS5（`127.0.0.1:18889`）**，不再出现“连着 VPN 但微信/游戏没网”的尴尬。
- **超适合想学 Apple NetworkExtension 的开发者**：代码干净没有历史包袱，还附带了一篇完整的[排障复盘长文](docs/tun-socks-ss2022-first-principles.md)，把 `utun` 路由防环、SS2022 必须带非空首包、BSD socket 绑定和内存优化全讲透了。

---

## 流量怎么走

<p align="center">
  <img src="assets/architecture.svg" alt="SuperV 双平面数据通路" width="95%">
</p>

- 节点解析出的 IPv4 地址会写入 `tunnelRemoteAddress` 并做 `/32` 路由排除，避免出站 TCP 被吸回隧道形成死循环。
- 隧道内使用 DNS-over-HTTPS（`cloudflare-dns.com/dns-query`）。
- 支持多订阅（Clash YAML / Surge `.conf`）URL 拉取、粘贴导入、Keychain 持久备份、iOS 热切节点、实时速率与连接日志查看。

---

## 支持的协议与订阅

| 协议类型 | 支持加密 / 细节 | 说明 |
|---|---|---|
| **Shadowsocks 2022（SIP023）** | `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm` | 完整支持 `base64(iPSK):base64(uPSK)` 密钥链；自动缓冲首包再拨号，兼容严格校验首包的 SS2022 服务端 |
| **Shadowsocks AEAD（SIP004）** | `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305` | 基于 Swift CryptoKit |
| **HTTP / HTTPS** | HTTP CONNECT 及 TLS 包装 | 支持标准代理认证 |
| **SOCKS5** | TCP 转发 | 自动兼容 Surge `socks5-tls` |

支持自动识别 **Clash YAML** 与 **Surge `.conf`** 订阅，遇到暂不支持的节点类型（如 `vmess` / `vless` / `trojan`）会自动跳过并给出统计提示。

---

## 编译与运行

需要安装 **Xcode** 与 `xcodegen`（`brew install xcodegen`）。

```bash
git clone https://github.com/Cooooper/SuperV.git
cd SuperV

# 1. 生成 Xcode 工程
xcodegen generate

# 2. 跑一遍本地回环转发、HEV PacketFlow 与订阅解析测试
./scripts/test-mac.sh

# 3. 验证 macOS App 编译（无需签名）
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
```

想装到自己手机或签名运行 Mac 版：把 `project.yml` 里的 `DEVELOPMENT_TEAM`、Bundle ID 前缀（`dev.superv.app`）和 App Group（`group.dev.superv.app`）改成你自己的开发者账号配置，重新跑 `xcodegen generate` 后用 Xcode 编译安装即可（macOS 签名细节见 [docs/macos.md](docs/macos.md)）。

---

## 已知边界与免责声明

- 完整 UDP / QUIC 转发与 SS2022 UDP 封装还在 [Roadmap](ROADMAP.md) 规划中；暂未支持 `vmess` / `vless` / `trojan`。
- 本项目基于 [Apache-2.0](LICENSE) 开源，**不内置也不提供任何代理节点或第三方订阅地址**，仅供学习与个人合规自用，请遵守当地法律法规。
