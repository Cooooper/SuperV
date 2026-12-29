<p align="center">
  <b>English</b> |
  <a href="README.zh-CN.md">简体中文</a> |
  <a href="README.ja.md">日本語</a> |
  <a href="README.fr.md">Français</a>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV — Native Swift iOS & macOS PacketTunnel VPN Client" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="macOS CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/Swift-5-F05138.svg" alt="Swift 5">
  <img src="https://img.shields.io/badge/Platforms-iOS_%7C_macOS-2ea44f.svg" alt="Platforms">
</p>

<h3 align="center">A clean, native Swift &amp; SwiftUI VPN client for iOS and macOS — pure-Swift Shadowsocks 2022 (BLAKE3), full L3 TUN + L7 HTTP dual-plane routing, Clash &amp; Surge subscriptions, and built to never get OOM-killed under iOS's 50 MB PacketTunnel limit.</h3>

<p align="center">
  <a href="#why-superv"><b>Why SuperV</b></a> ·
  <a href="#how-traffic-flows"><b>Architecture</b></a> ·
  <a href="#supported-protocols--subscriptions"><b>Protocols</b></a> ·
  <a href="#build--run"><b>Build &amp; Run</b></a> ·
  <a href="docs/tun-socks-ss2022-first-principles.md"><b>Engineering Postmortem</b></a> ·
  <a href="ROADMAP.md"><b>Roadmap</b></a>
</p>

---

## Why SuperV?

Most open-source iOS/macOS proxy clients wrap a heavy Go or Rust binary inside a NetworkExtension. That works on macOS, but on **iOS**, Apple enforces a brutal **50 MB memory cap** on `PacketTunnelProvider` — one GC spike or burst of connections and iOS silently kills your VPN in the background.

**SuperV takes a different approach**:
- **Zero Go / Zero Rust bloat**: Written in clean, readable **Swift + SwiftUI**, paired only with the tiny C-based `hev-socks5-tunnel` (`Tun2SocksKit`) for L3 packet framing.
- **Pure-Swift Shadowsocks 2022 (`SIP023`) + `BLAKE3`**: Includes a zero-dependency `Blake3.swift` implementation plus Shadowsocks AEAD (`SIP004`), HTTP, HTTPS, and SOCKS5.
- **Apps that ignore system proxy just work**: Runs **both** a local HTTP CONNECT proxy (L7) and a full `utun` → `hev` → BSD SOCKS5 (L3) path, so raw TCP apps like WeChat, messaging apps, and games don't blackhole when VPN is on.
- **Great codebase to learn NetworkExtension**: Every single file is clean, focused Swift — and comes with our real-world [First-Principles Postmortem](docs/tun-socks-ss2022-first-principles.md) documenting every `utun`, POSIX socket, SS2022 initial-payload, and iOS memory trap we hit and fixed.

---

## How Traffic Flows

<p align="center">
  <img src="assets/architecture.svg" alt="SuperV Dual-Plane Data Path" width="95%">
</p>

- The selected node's resolved IPv4 address is set as `tunnelRemoteAddress` and excluded via a `/32` route so upstream traffic never loops back into `utun`.
- Uses DNS-over-HTTPS (`cloudflare-dns.com/dns-query`) inside the tunnel.
- Supports **hot node switching** on iOS (no full VPN teardown) and automatic reconnect on macOS, plus real-time upload/download throughput and connection request logs.

---

## Supported Protocols & Subscriptions

### Outbound Protocols
| Protocol | Ciphers / Details | Notes |
|---|---|---|
| **Shadowsocks 2022 (`SIP023`)** | `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm` | Supports `base64(iPSK):base64(uPSK)` multi-user key chains; buffers initial client payload before dialing strict SS2022 servers |
| **Shadowsocks AEAD (`SIP004`)** | `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` | Pure Swift + CryptoKit |
| **HTTP / HTTPS** | HTTP CONNECT & CONNECT-over-TLS | Standard proxy auth supported |
| **SOCKS5** | TCP relay | Maps Surge `socks5-tls` cleanly |

### Subscription Formats
Auto-detects both **Clash YAML** (`proxies:`) and **Surge `.conf`** (`[Proxy]` / `#!MANAGED-CONFIG`), supports URL fetch, clipboard paste, and macOS file import, with Keychain backup so profiles survive reinstalls.

---

## Build & Run

Requires **Xcode** and [`xcodegen`](https://github.com/yonaskolb/XcodeGen).

```bash
git clone https://github.com/Cooooper/SuperV.git
cd SuperV

# 1. Generate the Xcode project
xcodegen generate

# 2. Run the loopback proxy, HEV PacketFlow & subscription parser test suite
./scripts/test-mac.sh

# 3. Build macOS app (unsigned compile check)
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
```

### Running on a Real iPhone or Signed Mac
1. Open `SuperV.xcodeproj` in Xcode.
2. Select your Apple Developer Team and change the Bundle ID prefix (`dev.superv.app` → your own) & App Group (`group.dev.superv.app`) in `project.yml`, then run `xcodegen generate`.
3. Enable **Network Extensions → Packet Tunnel** and **App Groups** for both the App and PacketTunnel targets.
4. Build and run on your device — see [docs/macos.md](docs/macos.md) for macOS signing details.

---

## Honest Limitations
- Full UDP / QUIC tunneling and SS2022 UDP framing are still on the [Roadmap](ROADMAP.md).
- `vmess`, `vless`, and `trojan` are not implemented yet (skipped cleanly during subscription import with type stats).
- Targets modern Apple SDKs (macOS 15+, iOS 26+).

---

## License & Disclaimer

Licensed under [Apache-2.0](LICENSE). SuperV does **not** include or provide any proxy servers or subscription URLs. Please comply with your local laws and network terms of service.
