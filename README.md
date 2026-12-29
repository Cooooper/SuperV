<p align="center">
  <b>English</b> |
  <a href="README.zh-CN.md">简体中文</a> |
  <a href="README.ja.md">日本語</a> |
  <a href="README.fr.md">Français</a>
</p>

<p align="center">
  <img src="assets/icon.png" alt="SuperV Icon" width="112">
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV v0.6.0 — Native iOS, macOS & Android VPN Client" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="3-Platform CI"></a>
  <a href="https://github.com/Cooooper/SuperV/releases"><img src="https://img.shields.io/github/v/release/Cooooper/SuperV?color=38bdf8" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/Platforms-iOS_17%2B_%7C_macOS_14%2B_%7C_Android_10%2B-2ea44f.svg" alt="Platforms">
</p>

<h3 align="center">A fast, calm, native VPN client for <b>iOS 17+, macOS 14+, and Android 10+</b> — true L3 <code>hev-socks5-tunnel</code> on all three platforms, pure Swift &amp; Kotlin SS2022 / Trojan / VLESS, split-routing rules with SNI &amp; Fake-IP DNS, Apple-grade zero-friction UX, and a built-in CLI + MCP server for Claude Code &amp; Codex.</h3>

<p align="center">
  <a href="#why-superv"><b>Why SuperV</b></a> ·
  <a href="#whats-in-v060"><b>Features</b></a> ·
  <a href="#how-traffic-flows"><b>Architecture</b></a> ·
  <a href="#cli--mcp-server-for-developers--ai-agents"><b>CLI &amp; MCP</b></a> ·
  <a href="#build--run"><b>Build &amp; Run</b></a> ·
  <a href="docs/android.md"><b>Android Guide</b></a> ·
  <a href="docs/tun-socks-ss2022-first-principles.md"><b>Postmortem</b></a>
</p>

---

## Why SuperV?

Most open-source proxy apps embed a heavy Go or Rust runtime inside a VPN extension — and look like a cramped network-debug dashboard. On **iOS**, Apple enforces a strict **50 MB memory cap**; on **Android**, lightweight apps often skip full-tunnel L3 `tun2socks`, leaving raw TCP/UDP apps broken.

**SuperV stays 100% native on every platform** — **Swift + SwiftUI** on iOS/macOS and **Kotlin + Jetpack Compose + `VpnService`** on Android, both powered by lightweight native C **`hev-socks5-tunnel`** for true L3 full-tunnel TCP & UDP:
- **Zero Go / Zero Rust bloat across all 3 platforms**: Clean, readable Swift & Kotlin from UI to cryptography, running on **iOS 17+**, **macOS 14+**, and **Android 10+**.
- **Apple-Grade Calm UX (v0.6.0)**: Zero-friction cold start (auto-reads clipboard subscription URL/YAML, auto-tests latency, auto-picks the fastest node), region filter pills + automatic latency sorting, quiet inline health pill, and progressive disclosure so the Home screen stays serene.
- **Built-in Rule Explainer & Live 50 MB Memory Telemetry**: See exact tunnel RAM (`14.2 / 50 MB`) in Diagnostics (and as a warning strip on Home only if `>= 38 MB`), or test any domain to see *which exact rule* matched (`PROXY`, `DIRECT`, or `REJECT`) and override it in one click.
- **First VPN Client with Native CLI + MCP Server**: Script SuperV from your terminal (`superv-cli`) or let Claude Code / Codex / OpenCode diagnose blocked domains, inspect recent traffic, switch nodes, and grab proxy env vars via `superv-mcp.py`.

---

## What's in v0.6.0

| Category | Capabilities |
|---|---|
| **True L3 on All 3 Platforms** | **iOS 17+ & macOS 14+** (Swift/SwiftUI + `NEPacketTunnelProvider` + `hev-socks5-tunnel`) · **Android 10+** (Kotlin/Compose + `VpnService` + official 4-ABI `hev-socks5-tunnel.aar` v2.21.0 + Quick Settings Tile) |
| **Apple-Grade UX** | Smart clipboard onboarding, auto-latency-test & fastest-node pick, region filter pills + latency auto-sorting, quiet inline connectivity pill + diagnostics sheet, progressive disclosure memory warning, hairline flat cards & haptics |
| **Pure-Native Protocols** | **Shadowsocks 2022** (`2022-blake3-aes-128/256-gcm` + zero-dep `BLAKE3`), **Shadowsocks AEAD**, **Trojan (TLS + SHA-224)**, **VLESS v0 (TLS)**, **HTTP / HTTPS**, **SOCKS5** |
| **Smart Split Routing** | Clash YAML `rules:` & Surge `[Rule]` (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `FINAL`), custom per-domain overrides, `Rule / Global / Direct` modes |
| **L3 Deep Visibility** | Passive **TLS ClientHello SNI & HTTP Host sniffer**, bounded 4,096-entry **Fake-IP DNS (`198.18.0.0/15`)**, and bounded **SOCKS5 UDP ASSOCIATE** relay |
| **OS Ecosystem** | **App Intents / Siri Shortcuts**, native **iOS 17+ Home & Lock Screen Widgets (`SuperVWidget`)**, optional **iCloud Key-Value Sync**, macOS **MenuBarExtra**, Android **Quick Settings Tile** & `superv://` deep links |
| **Developer Control Plane** | Loopback-only (`127.0.0.1:18891`) JSON API + zero-dep `scripts/superv-cli` + stdio MCP server `scripts/superv-mcp.py` |

---

## How Traffic Flows

<p align="center">
  <img src="assets/architecture.svg" alt="SuperV v0.6.0 Data Path and Control Plane" width="95%">
</p>

- Runs **both** L7 (`127.0.0.1:18888` HTTP CONNECT) and true L3 (`TUN` → `hev-socks5-tunnel` → `127.0.0.1:18889` SOCKS5 + UDP) across **iOS, macOS, and Android**, so raw TCP & UDP apps that ignore system proxy settings work cleanly.
- Selected upstream node IPv4 is excluded (via `/32` route on Apple and `VpnService.protect()` + `addDisallowedApplication` on Android) so outbound traffic never loops back into TUN.
- Read our real-world [First-Principles Postmortem](docs/tun-socks-ss2022-first-principles.md) covering every `utun`, POSIX socket, SS2022 initial-payload, and iOS Jetsam lesson.

---

## CLI & MCP Server for Developers & AI Agents

On macOS, SuperV runs a strictly loopback-only (`127.0.0.1:18891`) JSON control server (toggleable in **Settings**). Both `scripts/superv-cli` and `scripts/superv-mcp.py` use **Python 3 standard library only** (zero `pip install`).

```bash
# Inspect live tunnel status & 50 MB memory footprint
./scripts/superv-cli status

# See why a domain went DIRECT / PROXY / REJECT
./scripts/superv-cli explain api.openai.com

# Switch routing mode or node from the terminal
./scripts/superv-cli mode rule
./scripts/superv-cli switch "Tokyo"

# Export local HTTP/SOCKS5 proxy variables into your shell
eval "$(./scripts/superv-cli env)"
```

### Connect to Claude Code / Codex / OpenCode (MCP)
```json
{
  "mcpServers": {
    "superv": {
      "command": "python3",
      "args": ["-E", "-S", "/path/to/SuperV/scripts/superv-mcp.py"]
    }
  }
}
```
Exposed tools: `superv_status`, `superv_list_nodes`, `superv_switch_node`, `superv_set_mode`, `superv_explain_rule`, `superv_recent_traffic`, `superv_proxy_env`, `superv_connect`, `superv_disconnect`, `superv_probe`.

---

## Build & Run

Requires **Xcode** and [`xcodegen`](https://github.com/yonaskolb/XcodeGen) for Apple platforms, and **JDK 17+ / Android SDK 35** for Android.

```bash
git clone https://github.com/Cooooper/SuperV.git
cd SuperV

# 1. Generate the Xcode project
xcodegen generate

# 2. Run Swift integration tests (SS2022, Trojan, VLESS, Rules, SNI, Fake-IP UDP, HEV PacketFlow)
./scripts/test-mac.sh

# 3. Run Python CLI & MCP integration tests
python3 -E -S -m unittest Tests/test_cli_mcp.py -v

# 4. Build macOS 14+ & iOS 17+ (unsigned compile checks)
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
xcodebuild -project SuperV.xcodeproj -scheme SuperV -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build

# 5. Test & build Android 10+ (Kotlin + Jetpack Compose + 4-ABI hev-socks5-tunnel.aar)
./scripts/test-android.sh
./scripts/build-android.sh
```

To run on a real iPhone or signed Mac: set your Apple Developer Team, Bundle ID prefix (`dev.superv.app`), and App Group (`group.dev.superv.app`) in `project.yml`, run `xcodegen generate`, enable **Network Extensions → Packet Tunnel** and **App Groups**, and build from Xcode. See [docs/macos.md](docs/macos.md) for macOS signing details.

---

## License & Disclaimer

Licensed under [Apache-2.0](LICENSE). SuperV does **not** include or provide any proxy servers or subscription URLs. Please comply with your local laws and network terms of service.
