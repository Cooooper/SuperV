# SuperV Roadmap

## Shipped (v0.1.0 – v0.6.0)
- **True Full-Tunnel L3 Across All 3 Platforms**: **iOS 17+ & macOS 14+** (Swift + SwiftUI + `NEPacketTunnelProvider` + `hev-socks5-tunnel`) AND **Android 10+** (Kotlin + Jetpack Compose + `VpnService` + official `hev-socks5-tunnel.aar` v2.21.0 across `arm64-v8a` / `armeabi-v7a` / `x86` / `x86_64`) — raw TCP & UDP apps route cleanly with zero Go/Rust bloat
- **Apple-Grade UX & Visual Craft (v0.6.0)**: Zero-friction cold start with smart clipboard import + auto latency test + auto-select fastest node; quiet inline connectivity status pill + Diagnostics sheet; progressive disclosure 50 MB memory warning on Home (`>= 38 MB`) with permanent telemetry in `诊断`; region filter pills + automatic latency sorting; hairline flat layered cards, breathing connected shield, and subtle haptics
- **Pure-Native Protocols**: Shadowsocks 2022 (`2022-blake3-aes-128/256-gcm` + zero-dep `Blake3`), Shadowsocks AEAD, **Trojan (TLS + SHA-224)**, **VLESS v0 (TLS)**, HTTP/HTTPS, SOCKS5
- **Split Routing & Sniffing**: Clash YAML `rules:` & Surge `[Rule]` parser (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `FINAL`), custom per-domain overrides, `Rule / Global / Direct` modes, and passive **TLS ClientHello SNI & HTTP Host sniffer**
- **Fake-IP DNS & UDP Relay**: Bounded 4,096-entry LRU Fake-IP pool (`198.18.0.0/15`), RFC 1035 DNS A-record synthesizer, and bounded SOCKS5 `UDP ASSOCIATE` relay
- **Anti-Jetsam Observability**: Live **50 MB Memory Gauge** (`current / peak / active streams`), interactive **Rule Match Explainer**, and 1-click traffic rule overrides
- **OS Ecosystem Integration**: iOS/macOS **App Intents / Siri Shortcuts**, native **iOS 17+ WidgetKit Home Screen & Lock Screen Widgets (`SuperVWidget`)**, optional **iCloud Key-Value Sync**, and Android **Quick Settings Tile** + `superv://` deep links
- **Developer & AI Agent Control Plane**: macOS loopback-only (`127.0.0.1:18891`) JSON HTTP API + zero-dep `superv-cli` + native stdio **MCP Server** (`superv-mcp.py`)

## Planned (v0.7.0+)
- VLESS Reality (X25519 + uTLS) and Hysteria2 / QUIC outbound
- Full GeoIP / GeoSite MMDB rule bundles
- Interactive WidgetKit & iOS 18 Control Center extension target
- Signed & notarized macOS `.dmg` releases
