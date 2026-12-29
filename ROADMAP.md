# SuperV Roadmap

## Shipped (v0.1.0 – v0.5.0)
- **Three-Platform Native**: **iOS 17+ & macOS 14+** (Swift + SwiftUI + `NEPacketTunnelProvider`) AND **Android 8.0+** (Kotlin + Jetpack Compose + `VpnService` + Quick Settings Tile) — identical UX, zero Go/Rust bloat
- **Pure-Native Protocols**: Shadowsocks 2022 (`2022-blake3-aes-128/256-gcm` + zero-dep `Blake3`), Shadowsocks AEAD, **Trojan (TLS + SHA-224)**, **VLESS v0 (TLS)**, HTTP/HTTPS, SOCKS5
- **Split Routing & Sniffing**: Clash YAML `rules:` & Surge `[Rule]` parser (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `FINAL`), custom per-domain overrides, `Rule / Global / Direct` modes, and passive **TLS ClientHello SNI & HTTP Host sniffer**
- **Fake-IP DNS & UDP Relay**: Bounded 4,096-entry LRU Fake-IP pool (`198.18.0.0/15`), RFC 1035 DNS A-record synthesizer, and bounded SOCKS5 `UDP ASSOCIATE` relay
- **Anti-Jetsam Observability**: Live **50 MB Memory Gauge** (`current / peak / active streams`), interactive **Rule Match Explainer**, and 1-click traffic rule overrides
- **Speed & Ergonomics**: Concurrent TCP node latency tester + "Select Fastest Node" + upgraded macOS `MenuBarExtra`
- **OS Ecosystem Integration**: iOS/macOS **App Intents / Siri Shortcuts**, optional **iCloud Key-Value Sync**, App Group **Widget Snapshot**, and Android **Quick Settings Tile** + `superv://` deep links
- **Developer & AI Agent Control Plane**: macOS loopback-only (`127.0.0.1:18891`) JSON HTTP API + zero-dep `superv-cli` + native stdio **MCP Server** (`superv-mcp.py`)

## Planned (v0.6.0+)
- VLESS Reality (X25519 + uTLS) and Hysteria2 / QUIC outbound
- Full GeoIP / GeoSite MMDB rule bundles
- Interactive WidgetKit & iOS 18 Control Center extension target
- Signed & notarized macOS `.dmg` releases
