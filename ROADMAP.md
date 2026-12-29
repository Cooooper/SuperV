# SuperV Roadmap

## Shipped (v0.1.0 – v0.4.0)
- **iOS 17+ & macOS 14+** native Swift / SwiftUI app + NetworkExtension PacketTunnel
- **Pure-Swift Protocols**: Shadowsocks 2022 (`2022-blake3-aes-128/256-gcm` + `Blake3.swift`), Shadowsocks AEAD, **Trojan (TLS + SHA-224)**, **VLESS v0 (TLS)**, HTTP/HTTPS, SOCKS5
- **Split Routing & Sniffing**: Clash YAML `rules:` & Surge `[Rule]` parser (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `FINAL`), custom per-domain overrides, `Rule / Global / Direct` modes, and passive **TLS ClientHello SNI & HTTP Host sniffer**
- **Fake-IP DNS & UDP Relay**: Bounded 4,096-entry LRU Fake-IP pool (`198.18.0.0/15`), RFC 1035 DNS A-record synthesizer, and bounded SOCKS5 `UDP ASSOCIATE` relay
- **Anti-Jetsam Observability**: Live **PacketTunnel 50 MB Memory Gauge** (`current / peak / active streams`), interactive **Rule Match Explainer**, and 1-click traffic rule overrides
- **Speed & Ergonomics**: Concurrent TCP node latency tester + "Select Fastest Node" + upgraded macOS `MenuBarExtra`
- **Apple Ecosystem**: **App Intents / Siri Shortcuts**, optional **iCloud Key-Value Sync**, and shared App Group **Widget Snapshot**
- **Developer & AI Agent Control Plane**: Loopback-only (`127.0.0.1:18891`) JSON HTTP API + zero-dep `superv-cli` + native stdio **MCP Server** (`superv-mcp.py`)

## Planned (v0.5.0+)
- VLESS Reality (X25519 + uTLS) and Hysteria2 / QUIC outbound
- Full GeoIP / GeoSite MMDB rule bundles
- Interactive WidgetKit & iOS 18 Control Center extension target
- Signed & notarized macOS `.dmg` releases
