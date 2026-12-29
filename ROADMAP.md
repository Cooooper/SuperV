# SuperV Roadmap

## Shipped
- Native Swift / SwiftUI iOS & macOS app + NetworkExtension PacketTunnel
- Pure-Swift **Shadowsocks 2022** (`2022-blake3-aes-128/256-gcm`, SIP023) with zero-dependency `Blake3.swift`
- Shadowsocks AEAD (SIP004), HTTP, HTTPS, and SOCKS5 outbound
- Dual-plane **L3 TUN** (`utun` → `hev-socks5-tunnel` → BSD `LocalSOCKS5Server`) + **L7 HTTP CONNECT** (`LocalHTTPProxy`)
- Clash YAML & Surge `.conf` multi-subscription management, Keychain backup, hot node switching, live traffic monitor
- Memory-stabilized PacketTunnel staying comfortably under iOS's 50 MB limit

## Next
- Full UDP / QUIC relay and SS2022 UDP packet framing
- Rule-based routing (direct / proxy / reject by domain & GeoIP)
- Additional modern outbound protocols (Trojan / VLESS / Reality)
- macOS menu bar quick-switcher and latency auto-select
