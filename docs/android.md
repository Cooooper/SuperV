# SuperV Android

SuperV Android (`android/`) is a native **Kotlin + Jetpack Compose + `VpnService`** client built to match SuperV iOS/macOS in both visual design and protocol/routing capabilities — with **zero Go or Rust runtime bloat**.

## Highlights

- **Exact iOS Visual Parity**: Uses the same adaptive Light & Dark palette (`SuperVTheme.kt`), elevated 24dp cards, 5-state gradient Connect button, 2-column node grid with flag-to-country-code badges, 30-second live dual-line speed chart, and live 50 MB memory gauge.
- **Pure-Kotlin Multi-Protocol Stack**:
  - **Shadowsocks 2022 (`SIP023`)**: `2022-blake3-aes-128-gcm` & `2022-blake3-aes-256-gcm` (with pure-Kotlin `Blake3.kt` and multi-user `iPSK:uPSK` EIH chains)
  - **Shadowsocks AEAD (`SIP004`)**: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`
  - **Trojan**: SHA-224 + TLS SNI
  - **VLESS v0**: UUID + TLS/TCP + incremental response reader
  - **HTTP / HTTPS** & **SOCKS5**
- **Split Routing & Diagnostics**:
  - Clash YAML `rules:` & Surge `[Rule]` parser (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `FINAL`) + custom per-domain overrides (`Rule / Global / Direct`)
  - Passive **TLS ClientHello SNI & HTTP Host sniffer**
  - Bounded 4,096-entry **Fake-IP DNS (`198.18.0.0/15`)** + RFC 1035 A-record synthesizer (handled both in TUN UDP :53 and SOCKS5 `UDP ASSOCIATE`)
  - Concurrent node TCP latency tester + "Select Fastest Node" + interactive **Rule Match Explainer**
- **Android System Integration**:
  - `SuperVVpnService` binds local HTTP proxy (`127.0.0.1:18888`) & SOCKS5/UDP (`127.0.0.1:18889`), calls `VpnService.protect()` on every outbound socket, excludes itself (`addDisallowedApplication`), and attaches Android 10+ system HTTP proxy via `Builder.setHttpProxy`.
  - **Quick Settings Tile** (`SuperVTileService`) to toggle VPN from the Android notification shade.
  - Deep links: `superv://connect`, `superv://disconnect`, `superv://toggle`, `superv://mode/<rule|global|direct>`, `superv://node/<name>`.

## Build & Test

Requires **JDK 17+** and **Android SDK Platform 35**.

```bash
# Run unit & loopback integration tests (BLAKE3, SS2022, AEAD, Trojan, VLESS, Rules, SNI, Fake-IP UDP)
./scripts/test-android.sh

# Build Debug APK -> android/app/build/outputs/apk/debug/app-debug.apk
./scripts/build-android.sh

# Install onto a connected device via ADB
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```
