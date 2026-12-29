# SuperV Android

SuperV Android (`android/`) is a native **Kotlin + Jetpack Compose + `VpnService` + `hev-socks5-tunnel`** client for **Android 10+ (API 29+)** built to match SuperV iOS/macOS in both Apple-grade interaction design and full L3 + L7 protocol/routing capabilities — with **zero Go or Rust runtime bloat**.

## Highlights (v0.6.0)

- **True Full-Tunnel L3 `hev-socks5-tunnel` (v2.21.0, MIT)**:
  - Integrates official `android/app/libs/hev-socks5-tunnel.aar` (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`) directly inside `SuperVVpnService`.
  - Every raw TCP & UDP packet entering the Android TUN interface (`198.18.0.1/16`) flows cleanly through `TUN → hev-socks5-tunnel (native C) → LocalSOCKS5Server (127.0.0.1:18889)` alongside the L7 HTTP proxy (`127.0.0.1:18888`) and `Builder.setHttpProxy`.
  - Every outbound socket is protected via `VpnService.protect()` and SuperV excludes itself (`addDisallowedApplication`), eliminating any routing loop.
- **Apple-Grade Visual & Interaction Design**:
  - Zero-friction cold start: smart clipboard import (auto-detects subscription URL or Clash/Surge YAML), auto latency test, and automatic selection of the fastest reachable node.
  - Crisp `0.75dp` hairline flat layered cards & soft `TonalPill` controls (zero muddy drop shadows or cluttered heavy borders), breathing connected shield emblem, and subtle haptic feedback.
  - Focused 3-tab IA (`代理` / `诊断` / `设置`): live connectivity health is tucked into a quiet inline status pill (tapping opens a diagnostics sheet); the 50 MB memory gauge lives permanently in `诊断` and only surfaces as a warning strip on Home when `>= 38 MB`.
  - Automatic region filter pills (`全部 / 香港 / 日本 / 新加坡 / 美国 / 台湾 / 韩国 / 英国 / 其他`) and automatic latency sorting (lowest reachable ms first).
- **Pure-Kotlin Multi-Protocol Stack**:
  - **Shadowsocks 2022 (`SIP023`)**: `2022-blake3-aes-128-gcm` & `2022-blake3-aes-256-gcm` (with pure-Kotlin `Blake3.kt` and multi-user `iPSK:uPSK` EIH chains)
  - **Shadowsocks AEAD (`SIP004`)**: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`
  - **Trojan**: SHA-224 + TLS SNI
  - **VLESS v0**: UUID + TLS/TCP + incremental response reader
  - **HTTP / HTTPS** & **SOCKS5**
- **Split Routing & System Integration**:
  - Clash YAML `rules:` & Surge `[Rule]` parser (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `FINAL`) + custom per-domain overrides (`Rule / Global / Direct`)
  - Passive **TLS ClientHello SNI & HTTP Host sniffer** + bounded 4,096-entry **Fake-IP DNS (`198.18.0.0/15`)** + interactive **Rule Match Explainer**
  - **Quick Settings Tile** (`SuperVTileService`) & deep links (`superv://connect`, `superv://disconnect`, `superv://toggle`, `superv://mode/<rule|global|direct>`, `superv://node/<name>`).

## Build & Test

Requires **JDK 17+** and **Android SDK Platform 35**.

```bash
# Run unit & loopback integration tests (BLAKE3, SS2022, AEAD, Trojan, VLESS, Rules, SNI, Fake-IP UDP)
./scripts/test-android.sh

# Build Debug APK (packages 4-ABI libhev-socks5-tunnel.so) -> android/app/build/outputs/apk/debug/app-debug.apk
./scripts/build-android.sh

# Install onto a connected device via ADB
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```
