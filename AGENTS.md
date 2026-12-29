# SuperV · Engineering & Product Craft Guide

## 1. Architecture Boundaries

SuperV is a native cross-platform VPN client across **iOS 17+**, **macOS 14+**, and **Android 10+**:
- **Zero Go / Zero Rust heavy runtime**: Protocol stack (SS2022 + BLAKE3, AEAD, Trojan, VLESS, HTTP/HTTPS, SOCKS5), split routing (`Rule / Global / Direct`), SNI/HTTP Host sniffer, and bounded Fake-IP DNS are implemented in native Swift (`PacketTunnel/`, `Shared/`) and Kotlin (`android/app/src/main/java/dev/superv/app/core/`).
- **True L3 full-tunnel on all 3 platforms**: Powered by lightweight native C `hev-socks5-tunnel` (XCFramework on Apple, official 4-ABI `android/app/libs/hev-socks5-tunnel.aar` on Android).
- **Strict 50 MB iOS Jetsam discipline**: Keep `PacketTunnel` allocations bounded (fixed-cap LRU Fake-IP, bounded UDP relay, zero unbounded buffers).
- **Source of truth**: Edit `project.yml` (never hand-edit `SuperV.xcodeproj/project.pbxproj`) and regenerate via `xcodegen generate`.

## 2. Product & Visual Craft Standards (All 3 Platforms + Widgets)

Every screen, sheet, widget, and icon MUST uphold native Apple HIG / modern calm craft:
- **Zero-friction cold start**: When no nodes exist, present a focused onboarding hero (smart clipboard import + auto latency test + auto-select fastest node) — never a dead disabled Connect button paired with empty placeholder cards.
- **Restraint & progressive disclosure**: Keep the Home screen (`代理`) calm. Surface live connectivity as a quiet inline status pill (tapping opens a diagnostics sheet); keep the 50 MB memory gauge permanently in `诊断` and only reveal it as a warning strip on Home when `>= 38 MB`.
- **Optical proportion & tactile harmony**:
  - Use flat layered surfaces with crisp hairline borders and soft tonal pills rather than muddy drop shadows or heavy outlines.
  - Controls (including Home Screen & Lock Screen Widgets) must maintain natural human-interface proportions — compact circular orbs, balanced `Capsule` buttons, native segmented pill tracks, and generous outer breathing room. Never stretch interactive buttons into oversized boxy blocks to fill empty space.
- **Visual self-review gate before delivery**: Compilation passing is never sufficient for UI changes. Inspect rendered screenshots (real device or preview) before delivering; when live screenshot capture is unavailable, explicitly audit layout hierarchy, control aspect ratios, spacing, alignment, and state transitions before installing or pushing.

## 3. Mandatory Verification Gates

```bash
# 1. Swift protocol, rule engine, Fake-IP UDP & PacketFlow tests
./scripts/test-mac.sh

# 2. Python stdlib CLI & MCP integration tests
python3 -E -S -m unittest Tests/test_cli_mcp.py -v

# 3. Android unit/loopback tests & 4-ABI APK build
./scripts/test-android.sh && ./scripts/build-android.sh

# 4. Apple unsigned compile checks (macOS + iOS + PacketTunnel + SuperVWidget)
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
xcodebuild -project SuperV.xcodeproj -scheme SuperV -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
```

## 4. Open-Source Sanitization Rules

Never commit private signing Team IDs, personal bundle prefixes, subscription URLs, or credentials to public OSS branches. All public exports run through `python3 out/build_superv_oss.py` with **0 compliance violations** verified before pushing.
