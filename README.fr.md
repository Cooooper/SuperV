<p align="center">
  <a href="README.md">English</a> |
  <a href="README.zh-CN.md">简体中文</a> |
  <a href="README.ja.md">日本語</a> |
  <b>Français</b>
</p>

<p align="center">
  <img src="assets/icon.png" alt="SuperV Icon" width="112">
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV v0.6.0 — Client VPN natif pour iOS, macOS et Android" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="CI 3 plateformes"></a>
  <a href="https://github.com/Cooooper/SuperV/releases"><img src="https://img.shields.io/github/v/release/Cooooper/SuperV?color=38bdf8" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
</p>

<h3 align="center">Client VPN natif pour iOS 17+, macOS 14+ et Android 10+ (Swift &amp; Kotlin) : vrai tunnel L3 <code>hev-socks5-tunnel</code> sur les 3 plateformes, Shadowsocks 2022 / Trojan / VLESS natifs, UX épurée avec import presse-papiers et tri par latence, Raccourcis Apple &amp; Tuile Android, et CLI + serveur MCP intégrés.</h3>

---

## Points forts de la v0.6.0

- **Vrai tunnel L3 sur 3 plateformes (zéro Go / Rust)** : iOS 17+ / macOS 14+ (Swift/SwiftUI) et **Android 10+** (Kotlin/Jetpack Compose + `VpnService` + `hev-socks5-tunnel.aar` v2.21.0 officiel 4 ABI).
- **Expérience soignée** : démarrage sans friction (détection du presse-papiers, test de latence et sélection auto du nœud le plus rapide), filtres par région + tri par latence, divulgation progressive de la jauge mémoire 50 Mo et retours haptiques.
- **Protocoles natifs &amp; routage** : Shadowsocks 2022 (`BLAKE3`), AEAD, **Trojan (TLS)**, **VLESS v0 (TLS)**, règles Clash/Surge, sniffer TLS SNI / HTTP Host, Fake-IP DNS (`198.18.0.0/15`) et relais UDP SOCKS5.
- **Écosystème &amp; CLI / MCP** : App Intents / Siri, synchro iCloud, tuile Android, API loopback macOS (`127.0.0.1:18891`), `scripts/superv-cli` et serveur MCP `scripts/superv-mcp.py`.

<p align="center">
  <img src="assets/architecture.svg" alt="Architecture SuperV" width="95%">
</p>

## Compiler et tester

```bash
git clone https://github.com/Cooooper/SuperV.git
cd SuperV
xcodegen generate
./scripts/test-mac.sh
python3 -E -S -m unittest Tests/test_cli_mcp.py -v
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
./scripts/test-android.sh && ./scripts/build-android.sh
```

Licence [Apache-2.0](LICENSE). SuperV ne fournit aucun serveur ni lien d'abonnement tiers.
