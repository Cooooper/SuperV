<p align="center">
  <a href="README.md">English</a> |
  <a href="README.zh-CN.md">简体中文</a> |
  <a href="README.ja.md">日本語</a> |
  <b>Français</b>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV v0.4.0 — Client VPN natif Swift pour iOS et macOS" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="macOS & iOS CI"></a>
  <a href="https://github.com/Cooooper/SuperV/releases"><img src="https://img.shields.io/github/v/release/Cooooper/SuperV?color=38bdf8" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
</p>

<h3 align="center">Client VPN natif pour iOS 17+, macOS 14+ et Android 8+ (Swift &amp; Kotlin) : Shadowsocks 2022, Trojan et VLESS natifs, moteur de règles avec SNI et Fake-IP DNS, jauge mémoire 50 Mo en direct, Raccourcis Apple &amp; Tuile Android, et CLI + serveur MCP intégrés.</h3>

---

## Points forts de la v0.5.0

- **3 plateformes natives (zéro Go / Rust)** : iOS 17+ / macOS 14+ (Swift/SwiftUI) et **Android 8.0+** (Kotlin/Jetpack Compose + `VpnService` + tuile de réglages rapides), avec jauge mémoire 50 Mo en direct.
- **Protocoles en Swift pur** : Shadowsocks 2022 (`BLAKE3`), Shadowsocks AEAD, **Trojan (TLS)**, **VLESS v0 (TLS)**, HTTP/HTTPS, SOCKS5.
- **Routage intelligent &amp; diagnostic** : règles Clash/Surge (`Rule / Global / Direct`), sniffer TLS SNI / HTTP Host, Fake-IP DNS (`198.18.0.0/15`), relais UDP SOCKS5, testeur de règles et mesure concurrente de latence.
- **Écosystème Apple &amp; CLI / MCP** : App Intents / Siri, synchro iCloud optionnelle, API loopback macOS (`127.0.0.1:18891`), `scripts/superv-cli` et serveur MCP `scripts/superv-mcp.py`.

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
```

Licence [Apache-2.0](LICENSE). SuperV ne fournit aucun serveur ni lien d'abonnement tiers.
