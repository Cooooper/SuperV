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

<h3 align="center">Client VPN natif Swift &amp; SwiftUI pour iOS 17+ et macOS 14+ : Shadowsocks 2022, Trojan et VLESS en Swift pur, moteur de règles avec SNI et Fake-IP DNS, jauge mémoire 50 Mo en direct, Raccourcis Apple, et CLI + serveur MCP intégrés pour développeurs et agents IA.</h3>

---

## Points forts de la v0.4.0

- **Zéro runtime Go / Rust &amp; Jauge 50 Mo en direct** : suivi temps réel de l'empreinte RAM de PacketTunnel pour éviter les arrêts OOM sur iOS.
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
