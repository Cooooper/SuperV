<p align="center">
  <a href="README.md">English</a> |
  <a href="README.zh-CN.md">简体中文</a> |
  <a href="README.ja.md">日本語</a> |
  <b>Français</b>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV — Client VPN natif Swift pour iOS et macOS" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="macOS CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/Swift-5-F05138.svg" alt="Swift 5">
</p>

<h3 align="center">Client VPN natif Swift &amp; SwiftUI pour iOS et macOS : Shadowsocks 2022 (BLAKE3 en Swift pur), double plan L3 TUN + L7 HTTP, abonnements Clash &amp; Surge, conçu pour rester stable sous la limite stricte de 50 Mo de PacketTunnel sur iOS.</h3>

---

## Points forts

- **Zéro runtime Go ou Rust lourd** : Swift natif lisible + `hev-socks5-tunnel` en C (`Tun2SocksKit`) pour éviter les arrêts mémoire OOM sur iOS.
- **Shadowsocks 2022 (`SIP023`) &amp; `BLAKE3` en Swift pur** : prend également en charge Shadowsocks AEAD (`SIP004`), HTTP, HTTPS et SOCKS5.
- **Double plan L3 TUN + L7 HTTP** : les applications qui ignorent le proxy système passent proprement par `utun` → `hev` → BSD SOCKS5.
- **Abonnements Clash YAML &amp; Surge `.conf`** : import URL/presse-papiers, sauvegarde Keychain, changement de nœud à chaud et suivi du trafic en direct.

<p align="center">
  <img src="assets/architecture.svg" alt="Architecture SuperV" width="95%">
</p>

## Compiler et tester

```bash
git clone https://github.com/Cooooper/SuperV.git
cd SuperV
xcodegen generate
./scripts/test-mac.sh
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
```

Licence [Apache-2.0](LICENSE). SuperV ne fournit aucun serveur ni lien d'abonnement tiers. Voir [docs/macos.md](docs/macos.md) et [ROADMAP.md](ROADMAP.md).
