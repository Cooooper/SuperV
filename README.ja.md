<p align="center">
  <a href="README.md">English</a> |
  <a href="README.zh-CN.md">简体中文</a> |
  <b>日本語</b> |
  <a href="README.fr.md">Français</a>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV — ネイティブ Swift iOS / macOS VPN クライアント" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="macOS CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/Swift-5-F05138.svg" alt="Swift 5">
</p>

<h3 align="center">純粋な Swift &amp; SwiftUI で構築した iOS / macOS ネイティブ VPN クライアント。Pure-Swift Shadowsocks 2022（BLAKE3）・L3 TUN + L7 HTTP デュアルプレーン・Clash / Surge 購読対応、iOS の 50 MB PacketTunnel メモリ制限下でも安定動作。</h3>

---

## 主な特徴

- **Go / Rust の重いコア不要**：読みやすい Swift コードベース + 軽量 C 製 `hev-socks5-tunnel`（`Tun2SocksKit`）構成で、iOS NetworkExtension の 50 MB メモリ上限を余裕をもって維持します。
- **Pure-Swift Shadowsocks 2022 (`SIP023`) + `BLAKE3`**：外部依存なしの `Blake3.swift`、Shadowsocks AEAD (`SIP004`)、HTTP / HTTPS / SOCKS5 に対応。
- **L3 TUN + L7 HTTP の両対応**：システム HTTP プロキシを使わないアプリ（チャット・ゲーム等）も `utun` → `hev` → BSD SOCKS5 経由でそのまま通信可能。
- **Clash YAML / Surge `.conf` マルチ購読**：URL 取得・貼り付け・Keychain バックアップ・リアルタイムトラフィック監視に対応。

<p align="center">
  <img src="assets/architecture.svg" alt="SuperV Architecture" width="95%">
</p>

## ビルドとテスト

```bash
git clone https://github.com/Cooooper/SuperV.git
cd SuperV
xcodegen generate
./scripts/test-mac.sh
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
```

詳細は [docs/macos.md](docs/macos.md)・[docs/tun-socks-ss2022-first-principles.md](docs/tun-socks-ss2022-first-principles.md)・[ROADMAP.md](ROADMAP.md) を参照してください。ライセンス：[Apache-2.0](LICENSE)（プロキシサーバーや購読 URL は一切含まれません）。
