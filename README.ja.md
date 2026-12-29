<p align="center">
  <a href="README.md">English</a> |
  <a href="README.zh-CN.md">简体中文</a> |
  <b>日本語</b> |
  <a href="README.fr.md">Français</a>
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV v0.4.0 — ネイティブ Swift iOS / macOS VPN クライアント" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="macOS & iOS CI"></a>
  <a href="https://github.com/Cooooper/SuperV/releases"><img src="https://img.shields.io/github/v/release/Cooooper/SuperV?color=38bdf8" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
</p>

<h3 align="center">iOS 17+ / macOS 14+ 向けの純粋な Swift &amp; SwiftUI ネイティブ VPN クライアント。Pure-Swift SS2022 / Trojan / VLESS、ルールエンジン + SNI スニファー + Fake-IP DNS、リアルタイム 50 MB メモリゲージ、Apple ショートカット、さらに開発者と AI エージェント向けの CLI + MCP サーバーを搭載。</h3>

---

## v0.4.0 の主な特徴

- **Go / Rust コア不要 &amp; 50 MB メモリゲージ**：軽量 Swift + `hev-socks5-tunnel` 構成で、PacketTunnel の実メモリ使用量とピーク値をリアルタイム表示。
- **Pure-Swift マルチプロトコル**：Shadowsocks 2022（`BLAKE3`）・Shadowsocks AEAD・**Trojan (TLS)**・**VLESS v0 (TLS)**・HTTP/HTTPS・SOCKS5。
- **分割ルーティング &amp; 診断**：Clash YAML / Surge ルール解析、TLS SNI / HTTP Host スニファー、Fake-IP DNS（`198.18.0.0/15`）、SOCKS5 UDP リレー、ルール判定テスター、全ノード並列レイテンシ計測。
- **Apple エコシステム &amp; CLI / MCP**：App Intents / Siri ショートカット、iCloud 同期、macOS ローカル API（`127.0.0.1:18891`）+ `scripts/superv-cli` + `scripts/superv-mcp.py`（Claude Code / Codex 対応）。

<p align="center">
  <img src="assets/architecture.svg" alt="SuperV Architecture" width="95%">
</p>

## ビルドとテスト

```bash
git clone https://github.com/Cooooper/SuperV.git
cd SuperV
xcodegen generate
./scripts/test-mac.sh
python3 -E -S -m unittest Tests/test_cli_mcp.py -v
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
```

ライセンス：[Apache-2.0](LICENSE)（プロキシサーバーや購読 URL は一切含まれません）。
