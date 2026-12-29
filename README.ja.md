<p align="center">
  <a href="README.md">English</a> |
  <a href="README.zh-CN.md">简体中文</a> |
  <b>日本語</b> |
  <a href="README.fr.md">Français</a>
</p>

<p align="center">
  <img src="assets/icon.png" alt="SuperV Icon" width="112">
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV v0.6.0 — ネイティブ iOS / macOS / Android VPN クライアント" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="3-Platform CI"></a>
  <a href="https://github.com/Cooooper/SuperV/releases"><img src="https://img.shields.io/github/v/release/Cooooper/SuperV?color=38bdf8" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
</p>

<h3 align="center">iOS 17+ / macOS 14+ / Android 10+ 向けのネイティブ VPN クライアント（Swift &amp; Kotlin）。全プラットフォームで真の L3 <code>hev-socks5-tunnel</code> に対応し、SS2022 / Trojan / VLESS、ルールエンジン + SNI + Fake-IP DNS、洗練されたオンボーディングと地域フィルタ、さらに開発者と AI エージェント向けの CLI + MCP サーバーを搭載。</h3>

---

## v0.6.0 の主な特徴

- **3 プラットフォーム真の L3 フル・トンネル**：iOS 17+ / macOS 14+（Swift / SwiftUI）＋ **Android 10+**（Kotlin / Jetpack Compose + `VpnService` + 公式 4-ABI `hev-socks5-tunnel.aar` v2.21.0）。Go / Rust の重いコア不要。
- **洗練された UX 設計**：クリップボード自動認識によるワンタップ購読インポート、自動レイテンシ計測と最速ノード選択、地域フィルタカプセル＋遅延順ソート、段階的情報開示（50 MB メモリ警告は閾値超過時のみホーム表示）。
- **ネイティブ・マルチプロトコル**：Shadowsocks 2022（`BLAKE3`）・Shadowsocks AEAD・**Trojan (TLS)**・**VLESS v0 (TLS)**・HTTP/HTTPS・SOCKS5。
- **分割ルーティング &amp; CLI / MCP**：Clash YAML / Surge ルール解析、TLS SNI / HTTP Host スニファー、Fake-IP DNS（`198.18.0.0/15`）、App Intents / Siri、Android クイック設定タイル、`scripts/superv-cli` + `scripts/superv-mcp.py`。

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
./scripts/test-android.sh && ./scripts/build-android.sh
```

ライセンス：[Apache-2.0](LICENSE)（プロキシサーバーや購読 URL は一切含まれません）。
