<p align="center">
  <a href="README.md">English</a> |
  <b>简体中文</b> |
  <a href="README.ja.md">日本語</a> |
  <a href="README.fr.md">Français</a>
</p>

<p align="center">
  <img src="assets/icon.png" alt="SuperV Icon" width="112">
</p>

<p align="center">
  <img src="assets/banner.svg" alt="SuperV v0.6.0 — 原生 iOS / macOS / Android VPN 客户端" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml"><img src="https://github.com/Cooooper/SuperV/actions/workflows/ci.yml/badge.svg" alt="三端 CI"></a>
  <a href="https://github.com/Cooooper/SuperV/releases"><img src="https://img.shields.io/github/v/release/Cooooper/SuperV?color=38bdf8" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/Platforms-iOS_17%2B_%7C_macOS_14%2B_%7C_Android_10%2B-2ea44f.svg" alt="Platforms">
</p>

<h3 align="center">干净顺手的原生 <b>iOS 17+ / macOS 14+ / Android 10+</b> 三端 VPN 客户端：三端全部接入真 L3 <code>hev-socks5-tunnel</code> 全量隧道、纯 Swift 与纯 Kotlin 实现 SS2022 / Trojan / VLESS、零摩擦冷启动与地区筛选排序、Apple 快捷指令与 Android 快捷磁贴，以及给开发者和 AI Agent 用的 CLI + MCP Server。</h3>

<p align="center">
  <a href="#为什么写-superv"><b>为什么做它</b></a> ·
  <a href="#v060-核心能力"><b>功能清单</b></a> ·
  <a href="#流量怎么走"><b>架构图</b></a> ·
  <a href="#开发者-cli-与-mcp-server"><b>CLI 与 MCP</b></a> ·
  <a href="#编译与运行"><b>编译运行</b></a> ·
  <a href="docs/android.md"><b>Android 说明</b></a> ·
  <a href="docs/tun-socks-ss2022-first-principles.md"><b>排障复盘长文</b></a>
</p>

---

## 为什么写 SuperV？

市面上很多开源代理客户端，一方面底层塞着庞大的 Go / Rust 内核，在 **iOS** 50 MB 内存红线面前动不动被系统杀后台；另一方面界面像塞满调试参数的工具面板，新手一打开全是灰按钮和看不懂的监控卡片。

**SuperV 三端全部坚持极简、克制、纯原生实现**：
- **三端真 L3 全量隧道 + 零 Go/Rust 膨胀**：iOS 17+ / macOS 14+ 用纯 **Swift + SwiftUI**，Android 10+ 用纯 **Kotlin + Jetpack Compose + `VpnService`**，三端统一底层接入极轻量的 C 版 **`hev-socks5-tunnel`**（Android 内置四架构官方 AAR），原生 TCP/UDP App 全部无缝走隧道。
- **v0.6.0 苹果级交互与视觉打磨**：零节点首次打开直接引导「导入订阅」（自动识别剪贴板订阅链接或 Clash/Surge YAML，导入后自动并发测速并选出最快节点）；首页移除常驻的连通测试和内存噪音，连接后仅展示安静的一行状态条；节点列表支持自动地区筛选胶囊和按延迟从低到高排序。
- **规则命中测试器 + 实时 50 MB 内存监控**：诊断页常驻 30 秒速率曲线、扩展内存水位条和交互式 **Rule Explainer**（输入任意域名或点开请求即可看命中的具体规则并一键覆写）；首页只在内存逼近 38 MB 时才会温和提示。
- **给开发者与 AI Coding Agent 做的控制面**：macOS 端内置仅监听本机回环（`127.0.0.1:18891`）的控制 API，配套零依赖的 `superv-cli` 和原生 stdio **MCP Server（`superv-mcp.py`）**，终端和 Claude Code / Codex 都能直接查状态、排障域名、切节点和导出代理环境变量。

---

## v0.6.0 核心能力

| 模块 | 具体能力 |
|---|---|
| **三端真 L3 隧道** | **iOS 17+ / macOS 14+**（Swift + SwiftUI + `NEPacketTunnelProvider` + `hev-socks5-tunnel`）· **Android 10+**（Kotlin + Jetpack Compose + `VpnService` + 四架构官方 `hev-socks5-tunnel.aar` v2.21.0） |
| **克制顺手的交互** | 智能剪贴板冷启动导入 + 自动测速选最快、首页安静状态条 + 连通性诊断抽屉、自动地区胶囊筛选 + 按延迟排序、细描边无脏阴影层次卡片与微触觉反馈 |
| **纯原生协议栈** | **Shadowsocks 2022**（`2022-blake3-aes-128/256-gcm` + 零依赖 `BLAKE3`）、**Shadowsocks AEAD**、**Trojan（TLS + SHA-224）**、**VLESS v0（TLS）**、**HTTP / HTTPS**、**SOCKS5** |
| **规则分流引擎** | 自动解析 Clash YAML `rules:` 与 Surge `[Rule]`（`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`FINAL`），支持自定义高优先级覆写规则及「规则 / 全局 / 直连」三模式热切换 |
| **L3 嗅探与 Fake-IP** | 被动 **TLS ClientHello SNI & HTTP Host 嗅探**、有界 4,096 条 LRU **Fake-IP DNS（`198.18.0.0/15`）**、有界 **SOCKS5 UDP ASSOCIATE** 转发 |
| **系统生态原生** | iOS/macOS **App Intents / Siri 快捷指令**、原生 **iOS 17+ 桌面与锁屏小组件（`SuperVWidget`）**、可选 **iCloud 同步**、macOS 菜单栏控制；Android **下拉快捷磁贴**与 `superv://` 深度链接 |
| **开发者 CLI + MCP** | 本机回环 API（`127.0.0.1:18891`）+ Python 标准库 `scripts/superv-cli` + `scripts/superv-mcp.py` |

---

## 流量怎么走

<p align="center">
  <img src="assets/architecture.svg" alt="SuperV v0.6.0 三端双平面与控制面架构" width="95%">
</p>

- 三端均同时提供 **L7 本地 HTTP 代理（`127.0.0.1:18888`）** 和 **L3 完整 TUN 通道（`TUN` → `hev-socks5-tunnel` → `127.0.0.1:18889` SOCKS5 / UDP）**，不认系统代理的 App（如原生 TCP/UDP 客户端、终端、游戏）也能直接走隧道。
- 出站流量自动做防环保护（Apple 端 `/32` 路由排除；Android 端 `VpnService.protect()` + 自身排除），绝不会回流死循环。
- 附带完整的[第一性原理排障复盘](docs/tun-socks-ss2022-first-principles.md)，把 `utun` 防环、SS2022 首包缓冲、BSD socket 绑定和内存优化踩过的坑全写清楚了。

---

## 开发者 CLI 与 MCP Server

macOS 版打开后默认在 `127.0.0.1:18891` 启动本机控制服务（可在设置里随时开关，绝不对外网暴露）：

```bash
# 查看隧道状态、当前节点和 50 MB 内存占用
./scripts/superv-cli status

# 排查某个域名为什么走了直连/代理/拒绝
./scripts/superv-cli explain api.openai.com

# 终端一键切模式、切节点
./scripts/superv-cli mode rule
./scripts/superv-cli switch "Tokyo"

# 一键给当前终端配置代理环境变量
eval "$(./scripts/superv-cli env)"
```

接入 Claude Code / Codex / OpenCode（零 pip 依赖）：
```json
{
  "mcpServers": {
    "superv": {
      "command": "python3",
      "args": ["-E", "-S", "/path/to/SuperV/scripts/superv-mcp.py"]
    }
  }
}
```

---

## 编译与运行

Apple 端需要 **Xcode** 与 `xcodegen`（`brew install xcodegen`）；Android 端需要 **JDK 17+** 与 **Android SDK 35**。

```bash
git clone https://github.com/Cooooper/SuperV.git
cd SuperV

# 1. 生成 Xcode 工程
xcodegen generate

# 2. 跑完整 Swift 集成测试（SS2022 / Trojan / VLESS / 规则引擎 / SNI / Fake-IP UDP / HEV PacketFlow）
./scripts/test-mac.sh

# 3. 跑 CLI 与 MCP Server 测试
python3 -E -S -m unittest Tests/test_cli_mcp.py -v

# 4. 验证 macOS 14+ 与 iOS 17+ 编译（无需签名）
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
xcodebuild -project SuperV.xcodeproj -scheme SuperV -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build

# 5. 跑 Android 单元测试并打 Debug APK（内置四架构 hev-socks5-tunnel.aar）
./scripts/test-android.sh
./scripts/build-android.sh
```

想装到自己手机或签名运行 Mac 版：把 `project.yml` 里的 `DEVELOPMENT_TEAM`、Bundle ID 前缀（`dev.superv.app`）和 App Group（`group.dev.superv.app`）改成自己的开发者账号配置，重跑 `xcodegen generate` 后用 Xcode 编译即可（签名细节见 [docs/macos.md](docs/macos.md)）。

---

## 许可与免责声明

本项目基于 [Apache-2.0](LICENSE) 开源，**不内置也不提供任何代理节点或第三方订阅地址**，仅供学习与个人合规自用，请遵守当地法律法规。
