# SuperV for macOS

在同一个 Xcode 工程中打开 `SuperVMac`。最低系统版本是 macOS 15。窗口侧栏包含代理和流量，分别可用 ⌘1、⌘2 切换。⌘, 打开设置。在「订阅」中粘贴或从文件导入 Clash YAML、Surge 配置，也可以填写有效的订阅链接。

| Target | Bundle ID |
| --- | --- |
| SuperVMac | `dev.superv.app.mac` |
| PacketTunnelMac | `dev.superv.app.mac.PacketTunnel` |

## 签名和构建

对两个 Mac App ID 启用 **Network Extensions → Packet Tunnel**。Mac App 和扩展加入 `group.dev.superv.app`。Xcode 使用 `REGISTER_APP_GROUPS` 把授权纳入两份 Mac 描述文件。用 Apple Development 签名在 Xcode 运行时，两份 Mac Development 描述文件必须覆盖本机。当前团队默认为 `<YOUR_TEAM_ID>`。

```sh
./scripts/build-mac.sh
# 首次将当前 Mac 登记到团队设备列表
SUPERV_MAC_REGISTER=1 ./scripts/build-mac.sh
```

脚本输出构建产物路径。用 Finder 打开 App，选中节点并点击「连接」，在系统提示中允许添加 VPN。该 target 使用 macOS App Extension，可在签名和描述文件有效时通过 Xcode 验证。Mac App Store 之外的 Developer ID 分发需要改用 System Extension。参见 [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)。

## 测试

```sh
./scripts/test-mac.sh
```

测试 runner 用本机 Developer ID Application 身份签名并验签后执行。测试覆盖 Clash／Surge 的 SS2022 导入、通过实际回环 SOCKS 和 HTTP 监听器转发双向字节，上游拒绝 CONNECT 后关闭客户端，以及用合成 IPv4 包走完整的 PacketFlow → hev → SOCKS 路径并校验双向字节计数。测试使用本机回环上游，不改系统 VPN 和代理设置。可用 `SUPERV_MAC_TEST_NODE` 指向本地 `ProxyNode` JSON 来加测四项真实服务连通性，内含节点密码的 JSON 应保存在仓库之外。

完成签名构建后，在 Mac 上做系统 VPN 验收。

1. 导入订阅，选节点，连接并确认系统中的 SuperV VPN 显示已连接。
2. 点击「测试连通」，核对 Google、Baidu、GitHub、WeChat。另用 Safari 和目标 App 验证实际访问。
3. 打开「流量」，确认请求数、累计流量和图表随实际访问变化，并点击记录查看详情。
4. 切换节点，确认重连后确实走新节点。断开后确认本机网络恢复。

隧道目前接管 IPv4 TCP，DNS 使用 HTTPS。完整 UDP 转发和 IPv6 默认路由尚未实现。
