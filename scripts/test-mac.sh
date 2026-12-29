#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/superv-mac-test.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT

derived_data="${SUPERV_MAC_DD:-/tmp/SuperVMac-dd}"
hev="$derived_data/SourcePackages/artifacts/tun2sockskit/HevSocks5Tunnel/HevSocks5Tunnel.xcframework/macos-arm64_x86_64"
if [[ ! -f "$hev/libhev-socks5-tunnel.a" ]]; then
    xcodebuild -resolvePackageDependencies -project SuperV.xcodeproj -scheme SuperVMac -derivedDataPath "$derived_data"
fi

runner="$work_dir/superv-mac-test"
xcrun swiftc -swift-version 5 -D SUPERV_PROXY_TEST -o "$runner" \
    -I "$hev/Headers" -Xcc -fmodule-map-file=Vendor/Tun2SocksKit/Sources/Tun2SocksKitC/Tun2SocksKitC.modulemap \
    "$hev/libhev-socks5-tunnel.a" \
    Vendor/Tun2SocksKit/Sources/Tun2SocksKit/Tunnel.swift \
    Tests/*.swift Shared/*.swift \
    PacketTunnel/{LocalHTTPProxy,LocalSOCKS5Server,TunnelProbe,UpstreamBridge,PosixTCP,ShadowsocksAEAD,Shadowsocks2022,Blake3,PacketFlowHevBridge,TunnelForwardingConfiguration,SNISniffer,Trojan,VLESS,FakeIPDNS,UDPRelay}.swift

if [[ -n "${SUPERV_MAC_TEAM:-}" ]]; then
    identities="$(security find-identity -v -p codesigning | awk -v team="$SUPERV_MAC_TEAM" '
        /Developer ID Application:/ && index($0, "(" team ")") { print $2 }
    ')"
    if [[ -z "$identities" || "$identities" == *$'\n'* ]]; then
        printf 'Expected one Developer ID Application identity for team %s.\n' "$SUPERV_MAC_TEAM" >&2
        exit 1
    fi
    codesign --force --sign "$identities" --timestamp=none "$runner"
    codesign --verify --strict "$runner"
fi

"$runner"
