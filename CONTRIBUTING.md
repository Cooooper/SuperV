# Contributing to SuperV

Thank you for helping make **SuperV** faster, leaner, and more developer-friendly on iOS and macOS!

## Development Setup

```bash
git clone https://github.com/Cooooper/SuperV.git
cd SuperV
xcodegen generate

# Run Swift protocol, rule engine, Fake-IP UDP, and HEV PacketFlow tests
./scripts/test-mac.sh

# Run Python stdlib CLI & MCP integration tests
python3 -E -S -m unittest Tests/test_cli_mcp.py -v

# Verify unsigned macOS & iOS builds
SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh
xcodebuild -project SuperV.xcodeproj -scheme SuperV -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
```

## Guidelines
- Keep the PacketTunnel extension lightweight and memory-safe (respect iOS's strict 50 MB Jetsam limit).
- Never commit Apple Developer Team IDs, signing certificates, provisioning profiles, or third-party proxy subscription URLs.
- Update `project.yml` rather than editing `SuperV.xcodeproj/project.pbxproj` by hand, then run `xcodegen generate`.
