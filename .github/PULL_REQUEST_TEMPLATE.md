## Summary
<!-- What does this PR change and why? -->

## Verification
- [ ] `./scripts/test-mac.sh` passes
- [ ] `python3 -E -S -m unittest Tests/test_cli_mcp.py -v` passes
- [ ] `SUPERV_MAC_NOSIGN=1 ./scripts/build-mac.sh` compiles cleanly
- [ ] iOS unsigned build (`SuperV` scheme) compiles cleanly
- [ ] No hardcoded signing teams, personal bundle IDs, or private subscription URLs
