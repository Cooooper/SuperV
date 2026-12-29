#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

derived_data="${SUPERV_MAC_DD:-/tmp/SuperVMac-dd}"
destination="${SUPERV_MAC_DEST:-platform=macOS}"
signing_args=(-allowProvisioningUpdates)
if [[ "${SUPERV_MAC_NOSIGN:-0}" == 1 ]]; then
    signing_args=(CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO)
elif [[ "${SUPERV_MAC_REGISTER:-0}" == 1 ]]; then
    signing_args+=(-allowProvisioningDeviceRegistration)
fi

xcodebuild -project SuperV.xcodeproj -scheme SuperVMac -destination "$destination" \
    -derivedDataPath "$derived_data" -configuration Debug "${signing_args[@]}" build
printf 'Build product: %s\n' "$derived_data/Build/Products/Debug/SuperVMac.app"
