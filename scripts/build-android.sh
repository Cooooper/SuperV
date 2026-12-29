#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../android"

if [[ -z "${JAVA_HOME:-}" && -d "/Applications/Android Studio.app/Contents/jbr/Contents/Home" ]]; then
    export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
fi
if [[ -z "${ANDROID_HOME:-}" && -d "$HOME/Library/Android/sdk" ]]; then
    export ANDROID_HOME="$HOME/Library/Android/sdk"
fi

./gradlew assembleDebug --no-daemon "$@"
printf 'Build product: %s\n' "$(pwd)/app/build/outputs/apk/debug/app-debug.apk"
