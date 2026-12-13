#!/usr/bin/env bash
# Build iOS PacketTunnel.appex (NEPacketTunnelProvider + Go tsubasa-stealth c-archive)
# Requires macOS with Xcode (iphoneos SDK), e.g. GitHub Actions macos-latest or local Xcode.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Read identifier & version from mygo.json (allow env override)
APP_ID="${IOS_BUNDLE_ID:-$(python3 -c 'import json; d=json.load(open("mygo.json")); print(d.get("ios",{}).get("identifier") or d["identifier"])')}"
APP_VER="${APP_VERSION:-$(python3 -c 'import json; d=json.load(open("mygo.json")); print(d.get("version","1.0.0"))')}"
BUILD_NUM="${IOS_BUILD_NUMBER:-$(python3 -c 'import json; d=json.load(open("mygo.json")); print(d.get("ios",{}).get("buildNumber") or d.get("version","1.0.0"))')}"
MIN_IOS="$(python3 -c 'import json; d=json.load(open("mygo.json")); print(d.get("ios",{}).get("minimumSystemVersion","17.0"))')"
EXT_ID="${APP_ID}.tunnel"

SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG="$(xcrun --sdk iphoneos --find clang)"
SWIFTC="$(xcrun --sdk iphoneos --find swiftc)"
TARGET="arm64-apple-ios${MIN_IOS}"

WORK="$ROOT/build/ext-work"
APPEX="$ROOT/build/PacketTunnel.appex"
rm -rf "$WORK" "$APPEX"
mkdir -p "$WORK" "$APPEX"

echo "=== [1/3] Compiling Go tunnelcore (tsubasa-stealth) as iOS arm64 c-archive ==="
CGO_ENABLED=1 \
GOOS=ios \
GOARCH=arm64 \
CC="$CLANG -target $TARGET -isysroot $SDK_PATH" \
go build -trimpath -buildmode=c-archive \
  -ldflags "-s -w -X github.com/AFK-in-RL/tsubasa/version.Version=${APP_VER}-stealth" \
  -o "$WORK/libtsubasatunnel.a" ./tunnelcore

echo "=== [2/3] Compiling Swift PacketTunnelProvider for $TARGET ==="
"$SWIFTC" -O \
  -parse-as-library \
  -module-name PacketTunnel \
  -application-extension \
  -target "$TARGET" \
  -sdk "$SDK_PATH" \
  -I "$WORK" \
  -import-objc-header "$ROOT/ios/PacketTunnel/PacketTunnel-Bridging-Header.h" \
  "$ROOT/ios/PacketTunnel/PacketTunnelProvider.swift" \
  "$WORK/libtsubasatunnel.a" \
  -framework Foundation \
  -framework NetworkExtension \
  -lresolv \
  -Xlinker -e -Xlinker _NSExtensionMain \
  -o "$APPEX/PacketTunnel"

echo "=== [3/3] Generating App Store compliant Info.plist & PrivacyInfo ($EXT_ID v$APP_VER build $BUILD_NUM) ==="
SDK_VERSION="$(xcrun --sdk iphoneos --show-sdk-version)"
SDK_BUILD="$(xcrun --sdk iphoneos --show-sdk-build-version)"
HOST_OS_BUILD="$(sw_vers -buildVersion)"
XCODE_META="$(xcodebuild -version)"
DT_XCODE="$(python3 -c '
import sys
ver = ""
for line in sys.stdin.read().splitlines():
    if line.startswith("Xcode "):
        ver = line[len("Xcode "):].strip()
parts = ver.split(".")
while len(parts) < 3:
    parts.append("0")
major = int(parts[0]) if parts[0].isdigit() else 0
print(f"{major:02d}{parts[1][:1]}{parts[2][:1]}")
' <<< "$XCODE_META")"
DT_XCODE_BUILD="$(python3 -c '
import sys
for line in sys.stdin.read().splitlines():
    if line.startswith("Build version "):
        print(line[len("Build version "):].strip())
        break
' <<< "$XCODE_META")"

python3 - "$ROOT/ios/PacketTunnel/Info.plist" "$APPEX/Info.plist" <<PY
import os, sys
src, dst = sys.argv[1], sys.argv[2]
txt = open(src, "r", encoding="utf-8").read()
repls = {
    "__EXT_BUNDLE_ID__": "${EXT_ID}",
    "__APP_VERSION__": "${APP_VER}",
    "__BUILD_NUMBER__": "${BUILD_NUM}",
    "__MIN_IOS__": "${MIN_IOS}",
    "__SDK_VERSION__": "${SDK_VERSION}",
    "__SDK_BUILD__": "${SDK_BUILD}",
    "__DT_XCODE__": "${DT_XCODE}",
    "__DT_XCODE_BUILD__": "${DT_XCODE_BUILD}",
    "__HOST_OS_BUILD__": "${HOST_OS_BUILD}",
}
for k, v in repls.items():
    txt = txt.replace(k, v)
open(dst, "w", encoding="utf-8").write(txt)
PY

cp "$ROOT/ios/PacketTunnel/PrivacyInfo.xcprivacy" "$APPEX/PrivacyInfo.xcprivacy"
plutil -lint "$APPEX/Info.plist"
plutil -lint "$APPEX/PrivacyInfo.xcprivacy"

ls -lh "$APPEX"
echo "PACKET_TUNNEL_APPEX_BUILT: $APPEX ($EXT_ID v$APP_VER build $BUILD_NUM)"
