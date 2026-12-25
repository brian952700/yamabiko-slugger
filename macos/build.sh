#!/usr/bin/env bash
set -euo pipefail

# Portable macOS Yamabiko.app builder.
# Usage:
#   ./build.sh            -> builds dist/Yamabiko.app and dist/Yamabiko-macOS-v3.3.0-<arch>.dmg
#   ./build.sh --install  -> also installs into /Applications/Yamabiko.app

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$SCRIPT_DIR/dist"
APP_BUNDLE="$OUT_DIR/Yamabiko.app"
VERSION="${YAMABIKO_VERSION:-3.3.0}"
BUILD_NUM="${YAMABIKO_BUILD:-35}"
BUNDLE_ID="${MAC_BUNDLE_ID:-com.theslugger.yamabiko.mac}"
INSTALL_APP=false

for arg in "$@"; do
  case "$arg" in
    --install) INSTALL_APP=true ;;
  esac
done

echo "[1/4] Building Pure Swift Yamabiko + YamabikoDaemon (release)..."
cd "$SCRIPT_DIR"
swift build -c release --product Yamabiko
swift build -c release --product YamabikoDaemon
BIN_DIR="$(swift build -c release --show-bin-path)"

echo "[2/4] Generating macOS AppIcon.icns..."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
swift "$SCRIPT_DIR/Assets/make_icon.swift" "$SCRIPT_DIR/Assets/mark.png" "$TMP/icon_1024.png"
ICONSET="$TMP/AppIcon.iconset"
mkdir -p "$ICONSET"
for sz in 16 32 128 256 512; do
  sips -z $sz $sz "$TMP/icon_1024.png" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  sips -z $sz2 $sz2 "$TMP/icon_1024.png" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$TMP/AppIcon.icns"

echo "[3/4] Assembling $APP_BUNDLE..."
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

install -m 755 "$BIN_DIR/Yamabiko" "$APP_BUNDLE/Contents/MacOS/Yamabiko"
install -m 755 "$BIN_DIR/YamabikoDaemon" "$APP_BUNDLE/Contents/MacOS/YamabikoDaemon"
cp "$TMP/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
cp "$SCRIPT_DIR/Assets/logo.png" "$SCRIPT_DIR/Assets/logo-night.png" "$SCRIPT_DIR/Assets/mark.png" "$APP_BUNDLE/Contents/Resources/"
for doc in LICENSE NOTICE THIRD_PARTY_NOTICES.md; do
  if [ ! -f "$REPO_ROOT/$doc" ]; then
    echo "ERROR: Missing mandatory legal file: $REPO_ROOT/$doc" >&2
    exit 1
  fi
  cp "$REPO_ROOT/$doc" "$APP_BUNDLE/Contents/Resources/$doc"
done

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleDisplayName</key>
    <string>Yamabiko</string>
    <key>CFBundleExecutable</key>
    <string>Yamabiko</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Yamabiko</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUM}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsLocalNetworking</key>
        <true/>
    </dict>
</dict>
</plist>
EOF

echo "[4/4] Codesigning (ad-hoc) & packaging DMG..."
codesign --force --deep --sign - "$APP_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE"

ARCH="$(uname -m)"
DMG_NAME="Yamabiko-macOS-v${VERSION}-${ARCH}.dmg"
DMG_PATH="$OUT_DIR/$DMG_NAME"
DMG_STAGE="$TMP/dmg-stage"
mkdir -p "$DMG_STAGE"
cp -R "$APP_BUNDLE" "$DMG_STAGE/Yamabiko.app"
ln -s /Applications "$DMG_STAGE/Applications"
for doc in LICENSE NOTICE THIRD_PARTY_NOTICES.md; do
  cp "$REPO_ROOT/$doc" "$DMG_STAGE/$doc"
done
rm -f "$DMG_PATH"
hdiutil create \
  -volname "Yamabiko ${VERSION}" \
  -srcfolder "$DMG_STAGE" \
  -ov \
  -format UDZO \
  "$DMG_PATH" >/dev/null

du -sh "$APP_BUNDLE" "$APP_BUNDLE/Contents/MacOS/Yamabiko" "$APP_BUNDLE/Contents/MacOS/YamabikoDaemon" "$DMG_PATH"

if [ "$INSTALL_APP" = "true" ]; then
  echo "Installing to /Applications/Yamabiko.app..."
  rm -rf "/Applications/Yamabiko.app"
  cp -R "$APP_BUNDLE" "/Applications/Yamabiko.app"
  echo "INSTALLED_OK"
fi

echo "BUILD_MACOS_OK"
