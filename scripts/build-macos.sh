#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-0.3.5}"
BUILD_NUM="${2:-8}"
OUT_DIR="$ROOT/build"
APP="$OUT_DIR/UniXNU Updater.app"
BIN="$APP/Contents/MacOS/UniXNUUpdater"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "== Compiling UniXNU Updater v$VERSION (arm64) =="
clang \
  -arch arm64 \
  -mmacosx-version-min=15.0 \
  -fobjc-arc -O2 -Wall -Wextra -Werror -Wno-unused-parameter \
  -I"$ROOT/src" \
  "$ROOT/src/UniXNUUpdater.m" \
  "$ROOT/src/ed25519_verify.c" \
  -framework Cocoa \
  -framework Foundation \
  -framework IOKit \
  -framework Security \
  -o "$BIN"

if [ -f "$ROOT/assets/AppIcon.icns" ]; then
  cp "$ROOT/assets/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
  chmod 0644 "$APP/Contents/Resources/AppIcon.icns"
fi
if [ -f "$ROOT/scripts/local-build-engine.py" ]; then
  cp "$ROOT/scripts/local-build-engine.py" "$APP/Contents/Resources/local-build-engine.py"
  chmod 0755 "$APP/Contents/Resources/local-build-engine.py"
fi

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDisplayName</key>
	<string>UniXNU Updater</string>
	<key>CFBundleExecutable</key>
	<string>UniXNUUpdater</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundleIdentifier</key>
	<string>org.unixnu.ota-updater</string>
	<key>CFBundleName</key>
	<string>UniXNU Updater</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>${VERSION}</string>
	<key>CFBundleVersion</key>
	<string>${BUILD_NUM}</string>
	<key>LSMinimumSystemVersion</key>
	<string>15.0</string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
		<key>NSAllowsLocalNetworking</key>
		<true/>
	</dict>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSLocalNetworkUsageDescription</key>
	<string>UniXNU 更新器需要访问局域网以拉取本地推送的启动镜像更新。</string>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$APP"
codesign --verify --strict --verbose=2 "$APP"
echo "== Built: $APP =="
