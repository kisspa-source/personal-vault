#!/bin/bash
# 사용법: ./build.sh  →  build/개인보관함.app
set -e; cd "$(dirname "$0")"
OUT="${OUT:-build}"; ID="${BUNDLE_ID:-local.secretvault.app}"; APP="$OUT/개인보관함.app"
rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
W=$(mktemp -d "${TMPDIR:-/tmp}/svbuild.XXXXXX"); mkdir "$W/AppIcon.iconset"
( swiftc make-icon.swift -o "$W/mkicon" && "$W/mkicon" "$W/AppIcon.iconset" && iconutil -c icns "$W/AppIcon.iconset" -o "$APP/Contents/Resources/AppIcon.icns" ) & I=$!
swiftc -swift-version 5 ${FLAGS:--O} -suppress-warnings -target arm64-apple-macosx14.0 -parse-as-library Sources/*.swift -o "$APP/Contents/MacOS/SecretVault"
wait $I; rm -rf "$W"
cat > "$APP/Contents/Info.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$ID</string>
<key>CFBundleName</key><string>개인보관함</string>
<key>CFBundleExecutable</key><string>SecretVault</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleDevelopmentRegion</key><string>ko</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSDocumentsFolderUsageDescription</key><string>지정한 폴더의 파일을 암호화해 숨기려면 필요합니다.</string>
<key>NSDesktopFolderUsageDescription</key><string>지정한 폴더의 파일을 암호화해 숨기려면 필요합니다.</string>
<key>NSDownloadsFolderUsageDescription</key><string>지정한 폴더의 파일을 암호화해 숨기려면 필요합니다.</string>
<key>NSRemovableVolumesUsageDescription</key><string>외장 디스크의 보관함을 열려면 필요합니다.</string>
</dict></plist>
P
# runtime: 다른 프로그램이 앱에 코드를 끼워 넣거나 메모리를 들여다보지 못하게 함
codesign --force --options runtime --sign - "$APP" 2>/dev/null
echo "완료: $APP"
