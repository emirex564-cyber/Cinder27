#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/build/security-baseline"
APP="$OUT/Payload/SecurityFrameworkBaseline.app"
IPA="$ROOT/dist/SecurityFrameworkBaseline-unsigned.ipa"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
MIN_IOS="${MIN_IOS:-17.0}"

echo "== clean =="
rm -rf "$OUT"
mkdir -p "$APP" "$ROOT/dist"

echo "== compile arm64 / iOS $MIN_IOS =="
xcrun --sdk iphoneos swiftc \
  -parse-as-library \
  -swift-version 5 \
  -O \
  -target "arm64-apple-ios$MIN_IOS" \
  -sdk "$SDK" \
  -o "$APP/SecurityFrameworkBaseline" \
  "$ROOT/SecurityFrameworkDiagnostics.swift" \
  "$ROOT/SecurityBaselineDemo/App.swift"

echo "== bundle =="
cp "$ROOT/SecurityBaselineDemo/Info.plist" "$APP/Info.plist"
printf 'APPL????' > "$APP/PkgInfo"
chmod 755 "$APP/SecurityFrameworkBaseline"
chmod 644 "$APP/Info.plist"
/usr/bin/plutil -lint "$APP/Info.plist"

echo "== package unsigned IPA =="
rm -f "$IPA"
( cd "$OUT" && zip -qry "$IPA" Payload )
echo "IPA: $IPA"
ls -lh "$IPA"
echo "The IPA is unsigned. Sign it with your own valid Apple development certificate and provisioning profile before installing."
