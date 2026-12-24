#!/bin/zsh
# 설치용 DMG 생성: dist/WiFi-Sentinel-<버전>-arm64.dmg   (앱을 먼저 빌드한다)
set -e
cd "$(dirname "$0")"
VERSION="${1:-1.0.0}"
NAME="WiFi Sentinel"
OUT="dist/WiFi-Sentinel-${VERSION}-arm64.dmg"
STAGE="$(mktemp -d)/${NAME}"

./build_app.sh "$VERSION"
mkdir -p "$STAGE" dist
ditto "/Applications/${NAME}.app" "$STAGE/${NAME}.app"
ln -s /Applications "$STAGE/Applications"
cp "assets/install_guide.txt" "$STAGE/설치 안내.txt"
# 볼륨 아이콘
cp assets/icon.icns "$STAGE/.VolumeIcon.icns"
SetFile -a C "$STAGE" 2>/dev/null || true

rm -f "$OUT"
hdiutil create -volname "$NAME" -srcfolder "$STAGE" -fs HFS+ -format UDZO -imagekey zlib-level=9 -ov "$OUT" >/dev/null
rm -rf "$(dirname "$STAGE")"
echo "완료: $OUT ($(du -h "$OUT" | cut -f1))"
