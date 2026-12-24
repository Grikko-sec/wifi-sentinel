#!/bin/zsh
# macOS .app 빌드 -> /Applications/WiFi Sentinel.app
set -e
cd "$(dirname "$0")"
VERSION="${1:-1.0.0}"
.venv/bin/pyinstaller --noconfirm --clean --windowed --name "WiFi Sentinel" --icon assets/icon.icns \
  --osx-bundle-identifier com.wifisentinel.app \
  --add-data "web:web" --add-data "assets/menubar.png:assets" --add-data "config/settings.example.yaml:config" --add-data ".env.example:." \
  --exclude-module pytest --exclude-module _pytest --exclude-module scapy \
  --collect-submodules uvicorn --collect-submodules webview --hidden-import app.main \
  --hidden-import CoreWLAN --hidden-import CoreLocation --hidden-import UserNotifications --hidden-import PyObjCTools.AppHelper \
  run_desktop.py
APP="dist/WiFi Sentinel.app"; PL="$APP/Contents/Info.plist"
# Finder '정보'에 표시되는 버전 (PyInstaller 기본값은 0.0.0)
for K in CFBundleShortVersionString CFBundleVersion; do
  /usr/libexec/PlistBuddy -c "Delete :$K" "$PL" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c "Add :$K string $VERSION" "$PL"
done
# 위치 권한(SSID 표시용) 안내 문구 — Info.plist 수정 후 임시 서명을 다시 해야 실행된다
for K in NSLocationUsageDescription NSLocationWhenInUseUsageDescription; do
  /usr/libexec/PlistBuddy -c "Delete :$K" "$PL" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c "Add :$K string 현재 연결된 Wi-Fi 이름(SSID)을 표시하기 위해 위치 권한이 필요합니다. 위치 정보는 저장하거나 전송하지 않습니다." "$PL"
done
# 안쪽 부품을 먼저 서명하고, 고정 조건은 본체에만 건다. 빌드가 바뀌어도 같은 앱으로 인식되게 해서 위치 권한을 다시 묻지 않는다
codesign --force --deep --sign - "$APP" 2>/dev/null
codesign --force --sign - -r="designated => identifier \"com.wifisentinel.app\"" "$APP" 2>/dev/null
codesign --verify --deep --strict "$APP"
# Synology 동기화 폴더에 .app 이 남으면 Launchpad/Spotlight 에 아이콘이 2개 생기므로 /Applications 에만 설치
rm -rf "/Applications/WiFi Sentinel.app"
ditto "$APP" "/Applications/WiFi Sentinel.app"
rm -rf "dist/WiFi Sentinel.app" "dist/WiFi Sentinel"
echo "완료: /Applications/WiFi Sentinel.app"
