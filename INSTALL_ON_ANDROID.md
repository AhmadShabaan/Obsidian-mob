# Install Obsidian on a USB-connected Android phone (Windows)

1. Open PowerShell in this folder (the one containing `pubspec.yaml`).
2. Confirm connection with `flutter devices` (accept any Android USB debugging prompt).
3. Run `flutter pub get`.
4. Run `flutter run` to install and launch a debug build on the phone.
5. For a standalone installable APK: `flutter build apk --release`, then `flutter install --release` while the phone is connected.
6. APK path: `build\app\outputs\flutter-apk\app-release.apk`.

If more than one device is connected, use `flutter devices` and pass `-d DEVICE_ID` to `flutter run` or `flutter install`.
If `adb devices` shows unauthorized, unlock the phone and tap Allow USB debugging.
If an older build won't install because it was signed with a different certificate, uninstall the older Obsidian first (this deletes its local app data).

This ZIP contains Flutter source, not a compiled APK.
