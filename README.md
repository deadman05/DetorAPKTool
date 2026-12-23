# Detor APK Tool v1.2

All-in-one Android APK Security Scanner, Split APK Ad & Telegram Popup Patcher, Native `.APKS/.XAPK/.APKM` Installer, Manifest/DEX Inspector, and APK Extractor & Signer.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v1.2
- **Built-in Split APK Patching:** Automatically detects installed Split APKs (`base.apk` + `split_config.*.apk`) and `.apks`/`.xapk`/`.apkm` bundles, patches DEX ads/popups, aligns & signs every split with the same key, and exports a clean `.apks` bundle.
- **Native `.APKS / .XAPK / .APKM` Installer (`PackageInstaller` Session API):** Install any patched or downloaded Split APK bundle directly inside Detor APK Tool without MT Manager or SAI (Android 8–15 compatible).
- **1-Tap Uninstall Original Button:** Automatically detects if the original Play Store app is installed so you can uninstall it in 1 tap before installing your patched build (prevents signature conflict errors).
- **OOM-Safe Streaming Repacker:** Streams large `.so` libraries and Unity game assets using a 64KB buffer instead of loading them into RAM.
- **Same Permanent Release Keystore as v1.1:** Updates smoothly right over `v1.1` without uninstalling!
