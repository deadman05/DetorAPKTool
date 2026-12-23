# Detor APK Tool v2.0

All-in-one Android Universal Anti-Split Merger, Ad & Telegram Popup Remover, Binary Manifest Patcher, `FLAG_SECURE` Screenshot Bypass, Custom Keystore Manager, Native `.APKS` Installer & Deep APK Inspector.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v2.0
- **Universal Anti-Split Merger (Direct Install on ANY Phone!):** Merges Split APKs (`base.apk` + `split_config.*.apk` or `.apks`/`.xapk`/`.apkm`) into **ONE single standalone `.APK`** (`AxmlPatcher` + `ArscMerger` + streaming native lib merger). Send it to any phone via Telegram/WhatsApp and install directly with 1 tap!
- **Binary `AndroidManifest.xml` Patcher (`AxmlPatcher`):** Automatically strips `isSplitRequired` / `requiredSplitTypes` / `com.android.vending.splits.required`, disables Ad SDK Activities/Services/Receivers, plus optional `android:allowBackup=true` and `android:debuggable=true` toggles.
- **Screenshot Restriction Bypass (`FLAG_SECURE` Remover):** Surgically clears `Window.FLAG_SECURE` (`0x2000`) in DEX bytecode without shifting branch offsets.
- **Custom Keystore Manager (Top-bar Key Icon):** Import and sign with your own `.p12`, `.jks`, or `.bks` keystore anytime, or switch back to the built-in DetorLab key.
- **Upgraded MT-Style Inspector:** Added live search/filter bar + **DEX Class Explorer** tab (`Manifest`, `Files`, `URLs`, `DEX`).
- **1-Tap Telegram Security Audit Report:** Generates a formatted `<blockquote>` + `<b>` HTML report ready to post on `@DetorLab`.
- **Same Permanent Release Keystore:** Installs cleanly right over v1.1 / v1.2 without uninstalling.
