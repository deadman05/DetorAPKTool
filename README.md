# Detor APK Tool v2.1

All-in-one Android MT-Style Signature Killer (PMS Hook), Universal Anti-Split Merger, Ad & Telegram Popup Remover, Binary Manifest Patcher, `FLAG_SECURE` Bypass, Custom Keystore Manager & Deep APK Inspector.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v2.1
- **MT Manager-Style Signature Killer (PMS Hook):**
  - Automatically extracts the target APK's original X.509 signing certificate before patching.
  - Injects a customized `SigKillApp` proxy DEX (`classesN.dex`) chained to the app's original `Application` class (automatically un-finaling the original class if needed) and updates binary `AndroidManifest.xml` (`<application android:name>`).
  - Hooks `ActivityThread.sPackageManager` & `ApplicationPackageManager.mPM` via dynamic `IPackageManager` Proxy to spoof `PackageInfo.signatures`, API 28+ `SigningInfo`, `getPackageInfoVersioned` (Android 13–15), `checkSignatures` -> `SIGNATURE_MATCH`, and `getInstallerPackageName` -> `com.android.vending` (Play Store).
- **Pairip & Commercial Packer Detector:** Scanner & Patcher detect Google Play Integrity (`com.pairip` / `libpairipcore.so`) and commercial shells (`SecNeo`, `Qihoo`, `Tencent`, `Bangcle`).
- **Same Permanent Release Keystore:** Installs cleanly right over v1.1 / v1.2 / v2.0 without uninstalling.
