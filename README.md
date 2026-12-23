# Detor APK Tool v1.0

All-in-one Android APK Security Scanner, On-Device Ad & Telegram Popup Remover, Manifest/DEX Inspector, and APK Extractor & Signer.

Built by **@iTsDetor** | **@DetorLab**

## Features
- **APK Security & Malware Scanner:** 0-100 Safety Score, SHA-256/MD5 hashes, optional live VirusTotal v3 check, high-risk permission detector, hardcoded Telegram Bot API / Discord webhook spyware scanner, signing certificate verifier.
- **On-Device Ad & Telegram Popup Remover (`dexlib2`):**
  - Type-safe DEX method stubbing for 17+ Ad SDKs (AdMob, Unity Ads, AppLovin, Meta Audience Network, IronSource, StartApp, Pangle, Vungle, Chartboost, InMobi, Mintegral, Tapjoy, Yandex, AdColony, Huawei Ads).
  - Detects and stubs injected Telegram channel join popups (`t.me/`, `telegram.me/`, `tg://`).
  - Neutralizes 30+ Ad & Tracker hostnames in DEX string pools (`127.0.0.1`).
  - Automatic 4-byte (`resources.arsc`) & 4096-byte (`.so`) ZipAlign + APK Signature v1/v2/v3 via `apksig`.
- **MT Manager Style Inspector:** Decoded `AndroidManifest.xml` viewer, APK file & size analyzer, extracted URLs/endpoints, and 1-tap APK re-signer.
- **Installed Apps Manager:** Scan, Patch Ads, or Extract clean `.apk` backups directly to `Downloads/DetorAPKTool/`.

## Build APK via GitHub Actions
1. Unzip this repository and push all files to a GitHub repo (`main` or `master` branch).
2. Open the **Actions** tab on GitHub — `Build Detor APK Tool` compiles Debug & Release APKs automatically.
3. Download **`DetorAPKTool-v1.0-APKs`** from the Artifacts section.
