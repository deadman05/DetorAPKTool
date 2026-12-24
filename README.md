# Detor APK Tool v4.3.2 Ultra

All-in-One Android **One-Shot IAP Grant Engine**, Universal Auto-Native ARM64 Hook Engine, Dark Card Hook Picker UI, Custom JSON Hook Packs, In-App ARM64 XREF Scanner & Disassembler, Android 13-17 Side-by-Side Cloner, Asset JSON/Sprite Editor, Anti-Split Merger, SigKill & Pairip-Proof AdShield.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v4.3.2 Ultra
- **One-Shot IAP Grant (`MOD_ONESHOT_CURRENCY` — Zero Popup Loops!):**
  - Clean game IAP currency bridges (like `MainActivity.getIAPCoins()` and `MainActivity.getIAPGems()`) now call `SigKillHook.grantOnceInt/Long/Float/Double(...)`.
  - Grants the configured amount (`9,999,999`) **once** on first launch and persists the claim in `SharedPreferences` + fast in-memory cache so every subsequent poll returns `0` — completely eliminating repeated "Purchase Complete" popup loops!
- **Smart Billing SDK Noise Filter:**
  - Automatically strips `com.android.billingclient`, `gatewayprotocol`, `ProductDetails`, `SkuDetails`, `StaticDeviceInfo`, and analytics junk from the IAP picker so only real game currency hooks appear.
- **1-Click Unlimited Coins + Auto-Native Synergy:**
  - Toggling **Unlimited Coins** auto-selects safe `[1-SHOT]` IAP hooks alongside Auto-Native `.so` hooks (Fuel, Immortal Driver, Free Gems Bypass) in a single build!
