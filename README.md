# Detor APK Tool v4.2 Ultra

All-in-One Android Native ARM64 XREF Scanner & Disassembler, Unified 1-Click + Native `.so` Modder, Android 13-17 Side-by-Side Cloner, Asset JSON/Sprite Editor, Universal Anti-Split Merger, MT-Style Signature Killer & Pairip-Proof AdShield Suite.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v4.2 Ultra
- **In-App ARM64 String XREF Scanner & Live Disassembler (`Native .so` Tab):**
  - Scan stripped C++ `.so` libraries directly on-phone for `ADRP + ADD` string references (e.g. `fuel,out_of_fuel,driver,coin,crash`).
  - Tap any XREF hit to open a scrollable ARM64 Disassembler window (`FSUB`, `STR`, `B.cond`, `BL`, `CBZ`, `RET`, `NOP`) and tap any instruction to auto-fill its offset.
  - Console prints exact `[OK] 0xOFFSET: [OLD HEX] -> [NEW HEX]` verification logs on every build.
- **Unified 1-Click + Native `.so` + Asset Build Pipeline:**
  - Never lose No-Ads, Coins, or DEX hooks when applying Native `.so` patches — both build buttons seamlessly merge active 1-Click mods, queued Native `.so` patches, and Asset overrides in a single APK.
- **Non-Destructive IAP / Coin Hook Picker:**
  - Keeps the Purchase Loop Filter active by default (zero popup loops), while preserving all filtered `[IAP-COINS]` and `[IAP-TRUE]` hooks under **Pick Filtered IAP / Coin Hooks** for surgical manual selection.
- **Android 13-17 Side-by-Side Cloner Fix:**
  - Auto-renames package-scoped `<permission>` & `<uses-permission>` entries (e.g., `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`) alongside provider `authorities` and relative component names, plus 1-tap `.detormod` quick-clone checkboxes!
