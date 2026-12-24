# Detor APK Tool v4.1 Ultra

Ultra All-in-One Android Native ARM64 `.so` Patcher, Asset JSON/Sprite Editor, 1-Click Game Modder, Universal Anti-Split Merger, MT-Style Signature Killer & Pairip-Proof AdShield Suite.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v4.1 Ultra
- **Pure-Java ELF64 ARM64 `.so` Symbol Scanner & Binary Patcher (`Native .so` Tab):**
  - Parses `PT_LOAD` program headers + `.dynsym` & `.symtab` across `lib/arm64-v8a/*.so` (single & split APKs) to map exact Virtual Addresses -> File Offsets.
  - Auto-lists exported `Java_*` JNI bridges (e.g., `getPlayerInfoAdFreeStatus`, `startPopupOfferHandler`, `isTestingMode`) and unstripped C++ symbols.
  - Verified 1-tap ARM64 presets (`Return True`, `Return False`, `Disable RET`, `NOP`, `Return 999999`, `Return 999999.0f`) + Manual Hex Offset & Custom Hex Bytes queue with automatic 4096-byte page alignment.
- **In-App Asset JSON / Text & Sprite Replacement Editor (15 MB Limit):**
  - Raised asset limit from 2 MB to 15 MB (now handles large configs like `assets/default.json` & `garage_physics.json`).
  - Search & replace inside any APK JSON/XML/Plist/Cfg file OR swap any asset/vehicle texture PNG directly before repacking.
- **Same Permanent Release Keystore:** Installs cleanly right over v1.1–v4.0 without uninstalling.
