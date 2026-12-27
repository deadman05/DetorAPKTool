# Detor APK Tool v6.1 Ultra (Floating Mod Menu Builder)

Complete Android **1-Tap Floating Mod Menu Builder (Live ARM64 `mprotect` ON/OFF Switches)**, **No-Root In-Game RAM Scanner (`libdetormem.so`)**, **Static `.so` Offset Dumper**, **Safe Offset Patcher**, **Unity `global-metadata.dat` Reader**, **AOB Pattern Scanner**, **APK File Explorer/Code Editor**, and **1-Click Universal Modder**.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v6.1 Ultra
- **1-Tap Floating Mod Menu Builder (`Build Floating Mod Menu APK`):**
  - Converts all queued `.so` offsets (or auto-discovered game offsets) into an in-game draggable **Floating Mod Menu** with custom branding title (`assets/detor_modmenu.json`) while keeping the target `.so` unmodified on disk!
  - Inside the game, tap the draggable **D** bubble to switch between **Mod Menu** (live ON/OFF toggle switches, **All ON**, **All OFF**, and **+ Live Patch**) and **RAM Scanner**.
- **Native ARM64 `mprotect` + `dl_iterate_phdr` Byte-Swap Engine (`libdetormem.so`):**
  - Resolves loaded `.so` library base addresses via `dl_iterate_phdr` (works on Android 5–16/17 even when `extractNativeLibs="false"` maps `.so` directly from `base.apk`).
  - Uses `ElfArm64Patcher.fileOffsetToRuntimeVaddr()` for exact runtime virtual addresses, patches instructions live with `mprotect` + `__builtin___clear_cache`, and restores exact original bytes when toggled OFF.
- **Full RAM Scanner Preserved Side-by-Side:**
  - Exact (`Int32`, `Float`, `Int64`, `Double`), Fuzzy Unknown (`Inc +`, `Dec -`, `Chg`, `Same`), Live Value Edit, Freeze Thread, Loaded `.so` Base List, and Live Hex Dump.
