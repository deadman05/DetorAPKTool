# Detor APK Tool v6.0 Ultra

Next-Level Android **Static `.so` Offset Dumper, Safe Offset Patcher, Unity `global-metadata.dat` Reader, AOB Pattern Scanner, No-Root In-Game Floating Memory Scanner (`libdetormem.so`), Direct Game Launcher & Full APK Modding Suite**.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v6.0 Ultra
1. **Categorized `.so` Offset Dumper (Direct APK Select):**
   - Scans ELF64 ARM64 `.so` symbols and string XREFs directly from APK/splits and sorts offsets into 5 game categories: **Player & Location**, **Gun & Combat**, **Health & Survival**, **Car & Vehicle**, and **Skins & Economy**, with 1-tap Disasm & `.txt` Dump Export.
2. **Safe Offset Patcher (Zero Extra Changes):**
   - **Pre-Patch Verification Report:** Validates ELF64 magic, bounds, 4-byte ARM64 alignment, and prints full **BEFORE vs AFTER ARM64 Disassembly** for every offset before patching.
   - **Safe Patch Offsets Only:** Patches ONLY your `.so` offsets (leaving DEX, Manifest & Assets untouched), preserves 4096-byte alignment, re-signs cleanly, or exports the patched standalone `.so` directly.
3. **Built-In Unity `global-metadata.dat` Reader & AOB Hex Pattern Scanner:**
   - Parses Unity IL2CPP `global-metadata.dat` directly inside the app (no PC needed) to search class/method identifiers and jump straight to ARM64 XREF scans.
   - Scans ARM64 `.so` libraries with `??` wildcard hex byte patterns (AOB) to find updated offsets instantly.
4. **No-Root In-Game Floating Memory Scanner (`libdetormem.so` + `DetorMemOverlay`):**
   - 1-Tap injects our native C++ ARM64 scanner (`libdetormem.so`) + draggable dark-mode overlay directly into any target game APK (zero Root and zero `SYSTEM_ALERT_WINDOW` required!).
   - Live Exact Search (`Int32`, `Float`, `Int64`, `Double`), Fuzzy Unknown Search (`Inc +`, `Dec -`, `Changed`, `Same`), Live Value Edit, Value Freeze, Live Hex Dump, and automatic `lib*.so + 0xOFFSET` calculation!
5. **External Floating Window + Direct Game Launcher (`FloatingToolService`):**
   - Launch installed games directly from Detor APK Tool with a floating overlay bubble featuring Root `/proc/<pid>/maps` `.so` base scanner, Live Offset Calculator, and ARM64 Quick Hex Generator.
