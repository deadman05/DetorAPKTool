# Detor APK Tool v8.2 Ultra (Dual-Mode Live Runtime Dumper + 7-Tab Pro Lab)

Complete Android **Dual-Mode Live Runtime Dumper (VMOS/Root Zero-Repack + Non-Root In-Game), Standalone `.so` Dumper & Strings Explorer, Safe Offset Patcher, Themed Floating Mod Menu Builder, Shizuku `/Android/data` Manager, UE4 `Pak Lab`, and `Lua Lab`**.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v8.2 Ultra
1. **VMOS / Root Live Runtime Dumper (`detor_rootdump_arm64` + `RootLiveDumperEngine`):**
   - Zero-repack external ARM64 C++ binary compiled via NDK (`process_vm_readv` + `/proc/<pid>/mem` fallback).
   - **Live `.so` Memory Dump + ELF64 Header Fix:** Dumps decrypted `libUE4.so`, `libanogs.so`, `libil2cpp.so`, or `libpairipcore.so` from a running game inside VMOS (64-bit Root ON) or rooted device straight to `Downloads/DetorAPKTool/LiveDumps/`.
   - **Live Unity `global-metadata.dat` RAM Dump:** Scans process RAM for decrypted `0xFAB11BAF` metadata header.
   - **External Root RAM Scan & Write + Upgraded Floating Bubble (`FloatingToolService`):** Includes 1-tap `Dump .so` and `Dump Meta` right inside the floating overlay while the game runs!
2. **Pure Non-Root In-Game Decrypted `.so` & Unity Metadata Dumper (`libdetormem.so` + `DetorMemOverlay`):**
   - Adds **`Dump .so`** and **`Dump Meta`** buttons inside the injected non-root floating overlay for offline/Unity games — dumps decrypted `.so` (with ELF64 header fix) and `global-metadata.dat` directly from `/proc/self/maps` via crash-proof pipe reads.
3. **Standalone Dumped `.so` Support & Fast Strings Explorer (`Pro Lab -> Dumper`):**
   - **`Open Dumped .so`:** Load any standalone `.so` dumped from VMOS or Non-Root RAM directly into Pro Lab without needing an APK — full Categorized Offsets, ELF Symbols, String XREF, AOB Pattern, `SVC #0` Syscalls, Disasm, and C++ Bypass Gen work natively!
   - **`Strings Search`:** Fast in-app ASCII string explorer for any `.so` with 1-tap **Find ARM64 XREF** and Copy.
