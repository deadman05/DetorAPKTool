# Detor APK Tool v7.1 Ultra (Pro Lab Studio)

Universal Android **High-Accuracy `.so` Offset Dumper, Safe Offset Patcher, Floating Mod Menu Builder, No-Root RAM Scanner, File Explorer & 1-Click Modder**.

Built by **@iTsDetor** | **@DetorLab**

## What's Fixed & Upgraded in v7.1 Ultra
1. **Zero False-Positive Smart Dumper (`ElfArm64Patcher` + `UnityMetadataParser`):**
   - **CamelCase & Word-Boundary Token Matcher:** Eliminates substring junk like `std::allocator` (`loc`), `SetAudience` (`die`), `StopRoutine` / `llvm-project` (`pro`), `AntsVoiceEngine` (`engine`), and encrypted garbage strings.
   - **Compiler / LLVM / Voice SDK Noise Filter:** Automatically strips C++ STL, libc++abi, zlib, and Voice SDK noise before building XREF lookup tables.
2. **Smart Game-Engine `.so` Auto-Priority:**
   - Automatically selects primary game binaries (`libil2cpp.so`, `libUE4.so`, `libUnreal.so`, `libgame.so`, `libgodot_android.so`, `libminecraftpe.so`, `libapp.so`) and demotes SDK/Voice/Utility libs (`libAntsVoice.so`, `libfirebase*`, etc.) — showing exact `.so` file sizes and `[MAIN]` / `[SDK/UTIL]` tags in the library picker.
3. **Full Large-Binary Coverage (100 MB+ `.so` Support):**
   - Increased XREF string lookup capacity from 400 to **6,000** filtered strings, 6-instruction `ADRP+ADD` lookahead + PC-relative `ADR` decoding, per-string deduplication (max 3 hits per string), and graceful on-demand symbol parsing for huge libraries without OOM.
4. **Enclosing Function Start Detection + UE4 Global Anchors:**
   - Automatically traces ARM64 function prologues (`PACIASP` / `STP X29, X30`) so tapping any dumped XREF lets you load either the **Function Start (`FUNC 0x...`)** or the **Exact XREF Line**.
   - Adds **UE4 Static Global Anchors** (`GWorld`, `FNamePool`, `GUObjectArray`, `LocalPlayers`, `PlayerController`, `BoneArray`, `ComponentToWorld`) when inspecting `libUE4.so` / `libUnreal.so`.
