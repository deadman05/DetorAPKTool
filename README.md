# Detor APK Tool v8.0 Ultra (Pro Lab Studio)

Complete Android **Reverse-Engineering, Zero False-Positive `.so` Dumper, ARM64 `SVC #0` Syscall Scanner, 25+ Anti-Cheat & Packer Detector, C++ NDK Bypass/Hook Generator, Shizuku `/Android/data` & UE4 `.pak`/`.lua` Manager, Safe Offset Patcher, Floating Mod Menu Builder & No-Root RAM Scanner**.

Built by **@iTsDetor** | **@DetorLab**

## What's New in v8.0 Ultra
1. **Shizuku `/Android/data` & `Paks` Manager (`Pro Lab -> Data / Pak`):**
   - Official Shizuku 13.1.5 UserService (`IShizukuShellService.aidl` + `ShizukuShellService`) running in privileged ADB Shell (`UID 2000`) or Root (`UID 0`) — full non-root access to `/sdcard/Android/data/<pkg>/files/`, `Saved/Paks/`, `/Android/obb/`, 1-tap Backup/Restore, Inject `.pak`/`.lua`, and **Silent `pm install`**.
2. **UE4 `.pak` Inspector & Lua Script Escape Decoder (`Ue4PakAnalyzer`):**
   - Inspects UE4 `.pak` archives (`0x5A6F12E1`, v3–v11, AES encryption flag, mount point, embedded `.lua`/`.uasset` paths).
   - Decodes Lua `\049\098...` decimal-escaped strings and inspects encrypted Lua loaders (`XChaCha20-Poly1305`, `MeowLocalPayload`, `Id`/`Sha`/`Size`, online auth loaders, UE4 `UnLua`/`slua` hooks).
3. **25+ Anti-Cheat, Packer & DRM Deep Detector (`GameProtectionAnalyzer`):**
   - Detects Tencent ACE/MTP (`libanogs`/`libtersafe`), Google PairIP, 360 Jiagu, Bangcle/SecNeo, Tencent Legu, Alibaba Mobisec, Baidu, Ijiami, Naga, KiwiSec, LIAPP, AppGuard, nProtect, XIGNCODE3, NetEase, Garena/Turing, HoYoverse, DexProtector, Promon SHIELD, Appdome, Arxan, RootBeer, plus embedded UE4 Lua VM (`UnLua`/`slua`).
4. **ARM64 Raw Linux Syscall (`SVC #0`) Scanner (`ElfArm64Patcher.scanArm64Syscalls`):**
   - Locates every raw `SVC #0` (`0xD4000001`) instruction inside `.so` binaries, resolves `X8` Linux syscall numbers (`openat`, `ptrace`, `kill`, `tgkill`, `readlinkat`, `mprotect`, `process_vm_readv`), and finds the enclosing function start (`FUNC 0x...`).
5. **C++17 NDK Bypass & Dobby Hook Code Generator (`BypassCodeGenerator`):**
   - 1-Tap generates ready-to-compile **`detor_mprotect_bypass.cpp`**, **`detor_dobby_hooks.cpp`**, and **`CMakeLists.txt`** from your queued offsets and saves them straight to `Downloads/DetorAPKTool/CppProjects/`.
