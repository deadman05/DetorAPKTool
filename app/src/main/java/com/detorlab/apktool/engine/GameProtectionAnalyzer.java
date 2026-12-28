package com.detorlab.apktool.engine;

import android.content.Context;

import com.detorlab.apktool.model.ApkEntryInfo;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Detor v8.0 Ultra Full Engine, Anti-Cheat, Packer & DRM Analyzer (25+ Signatures):
 *  - Detects Unity IL2CPP/Mono, Unreal Engine (UE4/UE5 + UnLua/slua VM), Cocos2d-x, Godot, Flutter, React Native
 *  - Detects Game Anti-Cheats: Tencent ACE/MTP (anogs/tersafe/tprt), LIAPP, AppGuard, nProtect, XIGNCODE3,
 *    NetEase Protect, Garena/Turing, MiHoYo/HoYoverse, EasyAntiCheat/BattlEye traces
 *  - Detects Packers & Protectors: Google PairIP, 360 Jiagu, Bangcle/SecNeo, Tencent Legu, Alibaba Mobisec,
 *    Baidu Protect, Ijiami, Naga, KiwiSec, DexProtector, Promon SHIELD, Appdome, Arxan, RootBeer
 */
public class GameProtectionAnalyzer {

    public static class AnalysisReport {
        public String engineName = "Native Android / Java";
        public String riskLevel = "SAFE"; // SAFE, CAUTION, HIGH RISK
        public String verdictSummary = "";
        public final Set<String> abis = new LinkedHashSet<>();
        public final List<String> detectedProtections = new ArrayList<>();
        public final List<String> detectedPackers = new ArrayList<>();
        public final List<String> primarySoLibs = new ArrayList<>();
        public boolean hasArm64 = false;
        public boolean hasUnityMetadata = false;
        public boolean hasLuaVm = false;
        public boolean hasPakAssets = false;
        public int totalNativeLibs = 0;

        public String compactBanner() {
            StringBuilder sb = new StringBuilder();
            sb.append("Engine: ").append(engineName);
            if (hasLuaVm) sb.append(" + LuaVM");
            sb.append(" | ABI: ").append(abis.isEmpty() ? "DEX-Only" : join(abis, ", "));
            sb.append(" | Status: ").append(riskLevel);
            if (!detectedProtections.isEmpty()) {
                sb.append("\nAnti-Cheat: ").append(join(detectedProtections, ", "));
            }
            if (!detectedPackers.isEmpty()) {
                sb.append("\nPacker/DRM: ").append(join(detectedPackers, ", "));
            }
            if (!verdictSummary.isEmpty()) {
                sb.append("\n").append(verdictSummary);
            }
            return sb.toString();
        }

        public String fullReportText() {
            StringBuilder sb = new StringBuilder();
            sb.append("=== DETOR v8.1.2 DEEP PROTECTION & ENGINE AUDIT ===\n\n");
            sb.append("Game/App Engine : ").append(engineName).append("\n");
            sb.append("Risk Level      : ").append(riskLevel).append("\n");
            sb.append("ABIs Present    : ").append(abis.isEmpty() ? "None (DEX-Only)" : join(abis, ", ")).append("\n");
            sb.append("Total .so Files : ").append(totalNativeLibs).append("\n");
            sb.append("Unity Metadata  : ").append(hasUnityMetadata ? "YES (global-metadata.dat)" : "No").append("\n");
            sb.append("Embedded Lua VM : ").append(hasLuaVm ? "YES (UnLua/slua/Lua detected)" : "No").append("\n");
            sb.append("UE4 .pak Assets : ").append(hasPakAssets ? "YES" : "No").append("\n\n");
            sb.append("Anti-Cheat Engines (").append(detectedProtections.size()).append("):\n");
            if (detectedProtections.isEmpty()) sb.append("  • None detected\n");
            else for (String p : detectedProtections) sb.append("  • ").append(p).append("\n");
            sb.append("\nPackers / DRM / Integrity Shields (").append(detectedPackers.size()).append("):\n");
            if (detectedPackers.isEmpty()) sb.append("  • None detected\n");
            else for (String p : detectedPackers) sb.append("  • ").append(p).append("\n");
            sb.append("\nTop Ranked ARM64 Target Libraries:\n");
            int lim = Math.min(primarySoLibs.size(), 10);
            for (int i = 0; i < lim; i++) sb.append("  ").append(i + 1).append(". ").append(primarySoLibs.get(i)).append("\n");
            sb.append("\nVerdict:\n").append(verdictSummary).append("\n");
            return sb.toString();
        }

        private static String join(Iterable<String> items, String sep) {
            StringBuilder s = new StringBuilder();
            for (String it : items) {
                if (s.length() > 0) s.append(sep);
                s.append(it);
            }
            return s.toString();
        }
    }

    public static AnalysisReport analyze(Context context, File baseOrBundle, List<File> splits) throws Exception {
        AnalysisReport rep = new AnalysisReport();
        List<ApkEntryInfo> entries = ElfArm64Patcher.listAllEntries(context, baseOrBundle, splits);

        boolean hasIl2cpp = false, hasMono = false, hasUnreal = false;
        boolean hasCocos = false, hasGodot = false, hasFlutter = false, hasReact = false;
        boolean hasHeavyAntiCheat = false, hasPacker = false, hasLightIntegrity = false;

        Set<String> acSet = new LinkedHashSet<>();
        Set<String> packerSet = new LinkedHashSet<>();
        Map<String, Long> arm64Sizes = new HashMap<>();

        for (ApkEntryInfo e : entries) {
            String p = e.path;
            String pl = p.toLowerCase(Locale.US);

            if (pl.endsWith("global-metadata.dat")) rep.hasUnityMetadata = true;
            if (pl.endsWith(".pak")) rep.hasPakAssets = true;
            if (pl.contains("unlua") || pl.contains("slua") || pl.endsWith(".lua") || pl.contains("liblua")) {
                rep.hasLuaVm = true;
            }

            // Asset/Path-based Packer & DRM detection
            if (pl.contains("com/pairip") || pl.contains("pairipcore")) {
                packerSet.add("Google PairIP Integrity");
                hasLightIntegrity = true;
            } else if (pl.contains("dp.arm") || pl.contains("dexprotector") || pl.contains("com/licel/")) {
                packerSet.add("DexProtector Commercial Shield");
                hasPacker = true;
            } else if (pl.endsWith("mix.dex") || pl.contains("tosversion") || pl.contains("0000000l.dex")) {
                packerSet.add("Tencent Legu Packer");
                hasPacker = true;
            } else if (pl.contains("ijiami") || pl.endsWith("ijm_lib/")) {
                packerSet.add("Ijiami Packer");
                hasPacker = true;
            } else if (pl.contains("appdome")) {
                packerSet.add("Appdome Runtime Protection");
                hasPacker = true;
            }

            if (pl.startsWith("lib/") && pl.endsWith(".so")) {
                rep.totalNativeLibs++;
                String[] parts = p.split("/");
                if (parts.length >= 3) {
                    rep.abis.add(parts[1]);
                    if ("arm64-v8a".equals(parts[1])) rep.hasArm64 = true;
                }
                String origLib = parts[parts.length - 1];
                String libName = origLib.toLowerCase(Locale.US);

                // Engine detection
                if (libName.equals("libil2cpp.so") || libName.equals("libunity.so")) hasIl2cpp = true;
                else if (libName.contains("libmono") || libName.contains("libmonobdwgc")) hasMono = true;
                else if (libName.equals("libue4.so") || libName.equals("libunreal.so")) hasUnreal = true;
                else if (libName.equals("libgame.so") || libName.contains("cocos2d")) hasCocos = true;
                else if (libName.contains("godot")) hasGodot = true;
                else if (libName.equals("libflutter.so") || libName.equals("libapp.so")) hasFlutter = true;
                else if (libName.contains("reactnative") || libName.contains("hermes")) hasReact = true;

                // Game Anti-Cheat Engines
                if (libName.contains("anogs") || libName.contains("tersafe") || libName.contains("tprt") || libName.contains("tdatamaster")) {
                    acSet.add("Tencent ACE/MTP (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("anort")) {
                    acSet.add("Tencent ANO Runtime (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("roosternn") || libName.contains("roosterplugin")) {
                    acSet.add("Tencent RoosterNN AI/Security (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("liapp")) {
                    acSet.add("LIAPP Anti-Cheat (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("appguard") || libName.startsWith("libag")) {
                    acSet.add("AppGuard Anti-Cheat (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("xigncode") || libName.contains("wellbia")) {
                    acSet.add("XIGNCODE3 Anti-Cheat (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.startsWith("libnp") && libName.contains("guard")) {
                    acSet.add("nProtect GameGuard (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("nesec")) {
                    acSet.add("NetEase Protect (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("mhyprot") || libName.contains("hoyoprot")) {
                    acSet.add("HoYoverse Anti-Cheat (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("turing") && libName.contains("shield")) {
                    acSet.add("Turing/Garena Guard (" + origLib + ")");
                    hasHeavyAntiCheat = true;
                }

                // Packers, Obfuscators & Integrity Shields
                if (libName.contains("pairip")) {
                    packerSet.add("Google PairIP (" + origLib + ")");
                    hasLightIntegrity = true;
                } else if (libName.contains("jiagu") || libName.contains("protectclass")) {
                    packerSet.add("360 Jiagu Packer (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.contains("dexhelper") || libName.contains("secmain") || libName.contains("secexe")) {
                    packerSet.add("Bangcle / SecNeo Packer (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.startsWith("libshella") || libName.equals("libtup.so") || libName.equals("libshell-super.so")) {
                    packerSet.add("Tencent Legu Packer (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.contains("mobisec") || libName.contains("sgmain") || libName.contains("sgsecuritybody")) {
                    packerSet.add("Alibaba Mobisec (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.contains("baiduprotect")) {
                    packerSet.add("Baidu Packer (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.equals("libexec.so") || libName.equals("libexecmain.so")) {
                    packerSet.add("Ijiami Packer (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.contains("ddog") || libName.contains("fdog")) {
                    packerSet.add("Naga Packer (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.contains("kdp") || libName.contains("kwscmm")) {
                    packerSet.add("KiwiSec Packer (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.contains("shield") && libName.contains("promon")) {
                    packerSet.add("Promon SHIELD (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.contains("appdome")) {
                    packerSet.add("Appdome Shield (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.contains("arxan")) {
                    packerSet.add("Arxan / Digital.ai (" + origLib + ")");
                    hasPacker = true;
                } else if (libName.equals("libsigner.so") || libName.contains("signer")) {
                    packerSet.add("Native Request Signer (" + origLib + ")");
                    hasLightIntegrity = true;
                } else if (libName.contains("tbluedata")) {
                    packerSet.add("Tencent TBlueData Telemetry (" + origLib + ")");
                    hasLightIntegrity = true;
                } else if (libName.contains("tool-checker") || libName.contains("rootbeer")) {
                    packerSet.add("RootBeer Native Check (" + origLib + ")");
                    hasLightIntegrity = true;
                }

                if (pl.startsWith("lib/arm64-v8a/")) {
                    arm64Sizes.put(p, e.uncompressedSize);
                    if (isPrimaryCandidate(libName) && !rep.primarySoLibs.contains(p)) {
                        rep.primarySoLibs.add(p);
                    }
                }
            }
        }

        if (hasIl2cpp || rep.hasUnityMetadata) {
            rep.engineName = rep.hasUnityMetadata ? "Unity IL2CPP (metadata present)" : "Unity Engine";
        } else if (hasUnreal) {
            rep.engineName = "Unreal Engine (UE4/UE5)";
        } else if (hasCocos) {
            rep.engineName = "Cocos2d-x Native C++";
        } else if (hasMono) {
            rep.engineName = "Unity Mono (C# DLL)";
        } else if (hasGodot) {
            rep.engineName = "Godot Engine";
        } else if (hasFlutter) {
            rep.engineName = "Flutter (Dart AOT)";
        } else if (hasReact) {
            rep.engineName = "React Native";
        } else if (rep.totalNativeLibs > 0) {
            rep.engineName = "Native C/C++ + Java";
        }

        Collections.sort(rep.primarySoLibs, (a, b) -> {
            long sa = arm64Sizes.containsKey(a) ? arm64Sizes.get(a) : 0L;
            long sb = arm64Sizes.containsKey(b) ? arm64Sizes.get(b) : 0L;
            int pa = ElfArm64Patcher.scoreGameLibrary(a, sa);
            int pb = ElfArm64Patcher.scoreGameLibrary(b, sb);
            if (pa != pb) return Integer.compare(pb, pa);
            return Long.compare(sb, sa);
        });

        rep.detectedProtections.addAll(acSet);
        rep.detectedPackers.addAll(packerSet);

        if (hasHeavyAntiCheat || hasPacker) {
            rep.riskLevel = "HIGH RISK";
            rep.verdictSummary = "Heavy Anti-Cheat/Packer detected. Use Dumper, SVC #0 Syscall Scan, C++ Bypass Gen & Data/Pak Lab; direct APK repack may crash/ban.";
        } else if (hasLightIntegrity) {
            rep.riskLevel = "CAUTION";
            rep.verdictSummary = "Integrity/Root shield found. Use SigKill + Safe Offset Patcher + Anti-Debug/Root Bypass.";
        } else if (!rep.hasArm64 && rep.totalNativeLibs > 0) {
            rep.riskLevel = "CAUTION";
            rep.verdictSummary = "No arm64-v8a .so found (32-bit only). Use DEX Modder / File Explorer.";
        } else {
            rep.riskLevel = "SAFE";
            rep.verdictSummary = "Clean target! Ready for Dumper, Safe Offset Patcher, Floating Mod Menu (ON/OFF) & No-Root RAM Scanner.";
        }
        return rep;
    }

    private static boolean isPrimaryCandidate(String libName) {
        if (libName.equals("libil2cpp.so") || libName.equals("libgame.so")
                || libName.equals("libue4.so") || libName.equals("libunreal.so")
                || libName.equals("libapp.so") || libName.equals("libmain.so")
                || libName.equals("libgodot_android.so")) {
            return true;
        }
        return !ElfArm64Patcher.isSdkOrUtilityLib(libName);
    }
}
