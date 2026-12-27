package com.detorlab.apktool.engine;

import android.content.Context;

import com.detorlab.apktool.model.ApkEntryInfo;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Detor v7.0 Ultra Engine, ABI & Anti-Cheat / Protection Analyzer:
 *  - Detects Unity IL2CPP / Mono, Unreal Engine, Cocos2d-x, Godot, Flutter, React Native, or Native C++
 *  - Detects Native Anti-Cheat & Packers (Tencent libanogs/libtersafe, PairIP, Bangcle, 360 Jiagu, SecNeo, LIAPP, AppGuard)
 *  - Outputs clear SAFE / CAUTION / HIGH RISK verdict and primary .so patching targets
 */
public class GameProtectionAnalyzer {

    public static class AnalysisReport {
        public String engineName = "Native Android / Java";
        public String riskLevel = "SAFE"; // SAFE, CAUTION, HIGH_RISK
        public String verdictSummary = "";
        public final Set<String> abis = new LinkedHashSet<>();
        public final List<String> detectedProtections = new ArrayList<>();
        public final List<String> primarySoLibs = new ArrayList<>();
        public boolean hasArm64 = false;
        public boolean hasUnityMetadata = false;
        public int totalNativeLibs = 0;

        public String compactBanner() {
            StringBuilder sb = new StringBuilder();
            sb.append("Engine: ").append(engineName);
            sb.append(" | ABI: ").append(abis.isEmpty() ? "DEX-Only" : join(abis, ", "));
            sb.append(" | Status: ").append(riskLevel);
            if (!detectedProtections.isEmpty()) {
                sb.append("\nProtections: ").append(join(detectedProtections, ", "));
            }
            if (!verdictSummary.isEmpty()) {
                sb.append("\n").append(verdictSummary);
            }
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
        boolean hasHeavyAntiCheat = false, hasLightIntegrity = false;

        Set<String> protSet = new LinkedHashSet<>();
        Map<String, Long> arm64Sizes = new HashMap<>();
        for (ApkEntryInfo e : entries) {
            String p = e.path;
            String pl = p.toLowerCase(Locale.US);

            if (pl.endsWith("global-metadata.dat")) {
                rep.hasUnityMetadata = true;
            }

            if (pl.startsWith("lib/") && pl.endsWith(".so")) {
                rep.totalNativeLibs++;
                String[] parts = p.split("/");
                if (parts.length >= 3) {
                    rep.abis.add(parts[1]);
                    if ("arm64-v8a".equals(parts[1])) {
                        rep.hasArm64 = true;
                    }
                }
                String libName = parts[parts.length - 1].toLowerCase(Locale.US);

                // Engine detection
                if (libName.equals("libil2cpp.so") || libName.equals("libunity.so")) hasIl2cpp = true;
                else if (libName.contains("libmono") || libName.contains("libmonobdwgc")) hasMono = true;
                else if (libName.equals("libue4.so") || libName.equals("libunreal.so")) hasUnreal = true;
                else if (libName.equals("libgame.so") || libName.contains("cocos2d")) hasCocos = true;
                else if (libName.contains("godot")) hasGodot = true;
                else if (libName.equals("libflutter.so") || libName.equals("libapp.so")) hasFlutter = true;
                else if (libName.contains("reactnative") || libName.contains("hermes")) hasReact = true;

                // Anti-Cheat & Packer detection
                if (libName.contains("anogs") || libName.contains("tersafe") || libName.contains("tprt")) {
                    protSet.add("Tencent Anti-Cheat (" + parts[parts.length - 1] + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("pairip")) {
                    protSet.add("Google PairIP Integrity (" + parts[parts.length - 1] + ")");
                    hasLightIntegrity = true;
                } else if (libName.contains("jiagu") || libName.contains("protectclass")) {
                    protSet.add("360 Jiagu Packer");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("dexhelper") || libName.contains("secmain") || libName.contains("secexe") || libName.contains("nesec")) {
                    protSet.add("Bangcle / SecNeo Packer (" + parts[parts.length - 1] + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("liapp") || libName.contains("appguard") || libName.contains("xigncode") || libName.contains("nprotect")) {
                    protSet.add("Mobile Anti-Cheat (" + parts[parts.length - 1] + ")");
                    hasHeavyAntiCheat = true;
                } else if (libName.contains("tool-checker") || libName.contains("rootbeer")) {
                    protSet.add("RootBeer Native Check");
                    hasLightIntegrity = true;
                }

                // Track arm64 library sizes & rank by game-engine priority
                if (pl.startsWith("lib/arm64-v8a/")) {
                    arm64Sizes.put(p, e.uncompressedSize);
                    if (isPrimaryCandidate(libName) && !rep.primarySoLibs.contains(p)) {
                        rep.primarySoLibs.add(p);
                    }
                }
            }

            // Asset/DEX level indicators
            if (pl.contains("com/pairip") || pl.contains("pairipcore")) {
                protSet.add("PairIP License Check");
                hasLightIntegrity = true;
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
        rep.detectedProtections.addAll(protSet);

        if (hasHeavyAntiCheat) {
            rep.riskLevel = "HIGH RISK";
            rep.verdictSummary = "Heavy native anti-cheat detected. Use Dumper/Disasm read-only; repack or live mprotect may crash/ban online accounts.";
        } else if (hasLightIntegrity) {
            rep.riskLevel = "CAUTION";
            rep.verdictSummary = "Integrity/Root check detected. Enable SigKill + Safe Offset Patcher + Anti-Debug/Root bypass.";
        } else if (!rep.hasArm64 && rep.totalNativeLibs > 0) {
            rep.riskLevel = "CAUTION";
            rep.verdictSummary = "No arm64-v8a .so found (32-bit only). Use DEX Modder / File Explorer.";
        } else {
            rep.riskLevel = "SAFE";
            rep.verdictSummary = "Ready for Static .so Offset Dumping, Safe Patcher, Floating Mod Menu (ON/OFF) & No-Root RAM Scanner!";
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
