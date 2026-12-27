package com.detorlab.apktool.engine;

import android.content.Context;

import com.detorlab.apktool.model.ApkEntryInfo;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Detor v7.2 Ultra Deep Engine, Anti-Cheat, Packer & DRM Analyzer:
 *  - Detects 30+ mobile Anti-Cheats, Commercial Packers, Obfuscators & Integrity Shields
 *    (Tencent ACE/MTP, PairIP, LIAPP, AppGuard, nProtect, XIGNCODE3, NetEase, Garena, HoYoverse,
 *     Unity ACTk ObscuredInt, 360 Jiagu, Bangcle, SecNeo, Ijiami, Tencent Legu, AliProtect,
 *     Baidu Protect, DexProtector, Promon SHIELD, Appdome, Arxan, DexGuard, FreeRASP, RootBeer)
 *  - Produces compact Pro Lab banner AND full detailed report with evidence & recommended mod strategy
 */
public class GameProtectionAnalyzer {

    public static class ProtectionFinding {
        public final String name;
        public final String category; // ANTI-CHEAT, PACKER, INTEGRITY, OBFUSCATION
        public final String severity; // CRITICAL, HIGH, MEDIUM, LOW
        public final String evidence;
        public final String advice;

        public ProtectionFinding(String name, String category, String severity, String evidence, String advice) {
            this.name = name;
            this.category = category;
            this.severity = severity;
            this.evidence = evidence;
            this.advice = advice;
        }
    }

    public static class AnalysisReport {
        public String engineName = "Native Android / Java";
        public String riskLevel = "SAFE"; // SAFE, CAUTION, HIGH RISK
        public String verdictSummary = "";
        public final Set<String> abis = new LinkedHashSet<>();
        public final List<String> detectedProtections = new ArrayList<>();
        public final List<ProtectionFinding> findings = new ArrayList<>();
        public final List<String> primarySoLibs = new ArrayList<>();
        public boolean hasArm64 = false;
        public boolean hasUnityMetadata = false;
        public boolean hasUnityActkObscured = false;
        public boolean hasNetworkSecConfig = false;
        public int totalNativeLibs = 0;

        public String compactBanner() {
            StringBuilder sb = new StringBuilder();
            sb.append("Engine: ").append(engineName);
            sb.append(" | ABI: ").append(abis.isEmpty() ? "DEX-Only" : join(abis, ", "));
            sb.append(" | Status: ").append(riskLevel);
            if (!detectedProtections.isEmpty()) {
                sb.append("\nShields (").append(detectedProtections.size()).append("): ")
                        .append(join(detectedProtections, ", "));
            }
            if (!verdictSummary.isEmpty()) {
                sb.append("\n").append(verdictSummary);
            }
            sb.append("\n[Tap for Full Anti-Cheat & Modding Strategy Report]");
            return sb.toString();
        }

        public String detailedReport() {
            StringBuilder sb = new StringBuilder();
            sb.append("=== DETOR DEEP PROTECTION REPORT (v7.2) ===\n\n");
            sb.append("Engine      : ").append(engineName).append("\n");
            sb.append("Native ABIs : ").append(abis.isEmpty() ? "DEX-Only (No .so)" : join(abis, ", ")).append("\n");
            sb.append("Total .so   : ").append(totalNativeLibs).append("\n");
            sb.append("Risk Level  : ").append(riskLevel).append("\n");
            if (hasUnityMetadata) {
                sb.append("Unity Meta  : Present").append(hasUnityActkObscured ? " [ACTk ObscuredInt DETECTED!]" : " [Standard]").append("\n");
            }
            if (!primarySoLibs.isEmpty()) {
                sb.append("Main Target : ").append(primarySoLibs.get(0)).append("\n");
            }
            sb.append("\n--- DETECTED PROTECTIONS (").append(findings.size()).append(") ---\n");
            if (findings.isEmpty()) {
                sb.append("• None detected! No heavy packer or native anti-cheat found.\n");
            } else {
                for (int i = 0; i < findings.size(); i++) {
                    ProtectionFinding f = findings.get(i);
                    sb.append(i + 1).append(". [").append(f.severity).append(" | ").append(f.category).append("] ")
                            .append(f.name).append("\n")
                            .append("   Evidence: ").append(f.evidence).append("\n")
                            .append("   Strategy: ").append(f.advice).append("\n\n");
                }
            }
            sb.append("--- RECOMMENDED WORKFLOW ---\n").append(verdictSummary).append("\n");
            if (hasUnityActkObscured) {
                sb.append("\n[Unity ACTk Tip] Coins/Gems/HP are XOR-encrypted in RAM. Use 'XOR Scan' in Detor Floating RAM Scanner OR edit 'Saves (PlayerPrefs)' tab directly!");
            }
            return sb.toString().trim();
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

    // Native .so signature table: {substring, Name, Category, Severity, Advice}
    private static final String[][] NATIVE_SHIELD_RULES = {
        {"anogs", "Tencent ACE / MTP Anti-Cheat", "ANTI-CHEAT", "CRITICAL", "Native syscall integrity & memory watchdog. Use Dumper/Disasm read-only; repack/live mprotect risks crash or ban."},
        {"tersafe", "Tencent TerSafe Anti-Cheat", "ANTI-CHEAT", "CRITICAL", "Heavy anti-tamper & signature watchdog. Do not repack for main online accounts."},
        {"tprt", "Tencent TPRT Runtime Shield", "ANTI-CHEAT", "CRITICAL", "Anti-debug & process monitor active."},
        {"tdatamaster", "Tencent Telemetry / Guard", "ANTI-CHEAT", "HIGH", "Monitors environment & reports telemetry."},
        {"anort", "Garena / Anort Native Guard", "ANTI-CHEAT", "CRITICAL", "Native crash/tamper guard (Free Fire/Garena). Use read-only analysis."},
        {"liapp", "LIAPP Mobile Anti-Cheat", "ANTI-CHEAT", "CRITICAL", "Blocks repack, root, Frida & memory tools natively."},
        {"appguard", "INCA AppGuard Shield", "ANTI-CHEAT", "CRITICAL", "Anti-tamper, anti-cheat & native code integrity check."},
        {"xigncode", "XIGNCODE3 Anti-Cheat", "ANTI-CHEAT", "CRITICAL", "Active memory & root/cheat monitor."},
        {"nprotect", "nProtect Mobile Guard", "ANTI-CHEAT", "CRITICAL", "Native anti-cheat & integrity check."},
        {"libnp", "nProtect Security Module", "ANTI-CHEAT", "HIGH", "Checks app signature & memory tampering."},
        {"nesec", "NetEase Native Shield", "ANTI-CHEAT", "CRITICAL", "NetEase anti-cheat / packer. Heavy native verification."},
        {"libmhy", "HoYoverse / MiHoYo Guard", "ANTI-CHEAT", "CRITICAL", "Native anti-tamper & memory protection."},
        {"gameguard", "GameGuard Mobile", "ANTI-CHEAT", "CRITICAL", "Active cheat detection engine."},
        {"pairip", "Google PairIP Integrity", "INTEGRITY", "HIGH", "Play licensing & signature check. Enable SigKill + Safe Patcher; repack may require PairIP-free base."},
        {"jiagu", "360 Jiagu DEX Packer", "PACKER", "CRITICAL", "Encrypts DEX classes at runtime. Dump from live RAM if analyzing."},
        {"protectclass", "360 ProtectClass Packer", "PACKER", "CRITICAL", "Packed DEX stub detected."},
        {"dexhelper", "SecNeo / Bangcle Packer", "PACKER", "CRITICAL", "Native DEX encryption & anti-debug."},
        {"secmain", "Bangcle SecMain Packer", "PACKER", "CRITICAL", "Native DEX packer active."},
        {"secexe", "Bangcle SecExe Packer", "PACKER", "CRITICAL", "Native DEX packer active."},
        {"secpreload", "SecNeo Preload Shield", "PACKER", "CRITICAL", "Anti-tamper preload hook."},
        {"libexec", "Ijiami DEX Packer", "PACKER", "CRITICAL", "Ijiami runtime DEX encryption."},
        {"libshella", "Tencent Legu Packer", "PACKER", "CRITICAL", "Tencent Legu DEX shell packer."},
        {"libshellx", "Tencent Legu X-Packer", "PACKER", "CRITICAL", "Tencent Legu DEX shell packer."},
        {"libtup", "Tencent Tup Packer", "PACKER", "HIGH", "Packed native wrapper."},
        {"baiduprotect", "Baidu Protect Packer", "PACKER", "CRITICAL", "Baidu DEX/SO packer."},
        {"mobisec", "Alibaba AliProtect", "PACKER", "CRITICAL", "Alibaba native packer & anti-debug."},
        {"sgmain", "Alibaba SecurityGuard", "INTEGRITY", "HIGH", "Native signature & environment guard."},
        {"libddog", "Naga / DDog Packer", "PACKER", "CRITICAL", "Native DEX shell packer."},
        {"libshield", "Promon SHIELD", "PACKER", "CRITICAL", "Enterprise RASP & anti-tamper shield."},
        {"appdome", "Appdome Security Shield", "PACKER", "CRITICAL", "Automated anti-tamper, anti-debug & SSL pinning shield."},
        {"arxan", "Arxan / Digital.ai Guard", "PACKER", "CRITICAL", "Binary checksum & tamper protection."},
        {"dexprotector", "DexProtector Native", "OBFUSCATION", "HIGH", "String/class encryption & signature checks."},
        {"freerasp", "Talsec FreeRASP", "INTEGRITY", "MEDIUM", "Root/hook/tamper check. Enable SigKill + Anti-Root/Anti-Debug Bypass."},
        {"talsec", "Talsec RASP Shield", "INTEGRITY", "MEDIUM", "Enable SigKill + Anti-Root/Anti-Debug Bypass."},
        {"tool-checker", "RootBeer Native Check", "INTEGRITY", "LOW", "Simple root check. Easily bypassed via Detor 1-Click Bypass / Anti-Root."},
        {"rootbeer", "RootBeer Native Check", "INTEGRITY", "LOW", "Simple root check. Easily bypassed via Detor 1-Click Bypass / Anti-Root."}
    };

    public static AnalysisReport analyze(Context context, File baseOrBundle, List<File> splits) throws Exception {
        AnalysisReport rep = new AnalysisReport();
        List<ApkEntryInfo> entries = ElfArm64Patcher.listAllEntries(context, baseOrBundle, splits);

        boolean hasIl2cpp = false, hasMono = false, hasUnreal = false;
        boolean hasCocos = false, hasGodot = false, hasFlutter = false, hasReact = false;
        boolean hasCritical = false, hasHigh = false, hasMediumOrLow = false;

        Map<String, ProtectionFinding> uniqueFindings = new LinkedHashMap<>();
        Map<String, Long> arm64Sizes = new HashMap<>();

        for (ApkEntryInfo e : entries) {
            String p = e.path;
            String pl = p.toLowerCase(Locale.US);

            if (pl.endsWith("global-metadata.dat")) {
                rep.hasUnityMetadata = true;
            }
            if (pl.contains("network_security_config")) {
                rep.hasNetworkSecConfig = true;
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
                String origLibName = parts[parts.length - 1];
                String libName = origLibName.toLowerCase(Locale.US);

                // Engine detection
                if (libName.equals("libil2cpp.so") || libName.equals("libunity.so")) hasIl2cpp = true;
                else if (libName.contains("libmono") || libName.contains("libmonobdwgc")) hasMono = true;
                else if (libName.equals("libue4.so") || libName.equals("libunreal.so")) hasUnreal = true;
                else if (libName.equals("libgame.so") || libName.contains("cocos2d")) hasCocos = true;
                else if (libName.contains("godot")) hasGodot = true;
                else if (libName.equals("libflutter.so") || libName.equals("libapp.so")) hasFlutter = true;
                else if (libName.contains("reactnative") || libName.contains("hermes")) hasReact = true;

                // Match against 35+ native anti-cheat / packer rules
                for (String[] rule : NATIVE_SHIELD_RULES) {
                    if (libName.contains(rule[0]) && !uniqueFindings.containsKey(rule[1])) {
                        uniqueFindings.put(rule[1], new ProtectionFinding(
                                rule[1], rule[2], rule[3], origLibName, rule[4]));
                    }
                }

                // Track arm64 library sizes & rank by game-engine priority
                if (pl.startsWith("lib/arm64-v8a/")) {
                    arm64Sizes.put(p, e.uncompressedSize);
                    if (isPrimaryCandidate(libName) && !rep.primarySoLibs.contains(p)) {
                        rep.primarySoLibs.add(p);
                    }
                }
            }

            // Asset & Path level protection signatures
            if ((pl.contains("com/pairip") || pl.contains("pairipcore")) && !uniqueFindings.containsKey("Google PairIP Integrity")) {
                uniqueFindings.put("Google PairIP Integrity", new ProtectionFinding(
                        "Google PairIP Integrity", "INTEGRITY", "HIGH", p,
                        "Play license/integrity wrapper detected. Enable SigKill + Safe Patcher."));
            } else if ((pl.contains("assets/jiagu") || pl.contains("assets/libjiagu")) && !uniqueFindings.containsKey("360 Jiagu DEX Packer")) {
                uniqueFindings.put("360 Jiagu DEX Packer", new ProtectionFinding(
                        "360 Jiagu DEX Packer", "PACKER", "CRITICAL", p, "360 Jiagu packed payload in assets."));
            } else if (pl.contains("assets/dp.arm") || pl.contains("dexprotector")) {
                if (!uniqueFindings.containsKey("DexProtector Shield")) {
                    uniqueFindings.put("DexProtector Shield", new ProtectionFinding(
                            "DexProtector Shield", "OBFUSCATION", "HIGH", p, "DexProtector encrypted assets/classes."));
                }
            } else if (pl.contains("assets/ijm") || pl.contains("ijiami")) {
                if (!uniqueFindings.containsKey("Ijiami DEX Packer")) {
                    uniqueFindings.put("Ijiami DEX Packer", new ProtectionFinding(
                            "Ijiami DEX Packer", "PACKER", "CRITICAL", p, "Ijiami runtime packer asset."));
                }
            } else if (pl.contains("liapp") && !uniqueFindings.containsKey("LIAPP Mobile Anti-Cheat")) {
                uniqueFindings.put("LIAPP Mobile Anti-Cheat", new ProtectionFinding(
                        "LIAPP Mobile Anti-Cheat", "ANTI-CHEAT", "CRITICAL", p, "LIAPP anti-cheat asset marker."));
            } else if (pl.contains("dexguard") && !uniqueFindings.containsKey("DexGuard Obfuscator")) {
                uniqueFindings.put("DexGuard Obfuscator", new ProtectionFinding(
                        "DexGuard Obfuscator", "OBFUSCATION", "HIGH", p, "Commercial DexGuard class/string/tamper protection."));
            }
        }

        // Fast check inside Unity global-metadata.dat for CodeStage Anti-Cheat Toolkit (ACTk ObscuredInt!)
        if (rep.hasUnityMetadata) {
            try {
                byte[] meta = ElfArm64Patcher.readEntryFromBundle(
                        context, baseOrBundle, splits, "assets/bin/Data/Managed/Metadata/global-metadata.dat");
                if (meta != null && meta.length > 64) {
                    if (containsAscii(meta, "ObscuredInt") || containsAscii(meta, "AntiCheatToolkit")
                            || containsAscii(meta, "ObscuredFloat")) {
                        rep.hasUnityActkObscured = true;
                        uniqueFindings.put("Unity ACTk (ObscuredInt)", new ProtectionFinding(
                                "Unity ACTk (ObscuredInt / ObscuredFloat)", "ANTI-CHEAT", "MEDIUM",
                                "global-metadata.dat",
                                "Values in RAM are XOR-encrypted. Use Detor RAM Scanner 'XOR Scan' OR live 'Saves (PlayerPrefs)' tab!"));
                    }
                }
            } catch (Throwable ignored) {}
        }

        if (rep.hasNetworkSecConfig && !uniqueFindings.containsKey("Custom Network Security Config")) {
            uniqueFindings.put("Custom Network Security Config", new ProtectionFinding(
                    "Custom Network Security / SSL Pinning", "INTEGRITY", "LOW",
                    "res/xml/network_security_config.xml",
                    "Use Detor 1-Click Bypass or Classic Patcher 'SSL Pinning Bypass' for traffic inspection."));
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

        for (ProtectionFinding f : uniqueFindings.values()) {
            rep.findings.add(f);
            rep.detectedProtections.add(f.name);
            if ("CRITICAL".equals(f.severity)) hasCritical = true;
            else if ("HIGH".equals(f.severity)) hasHigh = true;
            else hasMediumOrLow = true;
        }

        if (hasCritical) {
            rep.riskLevel = "HIGH RISK";
            rep.verdictSummary = "Critical native anti-cheat / packer detected. Use Pro Lab Dumper/Disasm read-only; repack or live mprotect may crash/ban online accounts.";
        } else if (hasHigh) {
            rep.riskLevel = "CAUTION";
            rep.verdictSummary = "Integrity/Obfuscation shield detected. Use SigKill + Safe Offset Patcher + Anti-Debug/SSL Bypass and test on a clone first.";
        } else if (hasMediumOrLow) {
            rep.riskLevel = "CAUTION";
            rep.verdictSummary = "Light protection detected (bypassable). Safe for Mod Menu (ON/OFF), SpeedHack, XOR RAM Scan & PlayerPrefs Save Editor!";
        } else if (!rep.hasArm64 && rep.totalNativeLibs > 0) {
            rep.riskLevel = "CAUTION";
            rep.verdictSummary = "No arm64-v8a .so found (32-bit only). Use DEX Modder, PlayerPrefs Save Editor & APK File Explorer.";
        } else {
            rep.riskLevel = "SAFE";
            rep.verdictSummary = "100% Mod-Friendly! Ready for Static .so Patching, Floating Mod Menu (ON/OFF + SpeedHack), RAM Scanner & PlayerPrefs Save Editor.";
        }
        return rep;
    }

    private static boolean containsAscii(byte[] data, String needle) {
        byte[] pat = needle.getBytes(StandardCharsets.US_ASCII);
        if (pat.length == 0 || data.length < pat.length) return false;
        int limit = data.length - pat.length;
        byte first = pat[0];
        for (int i = 0; i <= limit; i++) {
            if (data[i] == first) {
                boolean ok = true;
                for (int j = 1; j < pat.length; j++) {
                    if (data[i + j] != pat[j]) { ok = false; break; }
                }
                if (ok) return true;
            }
        }
        return false;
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
