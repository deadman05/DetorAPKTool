package com.detorlab.apktool.engine;

import android.content.Context;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Universal Auto-Native ARM64 Hook Discovery Engine (Detor APK Tool v4.3 Ultra):
 *  - Layer 1: Exported ELF64 Symbol Auto-Classifier (works on ANY JNI / Cocos / C++ / Godot game)
 *  - Layer 2: Universal Stripped-C++ ARM64 String-XREF & Branch Auto-Analyzer (dynamically encodes B <target> or NOP!)
 *  - Layer 3: Byte-Verified Built-In Profiles (checks original ARM64 opcode bytes before enabling!)
 *  - Layer 4: Persistent Custom User Hooks from CustomHookStore (per-package or universal "*")
 */
public class NativeAutoHookEngine {

    public static final String CAT_IMPORTANT = "IMPORTANT";
    public static final String CAT_EXTRA = "EXTRA";
    public static final String CAT_CUSTOM = "CUSTOM";

    public static class AutoNativeHook {
        public final String id;
        public final String libPath;
        public final long fileOffset;
        public final byte[] patchBytes;
        public final String title;
        public final String detail;
        public final String category; // IMPORTANT, EXTRA, CUSTOM
        public boolean selected;

        public AutoNativeHook(String id, String libPath, long fileOffset, byte[] patchBytes,
                              String title, String detail, String category, boolean selected) {
            this.id = id;
            this.libPath = libPath;
            this.fileOffset = fileOffset;
            this.patchBytes = patchBytes;
            this.title = title;
            this.detail = detail;
            this.category = category;
            this.selected = selected;
        }

        public String displayLine() {
            String tag = CAT_IMPORTANT.equals(category) ? "[AUTO] "
                    : (CAT_CUSTOM.equals(category) ? "[CUSTOM] " : "[EXTRA] ");
            String shortLib = libPath.contains("/") ? libPath.substring(libPath.lastIndexOf('/') + 1) : libPath;
            return String.format(Locale.US, "%s%s\n   %s @ 0x%X -> %s",
                    tag, title, shortLib, fileOffset, detail);
        }

        public ElfArm64Patcher.NativePatchRule toPatchRule() {
            return new ElfArm64Patcher.NativePatchRule(libPath, fileOffset, patchBytes, title);
        }
    }

    public static class AutoScanReport {
        public final List<AutoNativeHook> hooks = new ArrayList<>();
        public int libsScanned = 0;
        public int importantCount = 0;
        public int extraCount = 0;
        public int customCount = 0;
        public int verifiedProfileHits = 0;
        public int xrefAutoHits = 0;
        public int symbolAutoHits = 0;
    }

    private static final String[] IGNORED_SDK_LIBS = {
        "crashlytics", "applovin", "firebase", "datastore", "ads", "admob", "unityads",
        "ironsource", "vungle", "chartboost", "mbridge", "pangle", "facebook", "fbjni",
        "sentry", "bugsnag", "c++_shared", "gnustl", "openal", "fmod", "gpdeku"
    };

    public static AutoScanReport autoDiscoverHooks(
            Context context,
            File targetApk,
            List<File> splits,
            String packageName,
            ElfArm64Patcher.NativeScanResult existingScan
    ) throws Exception {
        AutoScanReport report = new AutoScanReport();
        ElfArm64Patcher.NativeScanResult scan = (existingScan != null)
                ? existingScan
                : ElfArm64Patcher.scanNativeAndAssets(context, targetApk, splits);

        Map<String, AutoNativeHook> uniqueByOffset = new LinkedHashMap<>();

        // LAYER 1: Universal Exported ELF64 Symbol Auto-Classifier
        for (ElfArm64Patcher.ElfSymbol sym : scan.symbols) {
            if (isIgnoredSdkLib(sym.libPath)) continue;
            AutoNativeHook h = classifyExportedSymbol(sym);
            if (h != null) {
                String key = h.libPath + ":" + h.fileOffset;
                if (!uniqueByOffset.containsKey(key)) {
                    uniqueByOffset.put(key, h);
                    report.symbolAutoHits++;
                }
            }
        }

        // LAYER 2 & 3: Game Binary Analysis (Byte-Verified Profiles + Universal Stripped XREF Auto-Bypass)
        List<String> gameLibs = pickPrimaryGameLibs(scan.arm64Libs);
        for (String libPath : gameLibs) {
            byte[] soBytes = ElfArm64Patcher.readEntryFromBundle(context, targetApk, splits, libPath);
            if (soBytes == null || soBytes.length < 4096) continue;
            report.libsScanned++;

            report.verifiedProfileHits += applyByteVerifiedProfiles(libPath, soBytes, uniqueByOffset);
            report.xrefAutoHits += analyzeStrippedArm64ByXref(libPath, soBytes, uniqueByOffset);
        }

        // LAYER 4: User's Saved Custom Hooks (CustomHookStore)
        List<CustomHookStore.SavedCustomHook> savedHooks = CustomHookStore.loadAll(context);
        for (CustomHookStore.SavedCustomHook sh : savedHooks) {
            if (!sh.matchesPackage(packageName)) continue;
            byte[] pBytes = ElfArm64Patcher.parseHexBytes(sh.patchHex);
            if (pBytes == null || pBytes.length == 0) continue;

            String resolvedLib = CustomHookStore.normalizeLibPath(sh.libName, scan.arm64Libs);
            long resolvedOff = ElfArm64Patcher.parseHexOffset(sh.offsetOrSymbol);
            if (resolvedOff < 0) {
                String symQ = sh.offsetOrSymbol.toLowerCase(Locale.US);
                for (ElfArm64Patcher.ElfSymbol sym : scan.symbols) {
                    if (sym.name.toLowerCase(Locale.US).contains(symQ)) {
                        resolvedLib = sym.libPath;
                        resolvedOff = sym.fileOffset;
                        break;
                    }
                }
            }
            if (resolvedOff >= 0 && resolvedLib != null) {
                String key = resolvedLib + ":" + resolvedOff;
                AutoNativeHook customHook = new AutoNativeHook(
                        sh.id, resolvedLib, resolvedOff, pBytes,
                        sh.name, ElfArm64Patcher.bytesToHex(pBytes), CAT_CUSTOM, sh.enabledByDefault);
                uniqueByOffset.put(key, customHook);
            }
        }

        // Order: CUSTOM -> IMPORTANT -> EXTRA
        for (AutoNativeHook h : uniqueByOffset.values()) {
            if (CAT_CUSTOM.equals(h.category)) {
                report.hooks.add(h);
                report.customCount++;
            }
        }
        for (AutoNativeHook h : uniqueByOffset.values()) {
            if (CAT_IMPORTANT.equals(h.category)) {
                report.hooks.add(h);
                report.importantCount++;
            }
        }
        for (AutoNativeHook h : uniqueByOffset.values()) {
            if (CAT_EXTRA.equals(h.category)) {
                report.hooks.add(h);
                report.extraCount++;
            }
        }

        return report;
    }

    private static AutoNativeHook classifyExportedSymbol(ElfArm64Patcher.ElfSymbol sym) {
        String n = sym.name;
        String l = n.toLowerCase(Locale.US);

        if (l.contains("callback") || l.contains("listener") || l.contains("analytics")
                || l.contains("frequencycap") || l.contains("currencycode") || l.contains("onrewarded")
                || l.contains("setcustomreward") || l.contains("logevent")) {
            return null;
        }

        String shortSym = n.contains("_") ? n.substring(n.lastIndexOf('_') + 1) : n;

        if ((l.contains("adfree") || l.contains("noads") || l.contains("removeads") || l.contains("hasremovedads"))
                && !l.startsWith("set")) {
            return new AutoNativeHook(
                    "sym_adfree_" + sym.fileOffset, sym.libPath, sym.fileOffset,
                    ElfArm64Patcher.getPresetBytes(ElfArm64Patcher.PRESET_RET_TRUE),
                    "Native Ad-Free (" + shortSym + ")", "Return True", CAT_IMPORTANT, true);
        }

        if ((l.contains("ispro") || l.contains("isvip") || l.contains("ispremium")
                || l.contains("issubscribed") || l.contains("hasunlocked") || l.contains("isunlocked"))
                && !l.startsWith("set")) {
            return new AutoNativeHook(
                    "sym_pro_" + sym.fileOffset, sym.libPath, sym.fileOffset,
                    ElfArm64Patcher.getPresetBytes(ElfArm64Patcher.PRESET_RET_TRUE),
                    "Native VIP/Unlock (" + shortSym + ")", "Return True", CAT_IMPORTANT, true);
        }

        if ((l.contains("getcoins") || l.contains("getgems") || l.contains("getdiamonds")
                || l.contains("getgold") || l.contains("getmoney") || l.contains("getcash"))
                && !l.contains("cost") && !l.contains("price")) {
            return new AutoNativeHook(
                    "sym_coins_" + sym.fileOffset, sym.libPath, sym.fileOffset,
                    ElfArm64Patcher.getPresetBytes(ElfArm64Patcher.PRESET_RET_999999),
                    "Unlimited Currency (" + shortSym + ")", "Return 999999", CAT_IMPORTANT, true);
        }

        if (l.contains("isdead") || l.contains("isdriverdead") || l.contains("isplayerdead")) {
            return new AutoNativeHook(
                    "sym_nodeath_" + sym.fileOffset, sym.libPath, sym.fileOffset,
                    ElfArm64Patcher.getPresetBytes(ElfArm64Patcher.PRESET_RET_FALSE),
                    "No Death Check (" + shortSym + ")", "Return False", CAT_IMPORTANT, true);
        }

        if (l.contains("spendcoin") || l.contains("deductcoin") || l.contains("spendgem")
                || l.contains("drainfuel") || l.contains("usefuel") || l.contains("consumefuel")
                || l.contains("takedamage") || l.contains("applydamage") || l.contains("breakneck")
                || l.contains("killplayer") || l.contains("onplayerdeath")) {
            return new AutoNativeHook(
                    "sym_disable_" + sym.fileOffset, sym.libPath, sym.fileOffset,
                    ElfArm64Patcher.getPresetBytes(ElfArm64Patcher.PRESET_DISABLE_RET),
                    "Disable Drain/Damage (" + shortSym + ")", "Disable (RET)", CAT_EXTRA, false);
        }

        if (l.contains("getfuel") || l.contains("gethealth") || l.contains("getammo")
                || l.contains("getnitro") || l.contains("getenergy") || l.contains("getstamina")) {
            return new AutoNativeHook(
                    "sym_stat_" + sym.fileOffset, sym.libPath, sym.fileOffset,
                    ElfArm64Patcher.getPresetBytes(ElfArm64Patcher.PRESET_RET_FLOAT_999999),
                    "Max Stat (" + shortSym + ")", "Return 999999.0f", CAT_EXTRA, false);
        }

        return null;
    }

    private static int applyByteVerifiedProfiles(String libPath, byte[] data, Map<String, AutoNativeHook> out) {
        if (!libPath.toLowerCase(Locale.US).endsWith("libgame.so")) return 0;
        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int hits = 0;

        hits += tryAddVerifiedHook(out, libPath, data, buf,
                0x4D1A84L, 0xBD063E60, ElfArm64Patcher.parseHexBytes("1F 20 03 D5"),
                "Unlimited Fuel — Stop Fuel Drain", "NOP (skip STR fuel)", CAT_IMPORTANT, true);

        hits += tryAddVerifiedHook(out, libPath, data, buf,
                0x4D1A90L, 0x54000241, ElfArm64Patcher.parseHexBytes("1F 20 03 D5"),
                "Unlimited Fuel — Force Built-In 100% Refill", "NOP (always 100% fuel)", CAT_IMPORTANT, true);

        hits += tryAddVerifiedHook(out, libPath, data, buf,
                0x4B47E0L, 0xF9412C00, ElfArm64Patcher.parseHexBytes("00 00 80 52 C0 03 5F D6"),
                "Immortal Driver — isDriverDead() = false", "Return False", CAT_IMPORTANT, true);

        hits += tryAddVerifiedHook(out, libPath, data, buf,
                0x62B188L, 0x36280708, ElfArm64Patcher.parseHexBytes("38 00 00 14"),
                "Immortal Driver — Skip DRIVER DOWN!!", "Always Skip (B 0x62B268)", CAT_IMPORTANT, true);

        hits += tryAddVerifiedHook(out, libPath, data, buf,
                0x3F7024L, 0x540006AA, ElfArm64Patcher.parseHexBytes("35 00 00 14"),
                "Free Gems Check Bypass (NOT ENOUGH GEMS)", "Always Succeed (B 0x3F70F8)", CAT_IMPORTANT, true);

        hits += tryAddVerifiedHook(out, libPath, data, buf,
                0x62890CL, 0xA9BE7BFD, ElfArm64Patcher.parseHexBytes("C0 03 5F D6"),
                "No Flip Freeze — Block Neck Break & Control Lock", "RET (skip onDriverHeadHit)", CAT_IMPORTANT, true);

        hits += tryAddVerifiedHook(out, libPath, data, buf,
                0x4B47F0L, 0xAA0003E8, ElfArm64Patcher.parseHexBytes("00 00 80 52 C0 03 5F D6"),
                "No Flip Freeze — Block setDriverDead()", "Return False (keep gas/brake live)", CAT_IMPORTANT, true);

        hits += tryAddVerifiedHook(out, libPath, data, buf,
                0x628A7CL, 0x3905A268, ElfArm64Patcher.parseHexBytes("1F 20 03 D5"),
                "Block Extra Driver Dead Flag", "NOP (skip STRB dead)", CAT_EXTRA, false);

        return hits;
    }

    private static int tryAddVerifiedHook(
            Map<String, AutoNativeHook> out, String libPath, byte[] data, ByteBuffer buf,
            long offset, int expectedOriginalInsn, byte[] patchBytes,
            String title, String detail, String category, boolean selected
    ) {
        if (offset < 0 || offset + Math.max(4, patchBytes.length) > data.length) return 0;
        int actual = buf.getInt((int) offset);
        if (actual != expectedOriginalInsn) return 0;
        String key = libPath + ":" + offset;
        if (!out.containsKey(key)) {
            out.put(key, new AutoNativeHook("prof_" + offset, libPath, offset, patchBytes, title, detail, category, selected));
            return 1;
        }
        return 0;
    }

    private static int analyzeStrippedArm64ByXref(String libPath, byte[] data, Map<String, AutoNativeHook> out) {
        int hits = 0;
        String keywords = "not enough gems,not enough coins,insufficient coins,insufficient gems,insufficient funds,need more coins,driver down,out of fuel,out_of_fuel";
        List<ElfArm64Patcher.StringXrefHit> xrefs = ElfArm64Patcher.scanStringXrefs(libPath, data, keywords);
        if (xrefs.isEmpty()) return 0;

        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);

        for (ElfArm64Patcher.StringXrefHit hit : xrefs) {
            String sl = hit.matchedString.toLowerCase(Locale.US);
            long xrefOff = hit.codeFileOffset;

            if (sl.contains("not enough") || sl.contains("insufficient") || sl.contains("need more")) {
                long branchOff = findGuardingForwardBranch(buf, data.length, xrefOff, 16);
                if (branchOff >= 0) {
                    long target = decodeBranchTarget(buf.getInt((int) branchOff), branchOff);
                    byte[] uncondB = encodeUnconditionalBranch(branchOff, target);
                    if (uncondB != null) {
                        String key = libPath + ":" + branchOff;
                        if (!out.containsKey(key)) {
                            boolean isImportant = sl.contains("gem") || sl.contains("coin");
                            out.put(key, new AutoNativeHook(
                                    "xref_shop_" + branchOff, libPath, branchOff, uncondB,
                                    "Auto Bypass '" + trimStr(hit.matchedString, 24) + "'",
                                    String.format(Locale.US, "Force B 0x%X", target),
                                    isImportant ? CAT_IMPORTANT : CAT_EXTRA, isImportant));
                            hits++;
                        }
                    }
                }
            } else if (sl.contains("driver down") || sl.contains("out of fuel") || sl.contains("head_hit")) {
                long branchOff = findGuardingForwardBranch(buf, data.length, xrefOff, 24);
                if (branchOff >= 0) {
                    long target = decodeBranchTarget(buf.getInt((int) branchOff), branchOff);
                    byte[] uncondB = encodeUnconditionalBranch(branchOff, target);
                    if (uncondB != null) {
                        String key = libPath + ":" + branchOff;
                        if (!out.containsKey(key)) {
                            out.put(key, new AutoNativeHook(
                                    "xref_guard_" + branchOff, libPath, branchOff, uncondB,
                                    "Auto Skip '" + trimStr(hit.matchedString, 22) + "'",
                                    String.format(Locale.US, "Force B 0x%X", target),
                                    CAT_EXTRA, false));
                            hits++;
                        }
                    }
                }
            }
            if (hits >= 18) break;
        }
        return hits;
    }

    private static long findGuardingForwardBranch(ByteBuffer buf, int len, long xrefOff, int maxBackInsns) {
        for (int step = 1; step <= maxBackInsns; step++) {
            long off = xrefOff - (long) step * 4;
            if (off < 0 || off + 4 > len) break;
            int insn = buf.getInt((int) off);
            if (insn == 0xD65F03C0) break;
            long target = decodeBranchTarget(insn, off);
            if (target > xrefOff && (target - xrefOff) <= 0x400) {
                return off;
            }
        }
        return -1;
    }

    private static long decodeBranchTarget(int i, long off) {
        if ((i & 0xFF000010) == 0x54000000) {
            long imm = (i >>> 5) & 0x7FFFFL;
            if ((imm & (1L << 18)) != 0) imm -= (1L << 19);
            return off + imm * 4;
        }
        if ((i & 0x7E000000) == 0x34000000) {
            long imm = (i >>> 5) & 0x7FFFFL;
            if ((imm & (1L << 18)) != 0) imm -= (1L << 19);
            return off + imm * 4;
        }
        if ((i & 0x7E000000) == 0x36000000) {
            long imm = (i >>> 5) & 0x3FFFL;
            if ((imm & (1L << 13)) != 0) imm -= (1L << 14);
            return off + imm * 4;
        }
        return -1;
    }

    public static byte[] encodeUnconditionalBranch(long fromOff, long toOff) {
        long delta = (toOff - fromOff) / 4;
        if (delta < -0x02000000L || delta >= 0x02000000L) return null;
        int insn = 0x14000000 | (int) (delta & 0x03FFFFFFL);
        byte[] out = new byte[4];
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).putInt(insn);
        return out;
    }

    private static List<String> pickPrimaryGameLibs(List<String> allArm64Libs) {
        List<String> picked = new ArrayList<>();
        for (String lib : allArm64Libs) {
            if (!isIgnoredSdkLib(lib)) picked.add(lib);
            if (picked.size() >= 3) break;
        }
        if (picked.isEmpty() && !allArm64Libs.isEmpty()) picked.add(allArm64Libs.get(0));
        return picked;
    }

    private static boolean isIgnoredSdkLib(String libPath) {
        String l = libPath.toLowerCase(Locale.US);
        for (String ig : IGNORED_SDK_LIBS) {
            if (l.contains(ig)) return true;
        }
        return false;
    }

    private static String trimStr(String s, int max) {
        if (s == null) return "";
        String c = s.trim();
        return c.length() <= max ? c : (c.substring(0, max - 2) + "..");
    }
}
