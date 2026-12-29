package com.detorlab.apktool.engine;

import android.content.Context;

import com.detorlab.apktool.model.ApkEntryInfo;
import com.detorlab.apktool.util.FileHelper;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure-Java ELF64 ARM64 (.so) Symbol Scanner, String XREF Finder, Disassembler & Binary Patcher:
 *  - Parses ELF64 Program Headers (PT_LOAD) to map Virtual Addresses <-> File Offsets
 *  - Parses .dynsym/.dynstr and .symtab/.strtab for exported Java_* JNI & C++ symbols
 *  - Scans ARM64 ADRP + ADD instruction pairs referencing matching ASCII strings (works on stripped C++ .so!)
 *  - Decodes ARM64 instructions (FSUB, FADD, FCMP, LDR/STR, B/BL/B.cond, CBZ/CBNZ, TBZ/TBNZ, RET, NOP)
 *  - Applies surgical byte patches cleanly with Old->New verification logs & 4096-byte page alignment
 */
public class ElfArm64Patcher {

    public static final String PRESET_RET_TRUE = "RET_TRUE";
    public static final String PRESET_RET_FALSE = "RET_FALSE";
    public static final String PRESET_DISABLE_RET = "DISABLE_RET";
    public static final String PRESET_NOP = "NOP";
    public static final String PRESET_RET_999999 = "RET_999999";
    public static final String PRESET_RET_FLOAT_999999 = "RET_FLOAT_999999";

    public static final String[] PRESET_LABELS = {
        "Return True (MOV W0, #1; RET)",
        "Return False (MOV W0, #0; RET)",
        "Disable Function (RET)",
        "Skip Instruction (NOP)",
        "Return 999999 Int (MOVZ/MOVK W0; RET)",
        "Return 999999.0f Float (FMOV S0; RET)",
        "Custom ARM64 Hex Bytes"
    };

    public static final String[] PRESET_KEYS = {
        PRESET_RET_TRUE,
        PRESET_RET_FALSE,
        PRESET_DISABLE_RET,
        PRESET_NOP,
        PRESET_RET_999999,
        PRESET_RET_FLOAT_999999,
        "CUSTOM"
    };

    public static class ElfSymbol {
        public final String libPath;
        public final String name;
        public final long vaddr;
        public final long fileOffset;
        public final long size;

        public ElfSymbol(String libPath, String name, long vaddr, long fileOffset, long size) {
            this.libPath = libPath;
            this.name = name;
            this.vaddr = vaddr;
            this.fileOffset = fileOffset;
            this.size = size;
        }

        public String displayLine() {
            String shortLib = libPath.contains("/") ? libPath.substring(libPath.lastIndexOf('/') + 1) : libPath;
            return String.format(Locale.US, "[0x%X] %s :: %s", fileOffset, shortLib, name);
        }
    }

    public static class StringXrefHit {
        public final String libPath;
        public final long codeFileOffset;
        public final long funcStartOffset;
        public final String matchedString;

        public StringXrefHit(String libPath, long codeFileOffset, String matchedString) {
            this(libPath, codeFileOffset, -1L, matchedString);
        }

        public StringXrefHit(String libPath, long codeFileOffset, long funcStartOffset, String matchedString) {
            this.libPath = libPath;
            this.codeFileOffset = codeFileOffset;
            this.funcStartOffset = funcStartOffset;
            this.matchedString = matchedString;
        }

        public String displayLine() {
            if (funcStartOffset >= 0 && funcStartOffset != codeFileOffset) {
                return String.format(Locale.US, "[0x%X | FUNC 0x%X] -> \"%s\"", codeFileOffset, funcStartOffset, matchedString);
            }
            return String.format(Locale.US, "[0x%X] -> \"%s\"", codeFileOffset, matchedString);
        }
    }

    public static class DisasmLine {
        public final long fileOffset;
        public final int rawInsn;
        public final String text;

        public DisasmLine(long fileOffset, int rawInsn, String text) {
            this.fileOffset = fileOffset;
            this.rawInsn = rawInsn;
            this.text = text;
        }

        public String displayLine(long highlightOffset) {
            String mark = (fileOffset == highlightOffset) ? "  <<<" : "";
            return String.format(Locale.US, "0x%06X: %s%s", fileOffset, text, mark);
        }
    }

    public static class NativePatchRule {
        public final String libPath;
        public final long fileOffset;
        public final byte[] patchBytes;
        public String label;
        public final byte[] expectedOriginalBytes;
        public boolean autoApply;

        public NativePatchRule(String libPath, long fileOffset, byte[] patchBytes, String label) {
            this(libPath, fileOffset, patchBytes, label, null, false);
        }

        public NativePatchRule(String libPath, long fileOffset, byte[] patchBytes, String label, byte[] expectedOriginalBytes) {
            this(libPath, fileOffset, patchBytes, label, expectedOriginalBytes, false);
        }

        public NativePatchRule(String libPath, long fileOffset, byte[] patchBytes, String label,
                               byte[] expectedOriginalBytes, boolean autoApply) {
            this.libPath = libPath;
            this.fileOffset = fileOffset;
            this.patchBytes = patchBytes;
            this.label = label;
            this.expectedOriginalBytes = expectedOriginalBytes;
            this.autoApply = autoApply;
        }

        public String summary() {
            String shortLib = libPath.contains("/") ? libPath.substring(libPath.lastIndexOf('/') + 1) : libPath;
            return String.format(Locale.US, "%s @ 0x%X -> %s (%s)%s",
                    shortLib, fileOffset, label, bytesToHex(patchBytes),
                    expectedOriginalBytes != null ? " [SAFE-GUARD]" : "");
        }
    }

    public static class NativeScanResult {
        public final List<String> arm64Libs = new ArrayList<>();
        public final Map<String, Long> arm64LibSizes = new LinkedHashMap<>();
        public final List<ElfSymbol> symbols = new ArrayList<>();
        public final List<String> editableAssets = new ArrayList<>();
    }

    private static class LoadSegment {
        final long pOffset;
        final long pVaddr;
        final long pFilesz;
        final int pFlags;

        LoadSegment(long pOffset, long pVaddr, long pFilesz, int pFlags) {
            this.pOffset = pOffset;
            this.pVaddr = pVaddr;
            this.pFilesz = pFilesz;
            this.pFlags = pFlags;
        }
    }

    public static byte[] getPresetBytes(String presetKey) {
        if (PRESET_RET_TRUE.equals(presetKey)) {
            return parseHexBytes("20 00 80 52 C0 03 5F D6");
        } else if (PRESET_RET_FALSE.equals(presetKey)) {
            return parseHexBytes("00 00 80 52 C0 03 5F D6");
        } else if (PRESET_DISABLE_RET.equals(presetKey)) {
            return parseHexBytes("C0 03 5F D6");
        } else if (PRESET_NOP.equals(presetKey)) {
            return parseHexBytes("1F 20 03 D5");
        } else if (PRESET_RET_999999.equals(presetKey)) {
            return parseHexBytes("E0 47 88 52 E0 01 A0 72 C0 03 5F D6");
        } else if (PRESET_RET_FLOAT_999999.equals(presetKey)) {
            return parseHexBytes("00 7E 84 52 80 2E A9 72 00 00 27 1E C0 03 5F D6");
        }
        return null;
    }

    public static byte[] parseHexBytes(String hexInput) {
        if (hexInput == null) return null;
        String clean = hexInput.replaceAll("[^0-9A-Fa-f]", "");
        if (clean.isEmpty() || (clean.length() % 2) != 0) return null;
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    public static long parseHexOffset(String offsetStr) {
        if (offsetStr == null) return -1;
        String clean = offsetStr.trim().toLowerCase(Locale.US);
        if (clean.startsWith("0x")) clean = clean.substring(2);
        clean = clean.replaceAll("[^0-9a-f]", "");
        if (clean.isEmpty()) return -1;
        try {
            return Long.parseLong(clean, 16);
        } catch (Exception e) {
            return -1;
        }
    }

    public static String bytesToHex(byte[] bytes) {
        if (bytes == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(' ');
            sb.append(String.format(Locale.US, "%02X", bytes[i] & 0xFF));
        }
        return sb.toString();
    }

    public static boolean isStandaloneSoFile(File f) {
        if (f == null || !f.exists() || !f.isFile()) return false;
        if (f.getName().toLowerCase(Locale.US).endsWith(".so")) return true;
        try (java.io.FileInputStream fis = new java.io.FileInputStream(f)) {
            byte[] m = new byte[4];
            if (fis.read(m) == 4 && m[0] == 0x7F && m[1] == 'E' && m[2] == 'L' && m[3] == 'F') return true;
        } catch (Throwable ignored) {}
        return false;
    }

    public static NativeScanResult scanNativeAndAssets(Context context, File baseOrBundle, List<File> splits) throws Exception {
        NativeScanResult result = new NativeScanResult();
        if (isStandaloneSoFile(baseOrBundle)) {
            String libPath = "lib/arm64-v8a/" + baseOrBundle.getName();
            result.arm64Libs.add(libPath);
            result.arm64LibSizes.put(libPath, baseOrBundle.length());
            if (baseOrBundle.length() <= 64L * 1024L * 1024L) {
                try (java.io.FileInputStream fis = new java.io.FileInputStream(baseOrBundle)) {
                    byte[] soBytes = readAll(fis);
                    parseElf64Symbols(libPath, soBytes, result.symbols);
                } catch (OutOfMemoryError ignored) {}
            }
            return result;
        }
        List<File> filesToInspect = new ArrayList<>();
        File tempDir = null;

        if (FileHelper.isBundleExtension(baseOrBundle.getName())) {
            tempDir = new File(context.getCacheDir(), "elfscan_" + System.currentTimeMillis());
            tempDir.mkdirs();
            try (ZipFile zf = new ZipFile(baseOrBundle)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                int idx = 0;
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    if (!e.isDirectory() && e.getName().toLowerCase(Locale.US).endsWith(".apk")) {
                        File f = new File(tempDir, (++idx) + ".apk");
                        try (InputStream is = zf.getInputStream(e); OutputStream os = new FileOutputStream(f)) {
                            byte[] buf = new byte[32768];
                            int len;
                            while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                        }
                        filesToInspect.add(f);
                    }
                }
            }
        } else {
            filesToInspect.add(baseOrBundle);
            if (splits != null) filesToInspect.addAll(splits);
        }

        try {
            for (File apk : filesToInspect) {
                try (ZipFile zf = new ZipFile(apk)) {
                    Enumeration<? extends ZipEntry> en = zf.entries();
                    while (en.hasMoreElements()) {
                        ZipEntry entry = en.nextElement();
                        if (entry.isDirectory()) continue;
                        String name = entry.getName();
                        String lower = name.toLowerCase(Locale.US);

                        if (name.startsWith("lib/arm64-v8a/") && name.endsWith(".so")) {
                            if (!result.arm64Libs.contains(name)) result.arm64Libs.add(name);
                            long sz = entry.getSize();
                            result.arm64LibSizes.put(name, sz > 0 ? sz : 0L);
                            // Parse symbols during initial scan for <= 64MB libs (larger libs like 120MB libUE4 parsed on-demand to prevent OOM!)
                            if (sz > 64 && sz <= 64L * 1024L * 1024L && !isSdkOrUtilityLib(name)) {
                                try {
                                    byte[] soBytes = readAll(zf.getInputStream(entry));
                                    parseElf64Symbols(name, soBytes, result.symbols);
                                } catch (OutOfMemoryError ignored) {}
                            }
                        } else if ((lower.startsWith("assets/") || lower.startsWith("res/raw/"))
                                && (lower.endsWith(".json") || lower.endsWith(".xml")
                                || lower.endsWith(".plist") || lower.endsWith(".cfg")
                                || lower.endsWith(".ini") || lower.endsWith(".txt") || lower.endsWith(".lua"))
                                && entry.getSize() > 0 && entry.getSize() <= 15 * 1024 * 1024) {
                            if (!result.editableAssets.contains(name)) result.editableAssets.add(name);
                        }
                    }
                } catch (Exception ignored) {}
            }
        } finally {
            if (tempDir != null) {
                File[] fs = tempDir.listFiles();
                if (fs != null) for (File f : fs) f.delete();
                tempDir.delete();
            }
        }

        Collections.sort(result.arm64Libs, (a, b) -> {
            long sa = result.arm64LibSizes.containsKey(a) ? result.arm64LibSizes.get(a) : 0L;
            long sb = result.arm64LibSizes.containsKey(b) ? result.arm64LibSizes.get(b) : 0L;
            int pa = scoreGameLibrary(a, sa);
            int pb = scoreGameLibrary(b, sb);
            if (pa != pb) return Integer.compare(pb, pa);
            return Long.compare(sb, sa);
        });
        Collections.sort(result.editableAssets);
        Collections.sort(result.symbols, (a, b) -> {
            boolean aJni = a.name.startsWith("Java_");
            boolean bJni = b.name.startsWith("Java_");
            if (aJni != bJni) return aJni ? -1 : 1;
            return a.name.compareToIgnoreCase(b.name);
        });
        return result;
    }

    public static List<StringXrefHit> scanStringXrefs(String libPath, byte[] data, String keywordCsv) {
        return scanStringXrefsAdvanced(libPath, data, keywordCsv, false, 600);
    }

    /**
     * v7.1 Ultra High-Accuracy ARM64 String XREF Engine:
     *  - Word-boundary & CamelCase token matching (zero false positives like allocator/Audience/StopRoutine)
     *  - Filters compiler/LLVM/Voice-SDK/obfuscated noise strings BEFORE adding to lookup table
     *  - Supports up to 6,000 matched strings across huge 100MB+ .so binaries
     *  - Resolves ADRP+ADD (up to 6-instruction scheduling gap) AND PC-relative ADR instructions
     *  - Deduplicates repeated string spam (max 3 XREFs per identical string) & finds enclosing Function Start!
     */
    public static List<StringXrefHit> scanStringXrefsAdvanced(
            String libPath, byte[] data, String keywordCsv, boolean strictWordBoundary, int maxTotalHits
    ) {
        List<StringXrefHit> hits = new ArrayList<>();
        if (data == null || data.length < 64 || keywordCsv == null || keywordCsv.trim().isEmpty()) return hits;
        if (!isValidArm64Elf(data)) return hits;

        String[] rawKeys = keywordCsv.toLowerCase(Locale.US).split(",");
        List<String> keys = new ArrayList<>();
        for (String k : rawKeys) {
            String t = k.trim();
            if (t.length() >= 2) keys.add(t);
        }
        if (keys.isEmpty()) return hits;

        List<LoadSegment> loads = parseLoadSegments(data);
        if (loads.isEmpty()) return hits;

        Map<Long, String> targetStrings = new HashMap<>();
        int maxStrings = 6000;
        int start = -1;
        for (int i = 0; i < data.length; i++) {
            int b = data[i] & 0xFF;
            if (b >= 0x20 && b <= 0x7E) {
                if (start < 0) start = i;
            } else {
                if (b == 0 && start >= 0) {
                    int len = i - start;
                    if (len >= 3 && len <= 96) {
                        String s = new String(data, start, len, StandardCharsets.US_ASCII);
                        if (!isNoiseString(s)) {
                            for (String k : keys) {
                                boolean matched = strictWordBoundary
                                        ? matchesSmartKeyword(s, k)
                                        : (k.length() <= 4 ? matchesSmartKeyword(s, k) : s.toLowerCase(Locale.US).contains(k));
                                if (matched) {
                                    long va = fileOffsetToVaddr(start, loads);
                                    if (va >= 0 && targetStrings.size() < maxStrings) {
                                        targetStrings.put(va, s);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                start = -1;
            }
        }
        if (targetStrings.isEmpty()) return hits;

        Map<String, Integer> perStringCount = new HashMap<>();
        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        for (LoadSegment seg : loads) {
            if ((seg.pFlags & 1) == 0) continue; // executable .text segments only
            long segStart = seg.pOffset;
            long segEnd = Math.min(data.length, seg.pOffset + seg.pFilesz);
            int count = (int) ((segEnd - segStart) / 4);
            for (int idx = 0; idx < count; idx++) {
                int pos = (int) (segStart + (long) idx * 4);
                int insn = buf.getInt(pos);
                long pc = seg.pVaddr + (long) idx * 4;

                // Pattern 1: ADRP Xd, page + ADD Xd, Xd, #imm12 (up to 6 insns apart)
                if ((insn & 0x9F000000) == 0x90000000) {
                    long immlo = (insn >>> 29) & 0x3L;
                    long immhi = (insn >>> 5) & 0x7FFFFL;
                    long imm = (immhi << 2) | immlo;
                    if ((imm & (1L << 20)) != 0) imm -= (1L << 21);
                    long page = (pc & ~0xFFFL) + (imm << 12);
                    int rd = insn & 0x1F;

                    for (int j = 1; j <= 6 && (idx + j) < count; j++) {
                        int ni = buf.getInt(pos + j * 4);
                        if ((ni & 0xFFC00000) == 0x91000000 && ((ni >>> 5) & 0x1F) == rd) {
                            long tgtVa = page + ((ni >>> 10) & 0xFFFL);
                            String matched = targetStrings.get(tgtVa);
                            if (matched != null) {
                                int seen = perStringCount.containsKey(matched) ? perStringCount.get(matched) : 0;
                                if (seen < 3) {
                                    perStringCount.put(matched, seen + 1);
                                    long funcStart = findEnclosingFunctionStart(buf, segStart, pos);
                                    hits.add(new StringXrefHit(libPath, pos, funcStart, matched));
                                    if (hits.size() >= maxTotalHits) return hits;
                                }
                            }
                            break;
                        }
                        // Stop lookahead if rd is overwritten by another instruction
                        if ((ni & 0x1F) == rd && ((ni & 0x9F000000) == 0x90000000 || (ni & 0x7F000000) == 0x52000000)) {
                            break;
                        }
                    }
                }
                // Pattern 2: ADR Xd, #imm21 (short-range PC-relative string address)
                else if ((insn & 0x9F000000) == 0x10000000) {
                    long immlo = (insn >>> 29) & 0x3L;
                    long immhi = (insn >>> 5) & 0x7FFFFL;
                    long imm = (immhi << 2) | immlo;
                    if ((imm & (1L << 20)) != 0) imm -= (1L << 21);
                    long tgtVa = pc + imm;
                    String matched = targetStrings.get(tgtVa);
                    if (matched != null) {
                        int seen = perStringCount.containsKey(matched) ? perStringCount.get(matched) : 0;
                        if (seen < 3) {
                            perStringCount.put(matched, seen + 1);
                            long funcStart = findEnclosingFunctionStart(buf, segStart, pos);
                            hits.add(new StringXrefHit(libPath, pos, funcStart, matched));
                            if (hits.size() >= maxTotalHits) return hits;
                        }
                    }
                }
            }
        }
        return hits;
    }

    public static long findEnclosingFunctionStart(ByteBuffer buf, long segStart, long hitOff) {
        long minOff = Math.max(segStart, hitOff - 96L * 4L);
        for (long off = hitOff; off >= minOff; off -= 4) {
            int i = buf.getInt((int) off);
            // PACIASP (0xD503233F) or STP X29, X30, [SP, #-imm]! or STP X?, X?, [SP, #-imm]!
            if (i == 0xD503233F) return off;
            if ((i & 0xFFC003E0) == 0xA98003E0) {
                int rt = i & 31;
                int rt2 = (i >>> 10) & 31;
                // Standard callee-saved prologue (X19..X30)
                if (rt >= 19 || rt2 >= 19) return off;
            }
            // SUB SP, SP, #imm followed by STP to SP
            if ((i & 0xFF0003FF) == 0xD10003FF && off + 4 <= hitOff) {
                int next = buf.getInt((int) (off + 4));
                if ((next & 0xFFC003E0) == 0xA90003E0) return off;
            }
        }
        return -1L;
    }

    public static List<DisasmLine> disassembleWindow(byte[] data, long centerOffset, int beforeCount, int afterCount) {
        List<DisasmLine> lines = new ArrayList<>();
        if (data == null || data.length < 4 || centerOffset < 0) return lines;
        long alignedCenter = centerOffset & ~3L;
        long startOff = Math.max(0, alignedCenter - (long) beforeCount * 4);
        long endOff = Math.min(data.length - 4, alignedCenter + (long) afterCount * 4);

        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        for (long off = startOff; off <= endOff; off += 4) {
            int insn = buf.getInt((int) off);
            lines.add(new DisasmLine(off, insn, decodeArm64Insn(insn, off)));
        }
        return lines;
    }

    public static String decodeArm64Insn(int i, long off) {
        if (i == 0xD65F03C0) return "RET";
        if (i == 0xD503201F) return "NOP";
        if ((i & 0xFFC003E0) == 0xA98003E0) {
            return String.format(Locale.US, "STP X%d, X%d, [SP, #-...]!  [FUNC]", i & 31, (i >>> 10) & 31);
        }
        if ((i & 0x7C000000) == 0x14000000) {
            String op = ((i >>> 31) != 0) ? "BL" : "B";
            long imm = i & 0x03FFFFFFL;
            if ((imm & (1L << 25)) != 0) imm -= (1L << 26);
            return String.format(Locale.US, "%s 0x%X", op, off + imm * 4);
        }
        if ((i & 0xFF000010) == 0x54000000) {
            String[] conds = {"EQ","NE","CS","CC","MI","PL","VS","VC","HI","LS","GE","LT","GT","LE","AL","NV"};
            long imm = (i >>> 5) & 0x7FFFFL;
            if ((imm & (1L << 18)) != 0) imm -= (1L << 19);
            return String.format(Locale.US, "B.%s 0x%X", conds[i & 15], off + imm * 4);
        }
        if ((i & 0x7E000000) == 0x34000000) {
            String op = (((i >>> 24) & 1) != 0) ? "CBNZ" : "CBZ";
            String reg = (((i >>> 31) != 0) ? "X" : "W") + (i & 31);
            long imm = (i >>> 5) & 0x7FFFFL;
            if ((imm & (1L << 18)) != 0) imm -= (1L << 19);
            return String.format(Locale.US, "%s %s, 0x%X", op, reg, off + imm * 4);
        }
        if ((i & 0x7E000000) == 0x36000000) {
            String op = (((i >>> 24) & 1) != 0) ? "TBNZ" : "TBZ";
            int bit = (((i >>> 31) & 1) << 5) | ((i >>> 19) & 31);
            String reg = (((i >>> 31) != 0) ? "X" : "W") + (i & 31);
            long imm = (i >>> 5) & 0x3FFFL;
            if ((imm & (1L << 13)) != 0) imm -= (1L << 14);
            return String.format(Locale.US, "%s %s, #%d, 0x%X", op, reg, bit, off + imm * 4);
        }
        if ((i & 0xFF20FC07) == 0x1E202000) {
            String sz = (((i >>> 22) & 1) != 0) ? "D" : "S";
            boolean isZero = (((i >>> 3) & 1) != 0);
            return String.format(Locale.US, "FCMP %s%d, %s", sz, (i >>> 5) & 31, isZero ? "#0.0" : (sz + ((i >>> 16) & 31)));
        }
        if ((i & 0xFF20FC00) == 0x1E203800) {
            String sz = (((i >>> 22) & 1) != 0) ? "D" : "S";
            return String.format(Locale.US, "FSUB %s%d, %s%d, %s%d  [SUB]", sz, i & 31, sz, (i >>> 5) & 31, sz, (i >>> 16) & 31);
        }
        if ((i & 0xFF20FC00) == 0x1E202800) {
            String sz = (((i >>> 22) & 1) != 0) ? "D" : "S";
            return String.format(Locale.US, "FADD %s%d, %s%d, %s%d", sz, i & 31, sz, (i >>> 5) & 31, sz, (i >>> 16) & 31);
        }
        if ((i & 0xFFC00000) == 0xBD400000) {
            return String.format(Locale.US, "LDR S%d, [X%d, #0x%X]", i & 31, (i >>> 5) & 31, ((i >>> 10) & 0xFFF) * 4);
        }
        if ((i & 0xFFC00000) == 0xBD000000) {
            return String.format(Locale.US, "STR S%d, [X%d, #0x%X]  [WRITE]", i & 31, (i >>> 5) & 31, ((i >>> 10) & 0xFFF) * 4);
        }
        if ((i & 0xFFC00000) == 0x39400000) {
            return String.format(Locale.US, "LDRB W%d, [X%d, #0x%X]", i & 31, (i >>> 5) & 31, (i >>> 10) & 0xFFF);
        }
        if ((i & 0xFFC00000) == 0x39000000) {
            return String.format(Locale.US, "STRB W%d, [X%d, #0x%X]  [FLAG]", i & 31, (i >>> 5) & 31, (i >>> 10) & 0xFFF);
        }
        if ((i & 0xFFC00000) == 0xF9400000) {
            return String.format(Locale.US, "LDR X%d, [X%d, #0x%X]", i & 31, (i >>> 5) & 31, ((i >>> 10) & 0xFFF) * 8);
        }
        if ((i & 0x7F800000) == 0x52800000) {
            return String.format(Locale.US, "MOVZ W%d, #0x%X", i & 31, (i >>> 5) & 0xFFFF);
        }
        if ((i & 0x9F000000) == 0x90000000) {
            return String.format(Locale.US, "ADRP X%d, ...", i & 31);
        }
        return String.format(Locale.US, "RAW 0x%08X", i);
    }

    public static byte[] readEntryFromBundle(Context context, File baseOrBundle, List<File> splits, String targetEntryPath) throws Exception {
        if (isStandaloneSoFile(baseOrBundle)) {
            try (java.io.FileInputStream fis = new java.io.FileInputStream(baseOrBundle)) {
                return readAll(fis);
            }
        }
        if (FileHelper.isBundleExtension(baseOrBundle.getName())) {
            File tempDir = new File(context.getCacheDir(), "assetread_" + System.currentTimeMillis());
            tempDir.mkdirs();
            try (ZipFile zf = new ZipFile(baseOrBundle)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                int idx = 0;
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    if (!e.isDirectory() && e.getName().toLowerCase(Locale.US).endsWith(".apk")) {
                        File f = new File(tempDir, (++idx) + ".apk");
                        try (InputStream is = zf.getInputStream(e); OutputStream os = new FileOutputStream(f)) {
                            byte[] buf = new byte[32768];
                            int len;
                            while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                        }
                        byte[] found = readSingleZipEntry(f, targetEntryPath);
                        if (found != null) return found;
                    }
                }
            } finally {
                File[] fs = tempDir.listFiles();
                if (fs != null) for (File f : fs) f.delete();
                tempDir.delete();
            }
            return null;
        }

        byte[] baseHit = readSingleZipEntry(baseOrBundle, targetEntryPath);
        if (baseHit != null) return baseHit;
        if (splits != null) {
            for (File sp : splits) {
                byte[] hit = readSingleZipEntry(sp, targetEntryPath);
                if (hit != null) return hit;
            }
        }
        return null;
    }

    private static byte[] readSingleZipEntry(File apk, String entryPath) {
        try (ZipFile zf = new ZipFile(apk)) {
            ZipEntry e = zf.getEntry(entryPath);
            if (e != null) return readAll(zf.getInputStream(e));
        } catch (Exception ignored) {}
        return null;
    }

    public static int applyNativePatches(byte[] soBytes, List<NativePatchRule> rules) {
        return applyNativePatchesWithLog(soBytes, rules, null);
    }

    public static int applyNativePatchesWithLog(byte[] soBytes, List<NativePatchRule> rules, List<String> verifyLogs) {
        if (soBytes == null || rules == null || rules.isEmpty()) return 0;
        int applied = 0;
        for (NativePatchRule rule : rules) {
            if (rule.patchBytes == null || rule.patchBytes.length == 0) continue;
            if (rule.fileOffset < 0 || rule.fileOffset + rule.patchBytes.length > soBytes.length) continue;
            byte[] oldBytes = new byte[rule.patchBytes.length];
            System.arraycopy(soBytes, (int) rule.fileOffset, oldBytes, 0, oldBytes.length);
            if (rule.expectedOriginalBytes != null && rule.expectedOriginalBytes.length == oldBytes.length) {
                boolean match = true;
                for (int k = 0; k < oldBytes.length; k++) {
                    if (oldBytes[k] != rule.expectedOriginalBytes[k]) { match = false; break; }
                }
                if (!match) {
                    if (verifyLogs != null) {
                        verifyLogs.add(String.format(Locale.US, "0x%X: [SKIPPED SAFE MISMATCH] found [%s], expected [%s]",
                                rule.fileOffset, bytesToHex(oldBytes), bytesToHex(rule.expectedOriginalBytes)));
                    }
                    continue;
                }
            }
            System.arraycopy(rule.patchBytes, 0, soBytes, (int) rule.fileOffset, rule.patchBytes.length);
            applied++;
            if (verifyLogs != null) {
                verifyLogs.add(String.format(Locale.US, "0x%X: [%s] -> [%s]",
                        rule.fileOffset, bytesToHex(oldBytes), bytesToHex(rule.patchBytes)));
            }
        }
        return applied;
    }

    private static boolean isValidArm64Elf(byte[] data) {
        if (data == null || data.length < 64) return false;
        if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return false;
        if (data[4] != 2 || data[5] != 1) return false;
        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        return (buf.getShort(18) & 0xFFFF) == 183;
    }

    private static List<LoadSegment> parseLoadSegments(byte[] data) {
        List<LoadSegment> loads = new ArrayList<>();
        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        long ePhoff = buf.getLong(32);
        int ePhentsize = buf.getShort(54) & 0xFFFF;
        int ePhnum = buf.getShort(56) & 0xFFFF;
        if (ePhoff > 0 && ePhentsize >= 56 && ePhnum > 0) {
            for (int i = 0; i < ePhnum; i++) {
                long off = ePhoff + (long) i * ePhentsize;
                if (off + 56 > data.length) break;
                int pType = buf.getInt((int) off);
                if (pType == 1) {
                    int pFlags = buf.getInt((int) off + 4);
                    long pOffset = buf.getLong((int) off + 8);
                    long pVaddr = buf.getLong((int) off + 16);
                    long pFilesz = buf.getLong((int) off + 32);
                    loads.add(new LoadSegment(pOffset, pVaddr, pFilesz, pFlags));
                }
            }
        }
        return loads;
    }

    public static void parseElf64Symbols(String libPath, byte[] data, List<ElfSymbol> outSymbols) {
        if (!isValidArm64Elf(data)) return;
        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        long eShoff = buf.getLong(40);
        int eShentsize = buf.getShort(58) & 0xFFFF;
        int eShnum = buf.getShort(60) & 0xFFFF;

        List<LoadSegment> loads = parseLoadSegments(data);
        if (eShoff <= 0 || eShentsize < 64 || eShnum <= 0) return;

        Map<String, ElfSymbol> unique = new LinkedHashMap<>();

        for (int i = 0; i < eShnum; i++) {
            long shPos = eShoff + (long) i * eShentsize;
            if (shPos + 64 > data.length) break;
            int shType = buf.getInt((int) shPos + 4);
            if (shType != 2 && shType != 11) continue;

            long symOffset = buf.getLong((int) shPos + 24);
            long symSize = buf.getLong((int) shPos + 32);
            int strTabIdx = buf.getInt((int) shPos + 40);
            long symEntSize = buf.getLong((int) shPos + 56);
            if (symEntSize < 24 || strTabIdx < 0 || strTabIdx >= eShnum) continue;

            long strShPos = eShoff + (long) strTabIdx * eShentsize;
            if (strShPos + 64 > data.length) continue;
            long strOffset = buf.getLong((int) strShPos + 24);
            long strSize = buf.getLong((int) strShPos + 32);
            if (strOffset < 0 || strOffset + strSize > data.length) continue;

            long count = symSize / symEntSize;
            for (long s = 0; s < count; s++) {
                long entPos = symOffset + s * symEntSize;
                if (entPos + 24 > data.length) break;

                int stName = buf.getInt((int) entPos);
                int stInfo = data[(int) entPos + 4] & 0xFF;
                int stShndx = buf.getShort((int) entPos + 6) & 0xFFFF;
                long stValue = buf.getLong((int) entPos + 8);
                long stSize = buf.getLong((int) entPos + 16);

                int symType = stInfo & 0x0F;
                if (symType != 2 || stShndx == 0 || stValue == 0) continue;

                String name = readCString(data, (int) (strOffset + stName), (int) (strOffset + strSize));
                if (name == null || name.length() < 4) continue;
                if (!isUsefulSymbolName(name)) continue;

                long fileOff = vaddrToFileOffset(stValue, loads);
                if (fileOff < 0 || fileOff + 4 > data.length) continue;

                if (!unique.containsKey(name) && unique.size() < 2000) {
                    unique.put(name, new ElfSymbol(libPath, name, stValue, fileOff, stSize));
                }
            }
        }
        outSymbols.addAll(unique.values());
    }

    private static boolean isUsefulSymbolName(String name) {
        if (name == null || name.length() < 4 || isNoiseString(name)) return false;
        if (name.startsWith("Java_")) return true;
        if (name.startsWith("il2cpp_") || name.startsWith("mono_")) return true;
        for (String[] cat : OFFSET_CATEGORIES) {
            for (String kw : cat[1].split(",")) {
                if (matchesSmartKeyword(name, kw.trim())) return true;
            }
        }
        return false;
    }

    private static long vaddrToFileOffset(long vaddr, List<LoadSegment> loads) {
        for (LoadSegment seg : loads) {
            if (vaddr >= seg.pVaddr && vaddr < seg.pVaddr + seg.pFilesz) {
                return (vaddr - seg.pVaddr) + seg.pOffset;
            }
        }
        return vaddr;
    }

    public static long fileOffsetToRuntimeVaddr(byte[] soBytes, long fileOffset) {
        if (!isValidArm64Elf(soBytes)) return fileOffset;
        List<LoadSegment> loads = parseLoadSegments(soBytes);
        long va = fileOffsetToVaddr(fileOffset, loads);
        return va >= 0 ? va : fileOffset;
    }

    private static long fileOffsetToVaddr(long fileOff, List<LoadSegment> loads) {
        for (LoadSegment seg : loads) {
            if (fileOff >= seg.pOffset && fileOff < seg.pOffset + seg.pFilesz) {
                return (fileOff - seg.pOffset) + seg.pVaddr;
            }
        }
        return -1;
    }

    private static String readCString(byte[] data, int start, int limit) {
        if (start < 0 || start >= limit || start >= data.length) return null;
        int end = start;
        int max = Math.min(limit, Math.min(data.length, start + 220));
        while (end < max && data[end] != 0) end++;
        if (end == start) return null;
        return new String(data, start, end - start, StandardCharsets.UTF_8);
    }

    private static byte[] readAll(InputStream is) throws Exception {
        try (InputStream in = is) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int len;
            while ((len = in.read(buf)) > 0) bos.write(buf, 0, len);
            return bos.toByteArray();
        }
    }

    // ==================== v5.0 Pro ARM64 SMART ASM BUILDER ====================

    public static byte[] encodeReturnInt32(int value) {
        int lo = value & 0xFFFF;
        int hi = (value >>> 16) & 0xFFFF;
        ByteBuffer bb = ByteBuffer.allocate(hi != 0 ? 12 : 8).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt(0x52800000 | (lo << 5));
        if (hi != 0) {
            bb.putInt(0x72A00000 | (hi << 5));
        }
        bb.putInt(0xD65F03C0);
        return bb.array();
    }

    public static byte[] encodeReturnFloat(float value) {
        int bits = Float.floatToRawIntBits(value);
        int lo = bits & 0xFFFF;
        int hi = (bits >>> 16) & 0xFFFF;
        ByteBuffer bb = ByteBuffer.allocate(hi != 0 ? 16 : 12).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt(0x52800000 | (lo << 5));
        if (hi != 0) {
            bb.putInt(0x72A00000 | (hi << 5));
        }
        bb.putInt(0x1E270000);
        bb.putInt(0xD65F03C0);
        return bb.array();
    }

    public static byte[] encodeBranch(long fromOffset, long toOffset) {
        if ((fromOffset & 3L) != 0 || (toOffset & 3L) != 0) return null;
        long diff = (toOffset - fromOffset) >> 2;
        if (diff < -(1L << 25) || diff >= (1L << 25)) return null;
        int insn = 0x14000000 | ((int) (diff & 0x03FFFFFFL));
        return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(insn).array();
    }

    public static byte[] encodeNopSlide(int count) {
        int c = Math.max(1, Math.min(32, count));
        ByteBuffer bb = ByteBuffer.allocate(c * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < c; i++) bb.putInt(0xD503201F);
        return bb.array();
    }

    public static String formatHexDump(byte[] data, int startOffset, int maxBytes) {
        if (data == null || data.length == 0) return "(empty file)";
        int start = Math.max(0, Math.min(startOffset, data.length - 1));
        start = start & ~0xF;
        int end = Math.min(data.length, start + Math.max(256, maxBytes));
        StringBuilder sb = new StringBuilder();
        sb.append(String.format(Locale.US, "File Size: %s (%d bytes) | Showing 0x%08X .. 0x%08X\n",
                FileHelper.formatSize(data.length), data.length, start, end));
        sb.append("OFFSET    | 00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F | ASCII\n");
        sb.append("----------+-------------------------------------------------+-----------------\n");
        for (int off = start; off < end; off += 16) {
            sb.append(String.format(Locale.US, "%08X  | ", off));
            StringBuilder ascii = new StringBuilder();
            for (int j = 0; j < 16; j++) {
                if (j == 8) sb.append(' ');
                if (off + j < end) {
                    int b = data[off + j] & 0xFF;
                    sb.append(String.format(Locale.US, "%02X ", b));
                    ascii.append((b >= 32 && b < 127) ? (char) b : '.');
                } else {
                    sb.append("   ");
                    ascii.append(' ');
                }
            }
            sb.append("| ").append(ascii).append('\n');
        }
        if (end < data.length) {
            sb.append("\n... Use 'Jump To Offset' to inspect further bytes ...");
        }
        return sb.toString();
    }

    public static List<ApkEntryInfo> listAllEntries(Context context, File baseOrBundle, List<File> splits) throws Exception {
        if (isStandaloneSoFile(baseOrBundle)) {
            List<ApkEntryInfo> single = new ArrayList<>();
            single.add(new ApkEntryInfo("lib/arm64-v8a/" + baseOrBundle.getName(), baseOrBundle.length(), baseOrBundle.length(), true));
            return single;
        }
        LinkedHashMap<String, ApkEntryInfo> map = new LinkedHashMap<>();
        File tmpDir = new File(context.getCacheDir(), "apk_entries_tmp");
        if (!tmpDir.exists()) tmpDir.mkdirs();
        List<File> apks = new ArrayList<>();
        try {
            String lower = baseOrBundle.getName().toLowerCase(Locale.US);
            if (lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm")) {
                try (ZipFile bundle = new ZipFile(baseOrBundle)) {
                    Enumeration<? extends ZipEntry> en = bundle.entries();
                    int idx = 0;
                    while (en.hasMoreElements()) {
                        ZipEntry ze = en.nextElement();
                        if (!ze.isDirectory() && ze.getName().toLowerCase(Locale.US).endsWith(".apk")) {
                            File ext = new File(tmpDir, "e_" + (idx++) + ".apk");
                            try (InputStream is = bundle.getInputStream(ze);
                                 OutputStream os = new FileOutputStream(ext)) {
                                byte[] buf = new byte[32768];
                                int len;
                                while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                            }
                            apks.add(ext);
                        }
                    }
                }
            } else {
                apks.add(baseOrBundle);
                if (splits != null) {
                    for (File s : splits) {
                        if (s != null && s.exists()) apks.add(s);
                    }
                }
            }

            for (File apk : apks) {
                try (ZipFile zf = new ZipFile(apk)) {
                    Enumeration<? extends ZipEntry> en = zf.entries();
                    while (en.hasMoreElements()) {
                        ZipEntry e = en.nextElement();
                        if (e.isDirectory()) continue;
                        String path = e.getName();
                        if (!map.containsKey(path)) {
                            map.put(path, new ApkEntryInfo(
                                    path, e.getCompressedSize(), e.getSize(),
                                    e.getMethod() == ZipEntry.STORED));
                        }
                    }
                }
            }
        } finally {
            File[] fs = tmpDir.listFiles();
            if (fs != null) for (File f : fs) f.delete();
            tmpDir.delete();
        }
        List<ApkEntryInfo> out = new ArrayList<>(map.values());
        Collections.sort(out, (a, b) -> a.path.compareToIgnoreCase(b.path));
        return out;
    }


    // ==================== v6.0 ULTRA: CATEGORIZED OFFSET DUMPER, AOB SCANNER & SAFE PATCH PREVIEW ====================

    public static class CategorizedOffsetHit {
        public final String category;
        public final String source; // "SYM", "XREF", "UE4"
        public final String libPath;
        public final long fileOffset;
        public final long funcStartOffset;
        public final String name;

        public CategorizedOffsetHit(String category, String source, String libPath, long fileOffset, String name) {
            this(category, source, libPath, fileOffset, -1L, name);
        }

        public CategorizedOffsetHit(String category, String source, String libPath, long fileOffset, long funcStartOffset, String name) {
            this.category = category;
            this.source = source;
            this.libPath = libPath;
            this.fileOffset = fileOffset;
            this.funcStartOffset = funcStartOffset;
            this.name = name;
        }

        public String displayLine() {
            if (funcStartOffset >= 0 && funcStartOffset != fileOffset) {
                return String.format(Locale.US, "[%s | %s] 0x%X (FUNC 0x%X) -> %s",
                        category, source, fileOffset, funcStartOffset, name);
            }
            return String.format(Locale.US, "[%s | %s] 0x%X -> %s", category, source, fileOffset, name);
        }
    }

    public static class AobHit {
        public final String libPath;
        public final long fileOffset;
        public final String decodedInsn;

        public AobHit(String libPath, long fileOffset, String decodedInsn) {
            this.libPath = libPath;
            this.fileOffset = fileOffset;
            this.decodedInsn = decodedInsn;
        }

        public String displayLine() {
            return String.format(Locale.US, "[0x%X] %s", fileOffset, decodedInsn);
        }
    }

    // Clean, unambiguous gameplay & security keywords (matched via smart CamelCase/word-boundary tokens!)
    public static final String[][] OFFSET_CATEGORIES = {
        {"Player & Location", "player,position,location,coords,coordinate,transform,teleport,camera,gravity,jump,spawn,movement,velocity,localplayer,bone,skeleton,head,pelvis"},
        {"Gun & Combat", "weapon,firearm,ammo,recoil,firerate,damage,reload,bullet,shoot,crosshair,spread,magazine,hitmark,headshot,melee,grenade,scope"},
        {"Health & Survival", "health,maxhp,curhp,playerhp,armor,shield,godmode,immortal,invincible,dead,death,driver down,head_hit,stamina,revive,heal,medkit,bandage"},
        {"Car & Vehicle", "vehicle,speed,fuel,nitro,torque,throttle,boost,wheel,suspension,out of fuel,out_of_fuel,horsepower,acceleration,drift,turbo"},
        {"Skins & Economy", "skin,unlock,unlocked,cosmetic,outfit,coin,coins,gem,gems,diamond,vip,premium,ispro,proversion,shop,money,gold,currency,purchase,adfree,not enough,insufficient"},
        {"Anti-Cheat & Security", "root,frida,magisk,ptrace,debugger,tamper,signature,integrity,pinning,cheat,emulator,xposed,hookdetect,anogs,tersafe"}
    };

    private static final String[] SDK_UTILITY_LIB_HINTS = {
        "antsvoice", "voice", "gcloudvoice", "anogs", "anort", "tersafe", "tprt",
        "roosternn", "roosterplugin", "tbluedata", "tdatamaster", "signer", "hdmpve",
        "crash", "bugly", "firebase", "conscrypt", "c++_shared", "sqlite", "ffmpeg",
        "curl", "ssl", "crypto", "fmod", "wwise", "openal", "protobuf", "mmkv", "xlog",
        "detormem", "ads", "admob", "applovin", "ironsource", "vungle", "pangle",
        "mbridge", "bigo", "moloco", "agora", "webrtc", "zlib", "png", "jpeg", "webp",
        "freetype", "harfbuzz", "icu"
    };

    public static boolean isSdkOrUtilityLib(String libPathOrName) {
        if (libPathOrName == null) return false;
        String lower = libPathOrName.toLowerCase(Locale.US);
        int slash = lower.lastIndexOf('/');
        String shortName = slash >= 0 ? lower.substring(slash + 1) : lower;
        if (shortName.equals("libil2cpp.so") || shortName.equals("libgame.so")
                || shortName.equals("libue4.so") || shortName.equals("libunreal.so")
                || shortName.equals("libunity.so") || shortName.equals("libgodot_android.so")
                || shortName.equals("libapp.so") || shortName.equals("libmain.so")
                || shortName.equals("libcocos2dcpp.so") || shortName.equals("libcocos2dlua.so")
                || shortName.equals("libminecraftpe.so")) {
            return false;
        }
        for (String hint : SDK_UTILITY_LIB_HINTS) {
            if (shortName.contains(hint)) return true;
        }
        return false;
    }

    public static int scoreGameLibrary(String libPath, long sizeBytes) {
        if (libPath == null) return 0;
        String lower = libPath.toLowerCase(Locale.US);
        int slash = lower.lastIndexOf('/');
        String shortName = slash >= 0 ? lower.substring(slash + 1) : lower;

        // Tier 1: Primary Game Engine Binaries
        if (shortName.equals("libil2cpp.so")) return 1000;
        if (shortName.equals("libue4.so") || shortName.equals("libunreal.so")) return 990;
        if (shortName.equals("libgame.so")) return 980;
        if (shortName.equals("libminecraftpe.so")) return 975;
        if (shortName.equals("libgodot_android.so")) return 970;
        if (shortName.equals("libcocos2dcpp.so") || shortName.equals("libcocos2dlua.so")) return 960;
        if (shortName.equals("libapp.so")) return 940;
        if (shortName.equals("libmain.so")) return 920;
        if (shortName.equals("libunity.so")) return 880;

        // Tier 3: Explicitly demote SDK/Voice/Anti-Cheat/Utility libraries
        if (isSdkOrUtilityLib(shortName)) {
            if (shortName.contains("anogs") || shortName.contains("anort") || shortName.contains("tersafe")) return 120;
            return 50;
        }

        // Tier 2: Unknown custom game library — score by size (larger = more likely main game logic)
        int sizeBonus = (int) Math.min(300L, sizeBytes / (512L * 1024L));
        return 400 + sizeBonus;
    }

    public static boolean isNoiseString(String s) {
        if (s != null) {
            if (s.contains("icu_53") || s.contains("icu_5") || s.endsWith("_53")
                    || s.contains("5physx") || s.contains("PxVehicle") || s.contains("PxCloth")
                    || s.contains("PxRigidBody") || s.contains("physx3_debugger")
                    || s.startsWith("FT_") || s.startsWith("TT_") || s.startsWith("ZSTD_")
                    || s.startsWith("EC_POINT_") || s.startsWith("ec_GF") || s.startsWith("EC_KEY_")
                    || s.startsWith("SHA_") || s.startsWith("SHA1_") || s.startsWith("SHA256_")
                    || s.startsWith("SHA384_") || s.startsWith("SHA512_")
                    || s.startsWith("MD4_") || s.startsWith("MD5_") || s.startsWith("RIPEMD160_")
                    || s.startsWith("PEM_") || s.startsWith("SSL_") || s.startsWith("EVP_")
                    || s.startsWith("ASN1_") || s.startsWith("OCSP_") || s.startsWith("PKCS7_")
                    || s.startsWith("X509_") || s.startsWith("dtls1_")
                    || s.startsWith("i2d_") || s.startsWith("d2i_")
                    || s.startsWith("Curl_") || s.startsWith("png_") || s.startsWith("hb_")
                    || s.contains("hb_font") || s.contains("hb_glyph")
                    || s.contains("vraudio") || s.startsWith("pffft_") || s.startsWith("umtx_")
                    || s.startsWith("ucnv_") || s.startsWith("uprv_")
                    || s.startsWith("unorm2_") || s.startsWith("udata_") || s.startsWith("ucol_")
                    || s.contains("_ZN3ion") || s.contains("MediaPlayer14")
                    || s.contains("HeadsetReceiver") || s.contains("CurrencyMap")
                    || s.contains("CurrencyPlurals") || s.contains("CurrencyMeta")
                    || s.contains("CurrencyUnitPatterns") || s.contains("currencyNumericCodes")
                    || s.contains("TableView.Header") || s.contains("Common/ColumnHeader")
                    || s.contains("Common/LastColumnHeader") || s.contains("Common/HeaderSplitter")
                    || s.contains("Common/TableViewHeader") || s.contains("EditableText.Composition")
                    || s.equals("SHeadingBlock") || s.equals("STableColumnHeader")
                    || s.equals("ToolBar.Heading") || s.equals("Menu.Heading")
                    || s.equals("Header.Pre") || s.equals("Header.Post")
                    || s.equals("compute_allocation") || s.equals("spreading_decision")
                    || s.startsWith("engine_unlocked_") || s.contains("Content-Disposition:")
                    || s.contains("%%ParentIsRoot") || s.contains("tailoring not supported")
                    || s.contains("tailored string") || s.contains("Insufficient storage")
                    || s.contains("computeMassAndInertia")) {
                return true;
            }
        }
        if (s == null || s.length() < 3) return true;
        String l = s.toLowerCase(Locale.US);
        // Compiler / C++ STL / LLVM / libc++abi / zlib noise
        if (l.contains("llvm-project") || l.contains("libcxxabi") || l.contains("itaniu")
                || l.contains("cxa_") || l.contains("std::") || l.contains("allocator")
                || l.contains("fallback_malloc") || l.contains("bad_alloc")
                || l.contains("invalid block") || l.contains("invalid stored block")
                || l.contains("incorrect header check") || l.contains("insufficient lookahead")
                || l.contains("incorrect data check") || l.contains("incorrect length check")
                || l.contains("unknown header flags") || l.contains("header crc mismatch")
                || l.contains("invalid code lengths") || l.contains("invalid bit length")
                || l.contains("invalid distance") || l.contains("invalid literal")
                || l.contains("too many length") || l.contains("need dictionary")
                || l.contains("unknown compression method") || l.contains("invalid window size")
                || l.contains("incompatible version") || l.contains("invalid distances set")
                || l.contains("thread-local") || l.contains("block-literal")
                || l.contains("unsupported restore location") || l.contains("not enough codes")
                || l.contains("property_get") || l.contains("libc_malloc")
                || l.contains(".cpp") || l.contains(".cc") || l.contains(".hpp")
                || l.endsWith(".h") || l.startsWith("/usr/") || l.startsWith("out/")
                || l.startsWith("../") || l.contains("ndk/sources")) {
            return true;
        }
        // Voice Chat / Audio SDK noise
        if (l.contains("antsvoice") || l.contains("voiceengine") || l.contains("karaoke")
                || l.contains("bluetoothsco") || l.contains("audiodevice")) {
            return true;
        }
        // Obfuscated / encrypted garbage strings (high ratio of weird punctuation like } { ] [ \ ^ | ~)
        int weird = 0;
        int letters = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
                letters++;
            } else if (c == '{' || c == '}' || c == '[' || c == ']' || c == '\\'
                    || c == '^' || c == '|' || c == '~' || c == '`' || c == ';') {
                weird++;
            }
        }
        if (letters < 3) return true;
        if (weird >= 3 || (weird * 4 > s.length())) return true;
        return false;
    }

    /**
     * Smart CamelCase + snake_case + word-boundary matcher:
     *   matchesSmartKeyword("SetAudience", "die") -> FALSE!
     *   matchesSmartKeyword("StopRoutine", "pro") -> FALSE!
     *   matchesSmartKeyword("std::allocator<T>", "loc") -> FALSE!
     *   matchesSmartKeyword("GetPlayerHealth", "health") -> TRUE!
     *   matchesSmartKeyword("WEAPON_DURABILITY_ZERO", "weapon") -> TRUE!
     *   matchesSmartKeyword("isDriverDead", "dead") -> TRUE!
     */
    public static boolean matchesSmartKeyword(String text, String keyword) {
        if (text == null || keyword == null || keyword.isEmpty()) return false;
        String kw = keyword.trim().toLowerCase(Locale.US);
        if (kw.isEmpty()) return false;

        String tl = text.toLowerCase(Locale.US);
        if (tl.equals(kw)) return true;

        // Multi-word phrase (e.g. "not enough", "out of fuel", "driver down")
        if (kw.contains(" ") || kw.contains("_")) {
            return tl.contains(kw);
        }

        int n = text.length();
        // Pass 1: Whole identifier tokens (split only on non-alnum) -> catches GWorld, FNamePool, GodMode, MaxHP, PlayerController!
        int idStart = -1;
        for (int i = 0; i <= n; i++) {
            char c = (i < n) ? text.charAt(i) : '_';
            boolean isAlnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
            if (!isAlnum) {
                if (idStart >= 0) {
                    int idLen = i - idStart;
                    if (idLen >= kw.length()) {
                        String ident = text.substring(idStart, i).toLowerCase(Locale.US);
                        if (ident.equals(kw)) return true;
                        if (kw.length() >= 5 && (ident.startsWith(kw) || ident.endsWith(kw) || (kw.length() >= 6 && ident.contains(kw)))) {
                            return true;
                        }
                    }
                    idStart = -1;
                }
            } else if (idStart < 0) {
                idStart = i;
            }
        }

        // Pass 2: Tokenize text on non-alphanumeric separators AND CamelCase transitions!
        int tokStart = -1;
        for (int i = 0; i <= n; i++) {
            char c = (i < n) ? text.charAt(i) : '_';
            boolean isAlnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
            boolean camelSplit = false;
            if (isAlnum && tokStart >= 0 && i > tokStart) {
                char prev = text.charAt(i - 1);
                boolean prevLower = (prev >= 'a' && prev <= 'z');
                boolean curUpper = (c >= 'A' && c <= 'Z');
                boolean prevUpper = (prev >= 'A' && prev <= 'Z');
                boolean nextLower = (i + 1 < n) && (text.charAt(i + 1) >= 'a' && text.charAt(i + 1) <= 'z');
                if ((prevLower && curUpper) || (prevUpper && curUpper && nextLower)) {
                    camelSplit = true;
                }
            }
            if (!isAlnum || camelSplit) {
                if (tokStart >= 0) {
                    int tLen = i - tokStart;
                    if (tLen >= kw.length()) {
                        String tok = text.substring(tokStart, i).toLowerCase(Locale.US);
                        if (tok.equals(kw)) return true;
                        // Allow plural/simple suffix for longer keywords (e.g. "coins", "weapons", "vehicles", "unlocked", "shooting")
                        if (kw.length() >= 4 && tok.startsWith(kw) && tok.length() <= kw.length() + 3) {
                            return true;
                        }
                    }
                    tokStart = camelSplit ? i : -1;
                }
            } else if (tokStart < 0) {
                tokStart = i;
            }
        }
        return false;
    }

    public static Map<String, List<CategorizedOffsetHit>> scanCategorizedOffsets(
            String libPath, byte[] soData, List<ElfSymbol> symbols
    ) {
        Map<String, List<CategorizedOffsetHit>> map = new LinkedHashMap<>();
        for (String[] c : OFFSET_CATEGORIES) map.put(c[0], new ArrayList<>());
        if (soData == null || !isValidArm64Elf(soData)) return map;

        // On-demand ELF symbol parse if this library wasn't pre-scanned (e.g. > 64MB libUE4.so / libil2cpp.so)
        List<ElfSymbol> effectiveSymbols = new ArrayList<>();
        if (symbols != null) {
            for (ElfSymbol s : symbols) {
                if (libPath.equals(s.libPath)) effectiveSymbols.add(s);
            }
        }
        if (effectiveSymbols.isEmpty()) {
            try {
                parseElf64Symbols(libPath, soData, effectiveSymbols);
            } catch (Throwable ignored) {}
        }

        // 1. Match ELF64 Symbols using smart word-boundary tokens
        for (ElfSymbol sym : effectiveSymbols) {
            if (isNoiseString(sym.name)) continue;
            for (String[] cat : OFFSET_CATEGORIES) {
                List<CategorizedOffsetHit> list = map.get(cat[0]);
                if (list == null || list.size() >= 80) continue;
                for (String kw : cat[1].split(",")) {
                    if (matchesSmartKeyword(sym.name, kw)) {
                        list.add(new CategorizedOffsetHit(cat[0], "SYM", libPath, sym.fileOffset, sym.fileOffset, sym.name));
                        break;
                    }
                }
            }
        }

        // 2. Match ARM64 String XREFs with strict word-boundary + noise filter + balanced per-category cap!
        StringBuilder allKw = new StringBuilder();
        for (String[] cat : OFFSET_CATEGORIES) {
            if (allKw.length() > 0) allKw.append(",");
            allKw.append(cat[1]);
        }
        List<StringXrefHit> xrefs = scanStringXrefsAdvanced(libPath, soData, allKw.toString(), true, 900);
        for (StringXrefHit hit : xrefs) {
            for (String[] cat : OFFSET_CATEGORIES) {
                List<CategorizedOffsetHit> list = map.get(cat[0]);
                if (list == null || list.size() >= 100) continue;
                for (String kw : cat[1].split(",")) {
                    if (matchesSmartKeyword(hit.matchedString, kw)) {
                        list.add(new CategorizedOffsetHit(
                                cat[0], "XREF", libPath, hit.codeFileOffset, hit.funcStartOffset,
                                "\"" + hit.matchedString + "\""));
                        break;
                    }
                }
            }
        }
        return map;
    }

    /**
     * v7.1 Offline Unreal Engine (libUE4.so / libUnreal.so) Global Anchor Scanner:
     * Locates static string XREFs & enclosing functions for GWorld, GNames/FNamePool, GUObjectArray,
     * LocalPlayers, PlayerController, AcknowledgedPawn, ViewMatrix & SkeletalMesh/BoneArray.
     */
    public static List<CategorizedOffsetHit> scanUe4StaticAnchors(String libPath, byte[] soData) {
        List<CategorizedOffsetHit> out = new ArrayList<>();
        if (soData == null || !isValidArm64Elf(soData)) return out;
        String ue4Keys = "GWorld,FNamePool,GUObjectArray,FUObjectArray,BaseEngine,GameViewport,LocalPlayers,PlayerController,AcknowledgedPawn,ComponentToWorld,BoneArray,SkeletalMesh,PersistentLevel,ActorArray,Canvas,ViewMatrix";
        List<StringXrefHit> hits = scanStringXrefsAdvanced(libPath, soData, ue4Keys, true, 250);
        for (StringXrefHit h : hits) {
            out.add(new CategorizedOffsetHit("UE4 Globals", "UE4", libPath, h.codeFileOffset, h.funcStartOffset, "\"" + h.matchedString + "\""));
        }
        return out;
    }

    /**
     * AOB / Byte Pattern Scanner with '??' wildcard support (e.g. "F4 4F BE A9 ?? ?? ?? 91").
     */
    public static List<AobHit> scanAobPattern(String libPath, byte[] data, String patternStr, int maxHits) {
        List<AobHit> hits = new ArrayList<>();
        if (data == null || data.length < 4 || patternStr == null) return hits;

        String[] tokens = patternStr.trim().replace(",", " ").split("\\s+");
        int[] pat = new int[tokens.length]; // -1 = wildcard
        int validCount = 0;
        for (int i = 0; i < tokens.length; i++) {
            String t = tokens[i].trim();
            if (t.isEmpty()) continue;
            if ("??".equals(t) || "?".equals(t) || "**".equals(t)) {
                pat[validCount++] = -1;
            } else {
                try {
                    pat[validCount++] = Integer.parseInt(t, 16) & 0xFF;
                } catch (Exception e) {
                    return hits;
                }
            }
        }
        if (validCount < 2) return hits;

        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int limit = data.length - validCount;
        for (int off = 0; off <= limit; off++) {
            boolean ok = true;
            for (int j = 0; j < validCount; j++) {
                if (pat[j] != -1 && (data[off + j] & 0xFF) != pat[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                String dis = (off + 4 <= data.length && (off & 3) == 0)
                        ? decodeArm64Insn(buf.getInt(off), off)
                        : ("Bytes @ 0x" + Integer.toHexString(off).toUpperCase(Locale.US));
                hits.add(new AobHit(libPath, off, dis));
                if (hits.size() >= maxHits) break;
            }
        }
        return hits;
    }

    /**
     * Generates a Safe Pre-Patch Verification Report showing Before vs After ARM64 disassembly
     * and checking bounds, alignment, and ELF64 validity before touching the APK!
     */
    public static String buildSafePatchPreviewReport(
            Context context, File baseOrBundle, List<File> splits, List<NativePatchRule> rules
    ) throws Exception {
        StringBuilder sb = new StringBuilder();
        Map<String, byte[]> libCache = new HashMap<>();
        int safeCount = 0;
        int warnCount = 0;

        for (int i = 0; i < rules.size(); i++) {
            NativePatchRule r = rules.get(i);
            byte[] so = libCache.get(r.libPath);
            if (so == null && !libCache.containsKey(r.libPath)) {
                so = readEntryFromBundle(context, baseOrBundle, splits, r.libPath);
                libCache.put(r.libPath, so);
            }
            String shortLib = r.libPath.contains("/") ? r.libPath.substring(r.libPath.lastIndexOf('/') + 1) : r.libPath;
            sb.append(i + 1).append(". ").append(shortLib).append(" @ 0x")
                    .append(Long.toHexString(r.fileOffset).toUpperCase(Locale.US)).append(" (").append(r.label).append(")\n");

            if (so == null) {
                sb.append("   [WARN] Library not found in APK!\n\n");
                warnCount++;
                continue;
            }
            if (!isValidArm64Elf(so)) {
                sb.append("   [WARN] Not a valid ARM64 ELF64 binary!\n\n");
                warnCount++;
                continue;
            }
            if (r.fileOffset < 64 || r.fileOffset + r.patchBytes.length > so.length) {
                sb.append("   [WARN] Offset out of bounds (file size=0x")
                        .append(Integer.toHexString(so.length).toUpperCase(Locale.US)).append(")\n\n");
                warnCount++;
                continue;
            }
            boolean aligned = (r.fileOffset & 3L) == 0 && (r.patchBytes.length & 3) == 0;
            byte[] orig = new byte[r.patchBytes.length];
            System.arraycopy(so, (int) r.fileOffset, orig, 0, orig.length);

            sb.append("   Status : ").append(aligned ? "[SAFE OK - 4B Aligned]" : "[NOTICE - Unaligned raw bytes]").append("\n");
            sb.append("   BEFORE : ").append(bytesToHex(orig)).append("\n");
            if (aligned) {
                ByteBuffer ob = ByteBuffer.wrap(orig).order(ByteOrder.LITTLE_ENDIAN);
                for (int k = 0; k < orig.length; k += 4) {
                    sb.append("            0x").append(Long.toHexString(r.fileOffset + k).toUpperCase(Locale.US))
                            .append(": ").append(decodeArm64Insn(ob.getInt(k), r.fileOffset + k)).append("\n");
                }
            }
            sb.append("   AFTER  : ").append(bytesToHex(r.patchBytes)).append("\n");
            if (aligned) {
                ByteBuffer nb = ByteBuffer.wrap(r.patchBytes).order(ByteOrder.LITTLE_ENDIAN);
                for (int k = 0; k < r.patchBytes.length; k += 4) {
                    sb.append("            0x").append(Long.toHexString(r.fileOffset + k).toUpperCase(Locale.US))
                            .append(": ").append(decodeArm64Insn(nb.getInt(k), r.fileOffset + k)).append("\n");
                }
            }
            sb.append("\n");
            safeCount++;
        }
        sb.insert(0, "=== SAFE OFFSET PATCH VERIFICATION ===\nValid Rules: " + safeCount
                + " | Warnings: " + warnCount + "\nOnly .so bytes will be modified; DEX & assets stay untouched.\n\n");
        return sb.toString();
    }


    // ==================== v7.0 ULTRA: BATCH OFFSET IMPORTER & C++ HEADER EXPORTER ====================

    /**
     * Parses multi-line offset batch scripts in flexible formats:
     *   0x4D1A84 = 1F 20 03 D5 // Unlimited Fuel
     *   0x628A24 | 17 00 00 14 | No Flip Freeze
     *   libgame.so:0x3F7024:35 00 00 14:Free Gems
     */
    public static List<NativePatchRule> parseBatchOffsetScript(
            String scriptText, String defaultLibPath, byte[] soBytesForGuard
    ) {
        List<NativePatchRule> rules = new ArrayList<>();
        if (scriptText == null || scriptText.trim().isEmpty()) return rules;
        String baseLib = (defaultLibPath != null && !defaultLibPath.isEmpty())
                ? defaultLibPath : "lib/arm64-v8a/libgame.so";

        String[] lines = scriptText.split("\n");
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue;

            String label = "";
            int commentIdx = line.indexOf("//");
            if (commentIdx >= 0) {
                label = line.substring(commentIdx + 2).trim();
                line = line.substring(0, commentIdx).trim();
            }

            String libPath = baseLib;
            String offStr = "";
            String hexStr = "";

            if (line.contains("|")) {
                String[] parts = line.split("\\|");
                if (parts.length >= 2) {
                    offStr = parts[0].trim();
                    hexStr = parts[1].trim();
                    if (parts.length >= 3 && label.isEmpty()) label = parts[2].trim();
                }
            } else if (line.contains("=")) {
                String[] parts = line.split("=", 2);
                offStr = parts[0].trim();
                hexStr = parts[1].trim();
            } else if (line.contains(":")) {
                String[] parts = line.split(":");
                if (parts.length >= 3 && parts[0].toLowerCase(Locale.US).endsWith(".so")) {
                    String libName = parts[0].trim();
                    libPath = libName.contains("/") ? libName : ("lib/arm64-v8a/" + libName);
                    offStr = parts[1].trim();
                    hexStr = parts[2].trim();
                    if (parts.length >= 4 && label.isEmpty()) label = parts[3].trim();
                } else if (parts.length >= 2) {
                    offStr = parts[0].trim();
                    hexStr = parts[1].trim();
                }
            } else {
                String[] parts = line.split("\\s+", 2);
                if (parts.length == 2) {
                    offStr = parts[0].trim();
                    hexStr = parts[1].trim();
                }
            }

            long offset = parseHexOffset(offStr);
            byte[] patchBytes = parseHexBytes(hexStr);
            if (offset < 64 || patchBytes == null || patchBytes.length == 0) continue;
            if (label.isEmpty()) {
                label = "Batch_0x" + Long.toHexString(offset).toUpperCase(Locale.US);
            }

            byte[] origGuard = null;
            if (soBytesForGuard != null && libPath.equals(baseLib)
                    && offset + patchBytes.length <= soBytesForGuard.length) {
                origGuard = new byte[patchBytes.length];
                System.arraycopy(soBytesForGuard, (int) offset, origGuard, 0, origGuard.length);
            }
            rules.add(new NativePatchRule(libPath, offset, patchBytes, label, origGuard, false));
        }
        return rules;
    }

    public static String exportOffsetsAsCppHeader(
            String shortLib, Map<String, List<CategorizedOffsetHit>> grouped
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Generated by Detor APK Tool v7.0 Ultra (@DetorLab)\n");
        sb.append("// Target Library: ").append(shortLib).append("\n");
        sb.append("#pragma once\n#include <cstdint>\n\n");
        sb.append("namespace DetorOffsets {\n");
        int idx = 0;
        for (Map.Entry<String, List<CategorizedOffsetHit>> e : grouped.entrySet()) {
            sb.append("    // === ").append(e.getKey()).append(" (").append(e.getValue().size()).append(") ===\n");
            for (CategorizedOffsetHit h : e.getValue()) {
                String cleanId = h.name.replaceAll("[^A-Za-z0-9_]", "_").replaceAll("_+", "_");
                if (cleanId.length() > 36) cleanId = cleanId.substring(0, 36);
                if (cleanId.isEmpty() || Character.isDigit(cleanId.charAt(0))) cleanId = "OFF_" + cleanId;
                sb.append(String.format(Locale.US, "    constexpr uintptr_t %s_%d = 0x%X; // %s\n",
                        cleanId, ++idx, h.fileOffset, h.source));
            }
            sb.append("\n");
        }
        sb.append("} // namespace DetorOffsets\n");
        return sb.toString();
    }


    // ==================== v8.0 ULTRA: ARM64 RAW LINUX SYSCALL (SVC #0) SCANNER ====================

    public static class SyscallHit {
        public final String libPath;
        public final long svcOffset;
        public final long funcStartOffset;
        public final int syscallNum;
        public final String syscallName;

        public SyscallHit(String libPath, long svcOffset, long funcStartOffset, int syscallNum, String syscallName) {
            this.libPath = libPath;
            this.svcOffset = svcOffset;
            this.funcStartOffset = funcStartOffset;
            this.syscallNum = syscallNum;
            this.syscallName = syscallName;
        }

        public String displayLine() {
            String funcPart = (funcStartOffset >= 0 && funcStartOffset != svcOffset)
                    ? String.format(Locale.US, " | FUNC 0x%X", funcStartOffset) : "";
            String numPart = (syscallNum >= 0) ? ("#" + syscallNum + " " + syscallName) : "dynamic X8";
            return String.format(Locale.US, "[SVC 0x%X%s] %s", svcOffset, funcPart, numPart);
        }
    }

    /**
     * Scans executable ARM64 .text segments for raw `SVC #0` (0xD4000001) Linux syscalls
     * used by anti-cheats (libanogs.so, libpairipcore.so) to bypass user-space libc hooks!
     */
    public static List<SyscallHit> scanArm64Syscalls(String libPath, byte[] data, int maxHits) {
        List<SyscallHit> hits = new ArrayList<>();
        if (data == null || data.length < 64 || !isValidArm64Elf(data)) return hits;
        List<LoadSegment> loads = parseLoadSegments(data);
        if (loads.isEmpty()) return hits;

        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        for (LoadSegment seg : loads) {
            if ((seg.pFlags & 1) == 0) continue; // executable only
            long segStart = seg.pOffset;
            long segEnd = Math.min(data.length, seg.pOffset + seg.pFilesz);
            int count = (int) ((segEnd - segStart) / 4);
            for (int idx = 0; idx < count; idx++) {
                int pos = (int) (segStart + (long) idx * 4);
                int insn = buf.getInt(pos);
                if (insn == 0xD4000001) { // SVC #0
                    int sysNum = -1;
                    // Back-trace up to 8 instructions to find MOVZ W8/X8, #imm16
                    for (int back = 1; back <= 8 && (idx - back) >= 0; back++) {
                        int pi = buf.getInt(pos - back * 4);
                        // MOVZ W8, #imm16 (0x52800008) or MOVZ X8, #imm16 (0xD2800008), hw=0
                        if ((pi & 0x7FE0001F) == 0x52800008) {
                            sysNum = (pi >>> 5) & 0xFFFF;
                            break;
                        }
                    }
                    long funcStart = findEnclosingFunctionStart(buf, segStart, pos);
                    hits.add(new SyscallHit(libPath, pos, funcStart, sysNum, resolveAarch64SyscallName(sysNum)));
                    if (hits.size() >= maxHits) return hits;
                }
            }
        }
        return hits;
    }

    public static String resolveAarch64SyscallName(int nr) {
        switch (nr) {
            case 29: return "ioctl";
            case 48: return "faccessat";
            case 56: return "openat (File/Maps/APK Scan)";
            case 57: return "close";
            case 61: return "getdents64 (Dir Scan)";
            case 62: return "lseek";
            case 63: return "read";
            case 64: return "write";
            case 67: return "pread64";
            case 78: return "readlinkat (Proc/FD Scan)";
            case 79: return "newfstatat";
            case 80: return "fstat";
            case 93: return "exit";
            case 94: return "exit_group";
            case 117: return "ptrace (Anti-Debug!)";
            case 129: return "kill (Crash/Abort)";
            case 130: return "tkill (Crash/Abort)";
            case 131: return "tgkill (Crash/Abort)";
            case 134: return "rt_sigaction";
            case 160: return "uname";
            case 167: return "prctl";
            case 172: return "getpid";
            case 173: return "getppid";
            case 178: return "gettid";
            case 198: return "socket";
            case 203: return "connect";
            case 215: return "munmap";
            case 220: return "clone";
            case 221: return "execve";
            case 222: return "mmap";
            case 226: return "mprotect";
            case 270: return "process_vm_readv";
            case 271: return "process_vm_writev";
            default: return nr >= 0 ? ("sys_" + nr) : "unknown";
        }
    }


    // ==================== v8.2 ULTRA: FAST .SO ASCII STRINGS EXPLORER ====================

    public static class AsciiStringHit {
        public final long fileOffset;
        public final String value;

        public AsciiStringHit(long fileOffset, String value) {
            this.fileOffset = fileOffset;
            this.value = value;
        }

        public String displayLine() {
            return String.format(Locale.US, "[0x%X] \"%s\"", fileOffset, value);
        }
    }

    public static List<AsciiStringHit> searchAsciiStrings(byte[] data, String query, int maxHits) {
        List<AsciiStringHit> out = new ArrayList<>();
        if (data == null || data.length < 64) return out;
        String q = (query != null) ? query.trim().toLowerCase(Locale.US) : "";
        int start = -1;
        for (int i = 0; i < data.length; i++) {
            int b = data[i] & 0xFF;
            if (b >= 0x20 && b <= 0x7E) {
                if (start < 0) start = i;
            } else {
                if (b == 0 && start >= 0) {
                    int len = i - start;
                    if (len >= 4 && len <= 128) {
                        String s = new String(data, start, len, StandardCharsets.US_ASCII);
                        if (q.isEmpty() || s.toLowerCase(Locale.US).contains(q)) {
                            if (!q.isEmpty() || !isNoiseString(s)) {
                                out.add(new AsciiStringHit(start, s));
                                if (out.size() >= maxHits) break;
                            }
                        }
                    }
                }
                start = -1;
            }
        }
        return out;
    }

}
