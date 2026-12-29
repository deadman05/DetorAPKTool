package com.detorlab.apktool.engine;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Detor APK Tool v8.3.1 Ultra — Static ARM64 UE4 Offset Finder (UTF-16LE TCHAR + ASCII):
 *  - Parses ELF64 PT_LOAD segments (FileOffset <-> VirtualAddress + RX/RW flags)
 *  - Single-pass scanner for BOTH UE4 UTF-16LE (TCHAR / TEXT("...")) AND ASCII strings
 *  - Single-pass ARM64 ADRP+ADD (8-insn lookahead) + ADR XREF resolver across all .text segments
 *  - Decodes ±256-byte ADRP+LDR / ADRP+ADD pairs targeting writable .bss/.data globals
 *  - Supports UE 4.18 (PUBG Lite / PUBGM TNameEntryArray + slua) AND UE 4.23+ (FNamePool)
 */
public class Ue4StaticOffsetFinder {

    public static class PtLoadSeg {
        public final long pOffset;
        public final long pVaddr;
        public final long pFilesz;
        public final long pMemsz;
        public final int pFlags; // 1=X, 2=W, 4=R

        public PtLoadSeg(long pOffset, long pVaddr, long pFilesz, long pMemsz, int pFlags) {
            this.pOffset = pOffset;
            this.pVaddr = pVaddr;
            this.pFilesz = pFilesz;
            this.pMemsz = pMemsz;
            this.pFlags = pFlags;
        }

        public boolean isExec() { return (pFlags & 1) != 0; }
        public boolean isWritable() { return (pFlags & 2) != 0; }
    }

    public static class Ue4OffsetCandidate {
        public final String name;
        public final long rva;
        public final String method;
        public final String detail;
        public final int confidence;

        public Ue4OffsetCandidate(String name, long rva, String method, String detail, int confidence) {
            this.name = name;
            this.rva = rva;
            this.method = method;
            this.detail = detail;
            this.confidence = confidence;
        }

        public String displayLine() {
            return String.format(Locale.US, "[%s | %s | %d%%] 0x%X — %s",
                    name, method, confidence, rva, detail);
        }
    }

    public static class Ue4ScanReport {
        public final String libName;
        public final long fileSize;
        public final long baseVaddr;
        public final int ptLoadCount;
        public int asciiAnchorsMatched;
        public int utf16AnchorsMatched;
        public int totalXrefsFound;
        public final Map<String, List<Ue4OffsetCandidate>> grouped = new LinkedHashMap<>();

        public Ue4ScanReport(String libName, long fileSize, long baseVaddr, int ptLoadCount) {
            this.libName = libName;
            this.fileSize = fileSize;
            this.baseVaddr = baseVaddr;
            this.ptLoadCount = ptLoadCount;
            grouped.put("GWorld", new ArrayList<>());
            grouped.put("GNames", new ArrayList<>());
            grouped.put("GUObjectArray", new ArrayList<>());
            grouped.put("ProcessEvent", new ArrayList<>());
            grouped.put("PostRender / Canvas", new ArrayList<>());
        }

        public void add(Ue4OffsetCandidate c) {
            if (c.rva <= 0) return;
            List<Ue4OffsetCandidate> list = grouped.get(c.name);
            if (list == null) {
                list = new ArrayList<>();
                grouped.put(c.name, list);
            }
            for (int i = 0; i < list.size(); i++) {
                if (list.get(i).rva == c.rva) {
                    if (c.confidence > list.get(i).confidence) {
                        list.set(i, c);
                    }
                    return;
                }
            }
            list.add(c);
        }

        public int totalFound() {
            int n = 0;
            for (List<Ue4OffsetCandidate> l : grouped.values()) n += l.size();
            return n;
        }

        public String toCppHeader() {
            StringBuilder sb = new StringBuilder();
            sb.append("// ============================================================\n");
            sb.append("// Detor APK Tool v8.3.1 Ultra — Static UE4 ARM64 Offset Dump\n");
            sb.append("// Target: ").append(libName).append(" (").append(fileSize / (1024 * 1024)).append(" MB)\n");
            sb.append("// Anchors: ASCII=").append(asciiAnchorsMatched)
              .append(", UTF16=").append(utf16AnchorsMatched)
              .append(", XREFs=").append(totalXrefsFound).append("\n");
            sb.append("// ============================================================\n");
            sb.append("#pragma once\n#include <cstdint>\n\nnamespace UE4Offsets {\n");
            for (Map.Entry<String, List<Ue4OffsetCandidate>> e : grouped.entrySet()) {
                String key = e.getKey().replaceAll("[^A-Za-z0-9_]", "");
                List<Ue4OffsetCandidate> list = e.getValue();
                if (list.isEmpty()) {
                    sb.append("    // constexpr uintptr_t ").append(key).append(" = 0x0; // Not found statically\n");
                } else {
                    for (int i = 0; i < Math.min(list.size(), 5); i++) {
                        Ue4OffsetCandidate c = list.get(i);
                        String varName = (i == 0) ? key : (key + "_Alt" + i);
                        sb.append(String.format(Locale.US, "    constexpr uintptr_t %-22s = 0x%X; // %s (%d%%) %s\n",
                                varName, c.rva, c.method, c.confidence, c.detail));
                    }
                }
            }
            sb.append("}\n");
            return sb.toString();
        }
    }

    private static class AnchorRule {
        final String category;
        final String keywordLower;
        final boolean preferLdr;
        final boolean isFunctionTarget;
        final int bonusConf;

        AnchorRule(String category, String keyword, boolean preferLdr, boolean isFunctionTarget, int bonusConf) {
            this.category = category;
            this.keywordLower = keyword.toLowerCase(Locale.US);
            this.preferLdr = preferLdr;
            this.isFunctionTarget = isFunctionTarget;
            this.bonusConf = bonusConf;
        }
    }

    private static class MatchedAnchor {
        final AnchorRule rule;
        final String text;
        final boolean isUtf16;

        MatchedAnchor(AnchorRule rule, String text, boolean isUtf16) {
            this.rule = rule;
            this.text = text;
            this.isUtf16 = isUtf16;
        }
    }

    private static final AnchorRule[] RULES = new AnchorRule[] {
        // GWorld (UE 4.18 PUBG Lite + UE 4.2x + slua UWorld bridge)
        new AnchorRule("GWorld", "seamlesstravel flushlevelstreaming", true, false, 6),
        new AnchorRule("GWorld", "failed to find world", true, false, 5),
        new AnchorRule("GWorld", "uworld::tick", true, false, 5),
        new AnchorRule("GWorld", "worldcontext", true, false, 3),
        new AnchorRule("GWorld", "expect uworld or uwidget", true, false, 4),
        new AnchorRule("GWorld", "gworld", true, false, 6),
        new AnchorRule("GWorld", "servertravel", true, false, 2),
        new AnchorRule("GWorld", "loadmap", true, false, 2),

        // GNames (UE 4.18 TNameEntryArray + UE 4.23+ FNamePool)
        new AnchorRule("GNames", "byteproperty", false, false, 6),
        new AnchorRule("GNames", "intproperty", false, false, 5),
        new AnchorRule("GNames", "boolproperty", false, false, 4),
        new AnchorRule("GNames", "hardcoded name", false, false, 6),
        new AnchorRule("GNames", "fnamepool", false, false, 6),
        new AnchorRule("GNames", "tnameentryarray", false, false, 6),
        new AnchorRule("GNames", "fname::init", false, false, 5),
        new AnchorRule("GNames", "multicastdelegateproperty", false, false, 3),

        // GUObjectArray (GObjects / FUObjectArray)
        new AnchorRule("GUObjectArray", "maxobjectsnotconsideredbygc", false, false, 7),
        new AnchorRule("GUObjectArray", "fuobjectarray", false, false, 6),
        new AnchorRule("GUObjectArray", "guobjectarray", false, false, 7),
        new AnchorRule("GUObjectArray", "maximum number of uobjects", false, false, 6),
        new AnchorRule("GUObjectArray", "objobjects", false, false, 4),
        new AnchorRule("GUObjectArray", "staticfindobject", false, false, 4),
        new AnchorRule("GUObjectArray", "uobjectbaseutility", false, false, 3),

        // ProcessEvent (UObject::ProcessEvent)
        new AnchorRule("ProcessEvent", "uobject::processevent", false, true, 7),
        new AnchorRule("ProcessEvent", "accessed none trying to read", false, true, 5),
        new AnchorRule("ProcessEvent", "processevent", false, true, 5),
        new AnchorRule("ProcessEvent", "callfunctionbynamewitharguments", false, true, 3),

        // PostRender / Canvas
        new AnchorRule("PostRender / Canvas", "postrender", false, true, 6),
        new AnchorRule("PostRender / Canvas", "k2_drawline", false, true, 5),
        new AnchorRule("PostRender / Canvas", "k2_drawtext", false, true, 5),
        new AnchorRule("PostRender / Canvas", "ecanvasdrawmode", false, true, 4),
        new AnchorRule("PostRender / Canvas", "addchildtocanvas", false, true, 4),
        new AnchorRule("PostRender / Canvas", "drawhud", false, true, 5),
        new AnchorRule("PostRender / Canvas", "sconstraintcanvas", false, true, 3),
    };

    private static int readU16(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static int readU32(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }

    private static long readU64(byte[] b, int off) {
        long lo = readU32(b, off) & 0xFFFFFFFFL;
        long hi = readU32(b, off + 4) & 0xFFFFFFFFL;
        return lo | (hi << 32);
    }

    private static List<PtLoadSeg> parsePtLoadSegments(byte[] data) {
        List<PtLoadSeg> segs = new ArrayList<>();
        if (data == null || data.length < 64) return segs;
        if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' || data[4] != 2) return segs;
        long ePhoff = readU64(data, 32);
        int ePhentsize = readU16(data, 54);
        int ePhnum = readU16(data, 56);
        if (ePhoff <= 0 || ePhentsize < 56 || ePhnum <= 0) return segs;

        for (int i = 0; i < ePhnum; i++) {
            int pos = (int) (ePhoff + (long) i * ePhentsize);
            if (pos < 0 || pos + 56 > data.length) break;
            int pType = readU32(data, pos);
            if (pType == 1) { // PT_LOAD
                int pFlags = readU32(data, pos + 4);
                long pOffset = readU64(data, pos + 8);
                long pVaddr = readU64(data, pos + 16);
                long pFilesz = readU64(data, pos + 32);
                long pMemsz = readU64(data, pos + 40);
                segs.add(new PtLoadSeg(pOffset, pVaddr, pFilesz, pMemsz, pFlags));
            }
        }
        return segs;
    }

    private static long fileOffToVaddr(List<PtLoadSeg> segs, long fileOff) {
        for (PtLoadSeg s : segs) {
            if (fileOff >= s.pOffset && fileOff < s.pOffset + s.pFilesz) {
                return s.pVaddr + (fileOff - s.pOffset);
            }
        }
        return -1L;
    }

    private static boolean isInWritableDataSegment(List<PtLoadSeg> segs, long vaddr) {
        for (PtLoadSeg s : segs) {
            if (s.isWritable() && vaddr >= s.pVaddr && vaddr < s.pVaddr + s.pMemsz) {
                return true;
            }
        }
        return false;
    }

    private static long decodeAdrpPage(int inst, long instVaddr) {
        if ((inst & 0x9F000000) != 0x90000000) return -1L;
        long immlo = (inst >>> 29) & 0x3L;
        long immhi = (inst >>> 5) & 0x7FFFFL;
        long imm21 = (immhi << 2) | immlo;
        if ((imm21 & (1L << 20)) != 0) imm21 |= ~((1L << 21) - 1L);
        return (instVaddr & ~0xFFFL) + (imm21 << 12);
    }

    private static long decodeAdrVaddr(int inst, long instVaddr) {
        if ((inst & 0x9F000000) != 0x10000000) return -1L;
        long immlo = (inst >>> 29) & 0x3L;
        long immhi = (inst >>> 5) & 0x7FFFFL;
        long imm21 = (immhi << 2) | immlo;
        if ((imm21 & (1L << 20)) != 0) imm21 |= ~((1L << 21) - 1L);
        return instVaddr + imm21;
    }

    private static int decodeAddImm12(int inst, int rn) {
        if ((inst & 0xFFC00000) != 0x91000000) return -1;
        if (((inst >>> 5) & 0x1F) != rn) return -1;
        return (inst >>> 10) & 0xFFF;
    }

    private static int decodeLdr64Imm(int inst, int rn) {
        if ((inst & 0xFFC00000) != 0xF9400000) return -1;
        if (((inst >>> 5) & 0x1F) != rn) return -1;
        return ((inst >>> 10) & 0xFFF) << 3;
    }

    private static AnchorRule matchRule(String candidate) {
        if (candidate == null || candidate.length() < 5 || candidate.length() > 160) return null;
        if (ElfArm64Patcher.isNoiseString(candidate)) return null;
        String lower = candidate.toLowerCase(Locale.US);
        for (AnchorRule r : RULES) {
            if (lower.contains(r.keywordLower)) {
                return r;
            }
        }
        return null;
    }

    /**
     * Single-pass scanner collecting exact string-start Vaddrs for BOTH ASCII and UTF-16LE (UE4 TCHAR) strings.
     */
    private static Map<Long, MatchedAnchor> collectAllAnchors(
            byte[] data, List<PtLoadSeg> segs, Ue4ScanReport report) {

        Map<Long, MatchedAnchor> anchors = new HashMap<>();
        int maxAnchors = 1500;

        // Pass A: Null-terminated ASCII strings
        int start = -1;
        for (int i = 0; i < data.length && anchors.size() < maxAnchors; i++) {
            int b = data[i] & 0xFF;
            if (b >= 0x20 && b <= 0x7E) {
                if (start < 0) start = i;
            } else {
                if (b == 0 && start >= 0) {
                    int len = i - start;
                    if (len >= 5 && len <= 160) {
                        String s = new String(data, start, len, StandardCharsets.US_ASCII);
                        AnchorRule rule = matchRule(s);
                        if (rule != null) {
                            long va = fileOffToVaddr(segs, start);
                            if (va >= 0 && !anchors.containsKey(va)) {
                                anchors.put(va, new MatchedAnchor(rule, s, false));
                                report.asciiAnchorsMatched++;
                            }
                        }
                    }
                }
                start = -1;
            }
        }

        // Pass B: Null-terminated UTF-16LE (UE4 Android TCHAR) strings (2-byte aligned)
        StringBuilder sb = new StringBuilder(160);
        int uStart = -1;
        for (int i = 0; i + 1 < data.length && anchors.size() < maxAnchors; i += 2) {
            int lo = data[i] & 0xFF;
            int hi = data[i + 1] & 0xFF;
            if (hi == 0 && lo >= 0x20 && lo <= 0x7E) {
                if (uStart < 0) {
                    uStart = i;
                    sb.setLength(0);
                }
                if (sb.length() < 160) sb.append((char) lo);
            } else {
                if (lo == 0 && hi == 0 && uStart >= 0 && sb.length() >= 5 && sb.length() <= 160) {
                    String s = sb.toString();
                    AnchorRule rule = matchRule(s);
                    if (rule != null) {
                        long va = fileOffToVaddr(segs, uStart);
                        if (va >= 0 && !anchors.containsKey(va)) {
                            anchors.put(va, new MatchedAnchor(rule, s, true));
                            report.utf16AnchorsMatched++;
                        }
                    }
                }
                uStart = -1;
                sb.setLength(0);
            }
        }
        return anchors;
    }

    private static int findFuncStartFileOff(byte[] data, int codeOff, int maxBackBytes) {
        int minOff = Math.max(0, codeOff - maxBackBytes);
        for (int off = codeOff; off >= minOff; off -= 4) {
            int inst = readU32(data, off);
            // STP X29, X30, [SP, #imm]! or SUB SP, SP, #imm
            if ((inst & 0xFFC003FF) == 0xA9807BFD
                    || (inst & 0xFFC003FF) == 0xA9B07BFD
                    || (inst & 0xFF8003FF) == 0xD10003FF) {
                return off;
            }
        }
        return codeOff;
    }

    private static String shortLabel(String s) {
        if (s == null) return "";
        return s.length() > 38 ? (s.substring(0, 35) + "...") : s;
    }

    private static void processXrefMatch(
            byte[] data, List<PtLoadSeg> segs, long baseVaddr,
            int xrefCodeOff, MatchedAnchor ma, Ue4ScanReport report) {

        String tag = (ma.isUtf16 ? "UTF16:\"" : "ASCII:\"") + shortLabel(ma.text) + "\"";
        long xrefRva = fileOffToVaddr(segs, xrefCodeOff) - baseVaddr;

        if (ma.rule.isFunctionTarget) {
            int fnOff = findFuncStartFileOff(data, xrefCodeOff, 1536);
            long fnRva = fileOffToVaddr(segs, fnOff) - baseVaddr;
            report.add(new Ue4OffsetCandidate(
                    ma.rule.category, fnRva, "XREF->FUNC",
                    tag + " (ref 0x" + Long.toHexString(xrefRva).toUpperCase(Locale.US) + ")",
                    Math.min(95, 82 + ma.rule.bonusConf)));
            return;
        }

        // Scan ±256 bytes around XREF for ADRP + (LDR/ADD) targeting writable .bss / .data globals
        int start = Math.max(0, (xrefCodeOff - 256) & ~3);
        int end = Math.min(data.length - 8, (xrefCodeOff + 256) & ~3);
        int foundGlobalsHere = 0;

        for (int off = start; off < end; off += 4) {
            if (off == xrefCodeOff) continue;
            int inst = readU32(data, off);
            if ((inst & 0x9F000000) != 0x90000000) continue; // ADRP
            long instVaddr = fileOffToVaddr(segs, off);
            if (instVaddr < 0) continue;
            long page = decodeAdrpPage(inst, instVaddr);
            if (page <= 0) continue;

            int rd = inst & 0x1F;
            for (int k = 1; k <= 8 && off + k * 4 + 4 <= end; k++) {
                int next = readU32(data, off + k * 4);
                int ldrOff = decodeLdr64Imm(next, rd);
                int addOff = decodeAddImm12(next, rd);
                if (ldrOff >= 0) {
                    long targetVaddr = page + ldrOff;
                    if (isInWritableDataSegment(segs, targetVaddr)) {
                        long rva = targetVaddr - baseVaddr;
                        int conf = Math.min(95, (ma.rule.preferLdr ? 84 : 76) + ma.rule.bonusConf);
                        report.add(new Ue4OffsetCandidate(
                                ma.rule.category, rva, "ADRP+LDR",
                                "near " + tag + " @ 0x" + Long.toHexString(xrefRva).toUpperCase(Locale.US),
                                conf));
                        foundGlobalsHere++;
                    }
                    break;
                } else if (addOff >= 0) {
                    long targetVaddr = page + addOff;
                    if (isInWritableDataSegment(segs, targetVaddr)) {
                        long rva = targetVaddr - baseVaddr;
                        int conf = Math.min(95, (ma.rule.preferLdr ? 75 : 84) + ma.rule.bonusConf);
                        report.add(new Ue4OffsetCandidate(
                                ma.rule.category, rva, "ADRP+ADD",
                                "near " + tag + " @ 0x" + Long.toHexString(xrefRva).toUpperCase(Locale.US),
                                conf));
                        foundGlobalsHere++;
                    }
                    break;
                }
                // Stop if rd overwritten by another ADRP/MOVZ
                if ((next & 0x1F) == rd && ((next & 0x9F000000) == 0x90000000 || (next & 0x7F000000) == 0x52000000)) {
                    break;
                }
            }
        }

        // Fallback: if no direct .bss global was decoded in ±256B, record the enclosing function for disassembly!
        if (foundGlobalsHere == 0) {
            int fnOff = findFuncStartFileOff(data, xrefCodeOff, 1024);
            long fnRva = fileOffToVaddr(segs, fnOff) - baseVaddr;
            report.add(new Ue4OffsetCandidate(
                    ma.rule.category, fnRva, "FUNC-REF",
                    "caller of " + tag,
                    Math.min(74, 65 + ma.rule.bonusConf)));
        }
    }

    public static Ue4ScanReport analyze(String libName, byte[] soData) {
        List<PtLoadSeg> segs = parsePtLoadSegments(soData);
        long baseVaddr = 0L;
        if (!segs.isEmpty()) {
            long minV = Long.MAX_VALUE;
            for (PtLoadSeg s : segs) if (s.pVaddr < minV) minV = s.pVaddr;
            if (minV != Long.MAX_VALUE) baseVaddr = minV;
        }
        Ue4ScanReport report = new Ue4ScanReport(libName, soData != null ? soData.length : 0L, baseVaddr, segs.size());
        if (soData == null || soData.length < 4096 || segs.isEmpty()) return report;

        // 1. Exported ELF64 Symbol Check (instant, highest confidence if present)
        List<ElfArm64Patcher.ElfSymbol> syms = new ArrayList<>();
        try {
            ElfArm64Patcher.parseElf64Symbols(libName, soData, syms);
            for (ElfArm64Patcher.ElfSymbol sym : syms) {
                String n = sym.name;
                if (n == null || ElfArm64Patcher.isNoiseString(n)) continue;
                if (n.equals("GWorld") || n.endsWith("GWorldE")) {
                    report.add(new Ue4OffsetCandidate("GWorld", sym.vaddr - baseVaddr, "SYM", n, 98));
                } else if (n.equals("GNames") || n.contains("NamePoolData") || n.contains("FName8GetNames")) {
                    report.add(new Ue4OffsetCandidate("GNames", sym.vaddr - baseVaddr, "SYM", n, 98));
                } else if (n.equals("GUObjectArray") || n.contains("GUObjectArray")) {
                    report.add(new Ue4OffsetCandidate("GUObjectArray", sym.vaddr - baseVaddr, "SYM", n, 98));
                } else if (n.contains("UObject12ProcessEvent")) {
                    report.add(new Ue4OffsetCandidate("ProcessEvent", sym.vaddr - baseVaddr, "SYM", n, 98));
                } else if (n.contains("PostRender") && n.contains("Canvas")) {
                    report.add(new Ue4OffsetCandidate("PostRender / Canvas", sym.vaddr - baseVaddr, "SYM", n, 94));
                }
            }
        } catch (Throwable ignored) {}

        // 2. Collect ALL ASCII + UTF-16LE anchor string Vaddrs in one pass
        Map<Long, MatchedAnchor> anchors = collectAllAnchors(soData, segs, report);
        if (!anchors.isEmpty()) {
            // Fast page-set for O(1) ADRP pre-filtering
            HashMap<Long, Boolean> anchorPages = new HashMap<>(anchors.size() * 2);
            for (Long va : anchors.keySet()) {
                anchorPages.put(va & ~0xFFFL, Boolean.TRUE);
            }

            Map<String, Integer> catXrefCount = new HashMap<>();

            // 3. Single-pass ARM64 instruction scan across all executable PT_LOAD segments
            for (PtLoadSeg seg : segs) {
                if (!seg.isExec()) continue;
                int start = (int) Math.max(0, seg.pOffset);
                int end = (int) Math.min(soData.length - 8, seg.pOffset + seg.pFilesz - 8);
                start = (start + 3) & ~3;

                for (int off = start; off < end; off += 4) {
                    int inst = readU32(soData, off);
                    long instVaddr = seg.pVaddr + (off - seg.pOffset);

                    // Pattern A: ADRP Xd, page + ADD X?, Xd, #imm12 (up to 8 insns apart)
                    if ((inst & 0x9F000000) == 0x90000000) {
                        long page = decodeAdrpPage(inst, instVaddr);
                        if (!anchorPages.containsKey(page)) continue;

                        int rd = inst & 0x1F;
                        for (int k = 1; k <= 8 && off + k * 4 + 4 <= end; k++) {
                            int next = readU32(soData, off + k * 4);
                            int addImm = decodeAddImm12(next, rd);
                            if (addImm >= 0) {
                                MatchedAnchor ma = anchors.get(page + addImm);
                                if (ma != null) {
                                    int c = catXrefCount.containsKey(ma.rule.category) ? catXrefCount.get(ma.rule.category) : 0;
                                    if (c < 14) {
                                        catXrefCount.put(ma.rule.category, c + 1);
                                        report.totalXrefsFound++;
                                        processXrefMatch(soData, segs, baseVaddr, off, ma, report);
                                    }
                                }
                                break;
                            }
                            if ((next & 0x1F) == rd && ((next & 0x9F000000) == 0x90000000 || (next & 0x7F000000) == 0x52000000)) {
                                break;
                            }
                        }
                    }
                    // Pattern B: Short-range PC-relative ADR Xd, #imm21
                    else if ((inst & 0x9F000000) == 0x10000000) {
                        long tgt = decodeAdrVaddr(inst, instVaddr);
                        MatchedAnchor ma = anchors.get(tgt);
                        if (ma != null) {
                            int c = catXrefCount.containsKey(ma.rule.category) ? catXrefCount.get(ma.rule.category) : 0;
                            if (c < 14) {
                                catXrefCount.put(ma.rule.category, c + 1);
                                report.totalXrefsFound++;
                                processXrefMatch(soData, segs, baseVaddr, off, ma, report);
                            }
                        }
                    }
                }
            }
        }

        // Sort each category by confidence descending & cap top 8 per category
        for (List<Ue4OffsetCandidate> list : report.grouped.values()) {
            Collections.sort(list, new Comparator<Ue4OffsetCandidate>() {
                @Override
                public int compare(Ue4OffsetCandidate a, Ue4OffsetCandidate b) {
                    return Integer.compare(b.confidence, a.confidence);
                }
            });
            if (list.size() > 8) {
                list.subList(8, list.size()).clear();
            }
        }
        return report;
    }
}
