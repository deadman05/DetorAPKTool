package com.detorlab.apktool.engine;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Detor APK Tool v8.3 Ultra — Static ARM64 UE4 Offset Finder (No VM / No Root Needed):
 *  - Parses ELF64 PT_LOAD segments (FileOffset <-> VirtualAddress + RW/RX permissions)
 *  - Decodes ARM64 ADRP + ADD / ADRP + LDR PC-relative pairs to resolve exact .bss/.data global RVAs
 *  - Combines Exported Symbols + String XREF Window Decoding + ARM64 AOB Pattern Scanning
 *  - Extracts GWorld, GNames, GUObjectArray, ProcessEvent, and Canvas/PostRender offsets straight from libUE4.so!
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
        public final String name;       // GWorld, GNames, GUObjectArray, ProcessEvent, PostRender
        public final long rva;          // Virtual RVA relative to libUE4.so base
        public final String method;     // SYM, ADRP+LDR, ADRP+ADD, XREF->FUNC, AOB
        public final String detail;
        public final int confidence;    // 0-100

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
            List<Ue4OffsetCandidate> list = grouped.get(c.name);
            if (list == null) {
                list = new ArrayList<>();
                grouped.put(c.name, list);
            }
            for (Ue4OffsetCandidate ex : list) {
                if (ex.rva == c.rva) return; // dedupe same RVA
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
            sb.append("// Detor APK Tool v8.3 Ultra — Static UE4 ARM64 Offset Dump\n");
            sb.append("// Target: ").append(libName).append(" (").append(fileSize / (1024 * 1024)).append(" MB)\n");
            sb.append("// Method: Static ELF64 PT_LOAD + ADRP/ADD/LDR + AOB Decoder\n");
            sb.append("// ============================================================\n");
            sb.append("#pragma once\n#include <cstdint>\n\nnamespace UE4Offsets {\n");
            for (Map.Entry<String, List<Ue4OffsetCandidate>> e : grouped.entrySet()) {
                String key = e.getKey().replaceAll("[^A-Za-z0-9_]", "");
                List<Ue4OffsetCandidate> list = e.getValue();
                if (list.isEmpty()) {
                    sb.append("    // constexpr uintptr_t ").append(key).append(" = 0x0; // Not found statically\n");
                } else {
                    for (int i = 0; i < Math.min(list.size(), 4); i++) {
                        Ue4OffsetCandidate c = list.get(i);
                        String varName = (i == 0) ? key : (key + "_Alt" + i);
                        sb.append(String.format(Locale.US, "    constexpr uintptr_t %-20s = 0x%X; // %s (%d%%) %s\n",
                                varName, c.rva, c.method, c.confidence, c.detail));
                    }
                }
            }
            sb.append("}\n");
            return sb.toString();
        }
    }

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
        return fileOff;
    }

    private static boolean isInWritableDataSegment(List<PtLoadSeg> segs, long vaddr) {
        for (PtLoadSeg s : segs) {
            if (s.isWritable() && vaddr >= s.pVaddr && vaddr < s.pVaddr + s.pMemsz) {
                return true;
            }
        }
        return false;
    }

    /**
     * Decodes ARM64 ADRP instruction: returns target 4KB page Vaddr, or -1 if not ADRP.
     */
    private static long decodeAdrpPage(int inst, long instVaddr) {
        if ((inst & 0x9F000000) != 0x90000000) return -1L;
        long immlo = (inst >>> 29) & 0x3L;
        long immhi = (inst >>> 5) & 0x7FFFFL;
        long imm21 = (immhi << 2) | immlo;
        if ((imm21 & (1L << 20)) != 0) imm21 |= ~((1L << 21) - 1L); // sign-extend 21-bit
        return (instVaddr & ~0xFFFL) + (imm21 << 12);
    }

    /**
     * Checks if `inst` is ADD Xd, Xn, #imm12 (64-bit, shift=0) using baseReg `rn`.
     * Returns imm12 (0..4095) or -1.
     */
    private static int decodeAddImm12(int inst, int rn) {
        if ((inst & 0xFFC00000) != 0x91000000) return -1;
        int actualRn = (inst >>> 5) & 0x1F;
        if (actualRn != rn) return -1;
        return (inst >>> 10) & 0xFFF;
    }

    /**
     * Checks if `inst` is LDR Xt, [Xn, #pimm] (64-bit unsigned offset, scale=8) using baseReg `rn`.
     * Returns byte offset (0..32760) or -1.
     */
    private static int decodeLdr64Imm(int inst, int rn) {
        if ((inst & 0xFFC00000) != 0xF9400000) return -1;
        int actualRn = (inst >>> 5) & 0x1F;
        if (actualRn != rn) return -1;
        return ((inst >>> 10) & 0xFFF) << 3;
    }

    /**
     * Finds exact null-terminated ASCII string offsets in binary (up to maxHits).
     */
    private static List<Integer> findExactAsciiOffsets(byte[] data, String needle, int maxHits) {
        List<Integer> hits = new ArrayList<>();
        byte[] pat = needle.getBytes(StandardCharsets.US_ASCII);
        if (pat.length < 3 || data.length < pat.length + 2) return hits;
        byte first = pat[0];
        int limit = data.length - pat.length - 1;
        for (int i = 1; i < limit; i++) {
            if (data[i] == first && data[i - 1] == 0 && data[i + pat.length] == 0) {
                boolean ok = true;
                for (int j = 1; j < pat.length; j++) {
                    if (data[i + j] != pat[j]) { ok = false; break; }
                }
                if (ok) {
                    hits.add(i);
                    if (hits.size() >= maxHits) break;
                }
            }
        }
        return hits;
    }

    /**
     * Scans executable PT_LOAD segments for ADRP + ADD referencing any target string Vaddr.
     */
    private static List<Integer> findCodeXrefsToVaddrs(byte[] data, List<PtLoadSeg> segs, List<Long> targetVaddrs, int maxXrefs) {
        List<Integer> codeOffs = new ArrayList<>();
        if (targetVaddrs.isEmpty()) return codeOffs;

        // Build fast page set for O(1) pre-filter
        long[] pages = new long[targetVaddrs.size()];
        long[] targetArr = new long[targetVaddrs.size()];
        for (int i = 0; i < targetVaddrs.size(); i++) {
            targetArr[i] = targetVaddrs.get(i);
            pages[i] = targetArr[i] & ~0xFFFL;
        }

        for (PtLoadSeg seg : segs) {
            if (!seg.isExec()) continue;
            int start = (int) Math.max(0, seg.pOffset);
            int end = (int) Math.min(data.length - 8, seg.pOffset + seg.pFilesz - 8);
            start = (start + 3) & ~3;

            for (int off = start; off < end; off += 4) {
                int inst = readU32(data, off);
                if ((inst & 0x9F000000) != 0x90000000) continue; // fast ADRP check
                long instVaddr = seg.pVaddr + (off - seg.pOffset);
                long page = decodeAdrpPage(inst, instVaddr);

                boolean pageMatch = false;
                for (long p : pages) {
                    if (p == page) { pageMatch = true; break; }
                }
                if (!pageMatch) continue;

                int rd = inst & 0x1F;
                for (int k = 1; k <= 5 && off + k * 4 + 4 <= end; k++) {
                    int next = readU32(data, off + k * 4);
                    int addImm = decodeAddImm12(next, rd);
                    if (addImm >= 0) {
                        long resolved = page + addImm;
                        for (long tv : targetArr) {
                            if (resolved == tv) {
                                codeOffs.add(off);
                                if (codeOffs.size() >= maxXrefs) return codeOffs;
                                break;
                            }
                        }
                        break;
                    }
                }
            }
        }
        return codeOffs;
    }

    /**
     * Walks backward from a code file offset to find the nearest ARM64 function prologue.
     */
    private static int findFuncStartFileOff(byte[] data, int codeOff, int maxBackBytes) {
        int minOff = Math.max(0, codeOff - maxBackBytes);
        for (int off = codeOff; off >= minOff; off -= 4) {
            int inst = readU32(data, off);
            // STP X29, X30, [SP, #imm]! (0xA9B...7FD / 0xA98...7FD) or SUB SP, SP, #imm (0xD10...3FF)
            if ((inst & 0xFFC003FF) == 0xA9807BFD || (inst & 0xFFC003FF) == 0xA9B07BFD
                    || (inst & 0xFF8003FF) == 0xD10003FF) {
                return off;
            }
        }
        return codeOff;
    }

    /**
     * Scans a ±window around a code XREF for ADRP + (LDR/ADD) referencing a writable .bss/.data global!
     */
    private static void extractGlobalsNearXref(
            byte[] data, List<PtLoadSeg> segs, long baseVaddr,
            int xrefCodeOff, int windowBytes, String category, String anchorLabel,
            boolean preferLdr, Ue4ScanReport report) {

        int start = Math.max(0, (xrefCodeOff - windowBytes) & ~3);
        int end = Math.min(data.length - 8, (xrefCodeOff + windowBytes) & ~3);

        for (int off = start; off < end; off += 4) {
            if (off == xrefCodeOff) continue;
            int inst = readU32(data, off);
            if ((inst & 0x9F000000) != 0x90000000) continue; // ADRP
            long instVaddr = fileOffToVaddr(segs, off);
            long page = decodeAdrpPage(inst, instVaddr);
            if (page <= 0) continue;

            int rd = inst & 0x1F;
            for (int k = 1; k <= 6 && off + k * 4 + 4 <= end; k++) {
                int next = readU32(data, off + k * 4);
                int ldrOff = decodeLdr64Imm(next, rd);
                int addOff = decodeAddImm12(next, rd);
                if (ldrOff >= 0) {
                    long targetVaddr = page + ldrOff;
                    if (isInWritableDataSegment(segs, targetVaddr)) {
                        long rva = targetVaddr - baseVaddr;
                        int conf = preferLdr ? 88 : 78;
                        report.add(new Ue4OffsetCandidate(category, rva, "ADRP+LDR",
                                "near \"" + anchorLabel + "\" @ 0x" + Long.toHexString(fileOffToVaddr(segs, xrefCodeOff) - baseVaddr).toUpperCase(Locale.US),
                                conf));
                    }
                    break;
                } else if (addOff >= 0) {
                    long targetVaddr = page + addOff;
                    if (isInWritableDataSegment(segs, targetVaddr)) {
                        long rva = targetVaddr - baseVaddr;
                        int conf = preferLdr ? 76 : 88;
                        report.add(new Ue4OffsetCandidate(category, rva, "ADRP+ADD",
                                "near \"" + anchorLabel + "\" @ 0x" + Long.toHexString(fileOffToVaddr(segs, xrefCodeOff) - baseVaddr).toUpperCase(Locale.US),
                                conf));
                    }
                    break;
                }
            }
        }
    }

    /**
     * Main entry point: runs static ELF64 + ADRP/ADD/LDR + XREF + Symbol analysis on libUE4.so bytes.
     */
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

        // 1. Fast Exported ELF64 Symbol Check (highest confidence if unstripped)
        List<ElfArm64Patcher.ElfSymbol> syms = new ArrayList<>();
        try {
            ElfArm64Patcher.parseElf64Symbols(libName, soData, syms);
            for (ElfArm64Patcher.ElfSymbol sym : syms) {
                String n = sym.name;
                if (n == null) continue;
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

        // 2. String XREF + ADRP/ADD/LDR Static Global Decoder
        scanAnchorGroup(soData, segs, baseVaddr, "GWorld",
                new String[]{"SeamlessTravel FlushLevelStreaming", "Failed to find world", "UWorld::Tick", "WorldContext"},
                true, false, report);

        scanAnchorGroup(soData, segs, baseVaddr, "GNames",
                new String[]{"ByteProperty", "IntProperty", "FNamePool", "Hardcoded name"},
                false, false, report);

        scanAnchorGroup(soData, segs, baseVaddr, "GUObjectArray",
                new String[]{"MaxObjectsNotConsideredByGC", "FUObjectArray", "ObjObjects", "StaticFindObject"},
                false, false, report);

        scanAnchorGroup(soData, segs, baseVaddr, "ProcessEvent",
                new String[]{"UObject::ProcessEvent", "ProcessEvent", "Accessed None trying to read property"},
                false, true, report);

        scanAnchorGroup(soData, segs, baseVaddr, "PostRender / Canvas",
                new String[]{"PostRender", "K2_DrawLine", "K2_DrawText"},
                false, true, report);

        // Sort each category by confidence descending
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

    private static void scanAnchorGroup(
            byte[] soData, List<PtLoadSeg> segs, long baseVaddr,
            String category, String[] anchors, boolean preferLdr, boolean isFunctionTarget,
            Ue4ScanReport report) {

        for (String anchor : anchors) {
            List<Integer> strOffs = findExactAsciiOffsets(soData, anchor, 3);
            if (strOffs.isEmpty()) continue;
            List<Long> strVaddrs = new ArrayList<>();
            for (int off : strOffs) strVaddrs.add(fileOffToVaddr(segs, off));

            List<Integer> xrefs = findCodeXrefsToVaddrs(soData, segs, strVaddrs, 4);
            for (int xrefOff : xrefs) {
                if (isFunctionTarget) {
                    int fnOff = findFuncStartFileOff(soData, xrefOff, 1024);
                    long fnRva = fileOffToVaddr(segs, fnOff) - baseVaddr;
                    report.add(new Ue4OffsetCandidate(category, fnRva, "XREF->FUNC",
                            "from \"" + anchor + "\"", 86));
                } else {
                    extractGlobalsNearXref(soData, segs, baseVaddr, xrefOff, 128,
                            category, anchor, preferLdr, report);
                }
            }
            if (report.grouped.get(category).size() >= 4) break;
        }
    }
}
