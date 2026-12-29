package com.detorlab.apktool.engine;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Detor APK Tool v8.3.2 Ultra — Static ARM64 UE4 Offset Finder (.bss-Locked + UTF-16LE + BL Callee):
 *  - Parses ELF64 PT_LOAD + PT_DYNAMIC (DT_PLTGOT) + optional Section Headers (.bss / .got)
 *  - Strictly locks GWorld / GEngine / GNames / GUObjectArray to uninitialized .bss (kills .got & .data.rel.ro false positives!)
 *  - Single-pass UTF-16LE (TCHAR) + ASCII anchor scanner with exact-match rules (blocks UByteProperty & Slate/Lua noise)
 *  - Follows 1-level ARM64 BL singleton getters (e.g., UE 4.18 FName::GetNames()) to resolve .bss pointers
 *  - Applies multi-XREF consensus boost & cross-category generic-global penalty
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
        public long bssStart() { return pVaddr + pFilesz; }
        public long bssEnd() { return pVaddr + pMemsz; }
    }

    private static class VaddrRange {
        final long start;
        final long end;

        VaddrRange(long start, long end) {
            this.start = start;
            this.end = end;
        }

        boolean contains(long va) {
            return va >= start && va < end;
        }
    }

    public static class Ue4OffsetCandidate {
        public final String name;
        public final long rva;
        public String method;
        public String detail;
        public int confidence;
        public int refCount;

        public Ue4OffsetCandidate(String name, long rva, String method, String detail, int confidence) {
            this.name = name;
            this.rva = rva;
            this.method = method;
            this.detail = detail;
            this.confidence = confidence;
            this.refCount = 1;
        }

        public String displayLine() {
            String refTag = refCount > 1 ? (" [x" + refCount + "]") : "";
            return String.format(Locale.US, "[%s | %s | %d%%%s] 0x%X — %s",
                    name, method, confidence, refTag, rva, detail);
        }
    }

    public static class Ue4ScanReport {
        public final String libName;
        public final long fileSize;
        public final long baseVaddr;
        public final int ptLoadCount;
        public long bssStartRva = 0L;
        public long bssEndRva = 0L;
        public boolean strictBssMode = false;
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
            grouped.put("GEngine", new ArrayList<>());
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
            for (Ue4OffsetCandidate ex : list) {
                if (ex.rva == c.rva) {
                    ex.refCount++;
                    if (c.confidence > ex.confidence) {
                        ex.confidence = c.confidence;
                        ex.method = c.method;
                        ex.detail = c.detail;
                    }
                    ex.confidence = Math.min(97, ex.confidence + 4);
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
            sb.append("// Detor APK Tool v8.3.2 Ultra — Static UE4 ARM64 Offset Dump\n");
            sb.append("// Target: ").append(libName).append(" (").append(fileSize / (1024 * 1024)).append(" MB)\n");
            if (strictBssMode) {
                sb.append(String.format(Locale.US, "// .bss Lock: 0x%X - 0x%X (.got/.data.rel.ro filtered)\n",
                        bssStartRva, bssEndRva));
            }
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
                        String refNote = c.refCount > 1 ? (" x" + c.refCount + " refs") : "";
                        sb.append(String.format(Locale.US, "    constexpr uintptr_t %-22s = 0x%X; // %s (%d%%%s) %s\n",
                                varName, c.rva, c.method, c.confidence, refNote, c.detail));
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
        final boolean exactMatch;
        final boolean preferLdr;
        final boolean isFunctionTarget;
        final boolean allowBlFollow;
        final int bonusConf;

        AnchorRule(String category, String keyword, boolean exactMatch,
                   boolean preferLdr, boolean isFunctionTarget, boolean allowBlFollow, int bonusConf) {
            this.category = category;
            this.keywordLower = keyword.toLowerCase(Locale.US);
            this.exactMatch = exactMatch;
            this.preferLdr = preferLdr;
            this.isFunctionTarget = isFunctionTarget;
            this.allowBlFollow = allowBlFollow;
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
        // ---- GWorld (Strict UE 4.18 & UE 4.2x — NO DrawMaterialToRenderTarget / WorldContext noise!) ----
        new AnchorRule("GWorld", "seamlesstravel flushlevelstreaming", false, true, false, true, 8),
        new AnchorRule("GWorld", "seamlesstravel to:", false, true, false, true, 7),
        new AnchorRule("GWorld", "failed to find world", false, true, false, true, 7),
        new AnchorRule("GWorld", "uworld::cleanupworld", false, true, false, true, 7),
        new AnchorRule("GWorld", "uworld::tick", false, true, false, true, 6),
        new AnchorRule("GWorld", "bringing world ", false, true, false, true, 6),
        new AnchorRule("GWorld", "loadmap: ", false, true, false, true, 5),
        new AnchorRule("GWorld", "browse: ", false, true, false, true, 5),
        new AnchorRule("GWorld", "gworld", true, true, false, true, 8),

        // ---- GEngine (UEngine* GEngine -> GameViewport -> World + PostRender VTable!) ----
        new AnchorRule("GEngine", "failed to create gameviewportclient", false, true, false, true, 8),
        new AnchorRule("GEngine", "uengine::init", false, true, false, true, 7),
        new AnchorRule("GEngine", "exiting due to unreachable", false, true, false, true, 6),
        new AnchorRule("GEngine", "r.screenpercentage", false, true, false, false, 5),
        new AnchorRule("GEngine", "gameviewportclient", true, true, false, true, 6),
        new AnchorRule("GEngine", "gengine", true, true, false, true, 8),

        // ---- GNames (EXACT matches for UE 4.18 FName::StaticInit — blocks UByteProperty!) ----
        new AnchorRule("GNames", "byteproperty", true, true, false, true, 8),
        new AnchorRule("GNames", "intproperty", true, true, false, true, 7),
        new AnchorRule("GNames", "boolproperty", true, true, false, true, 7),
        new AnchorRule("GNames", "floatproperty", true, true, false, true, 6),
        new AnchorRule("GNames", "objectproperty", true, true, false, true, 6),
        new AnchorRule("GNames", "hardcoded name", false, true, false, true, 8),
        new AnchorRule("GNames", "remember to increment max_networked_hardcoded_name", false, true, false, true, 9),
        new AnchorRule("GNames", "fnamepool", false, false, false, true, 8),
        new AnchorRule("GNames", "tnameentryarray", false, true, false, true, 8),
        new AnchorRule("GNames", "fname::init", false, true, false, true, 7),
        new AnchorRule("GNames", "invalid name index", false, true, false, true, 7),

        // ---- GUObjectArray (FUObjectArray — proven .bss hit in UE 4.18!) ----
        new AnchorRule("GUObjectArray", "gc.maxobjectsnotconsideredbygc", false, false, false, false, 9),
        new AnchorRule("GUObjectArray", "maxobjectsnotconsideredbygc", false, false, false, false, 8),
        new AnchorRule("GUObjectArray", "maximum number of uobjects", false, false, false, false, 8),
        new AnchorRule("GUObjectArray", "illegal call to staticfindobjectfast", false, false, false, false, 7),
        new AnchorRule("GUObjectArray", "fuobjectarray", false, false, false, false, 7),
        new AnchorRule("GUObjectArray", "guobjectarray", true, false, false, false, 9),
        new AnchorRule("GUObjectArray", "objobjects", true, false, false, false, 6),

        // ---- ProcessEvent (Real UObject::ProcessEvent prioritized over StepExplicitProperty) ----
        new AnchorRule("ProcessEvent", "uobject::processevent", false, false, true, false, 10),
        new AnchorRule("ProcessEvent", "infinite script recursion", false, false, true, false, 9),
        new AnchorRule("ProcessEvent", "runaway loop detected", false, false, true, false, 7),
        new AnchorRule("ProcessEvent", "accessed none trying to call function", false, false, true, false, 8),
        new AnchorRule("ProcessEvent", "processevent", true, false, true, false, 8),
        new AnchorRule("ProcessEvent", "callfunctionbynamewitharguments", false, false, true, false, 5),
        new AnchorRule("ProcessEvent", "accessed none trying to read", false, false, true, false, 2),

        // ---- PostRender / Canvas (Real UGameViewportClient::PostRender / AHUD::PostRender / K2_Draw*) ----
        new AnchorRule("PostRender / Canvas", "postrender", true, false, true, false, 9),
        new AnchorRule("PostRender / Canvas", "ugameviewportclient::draw", false, false, true, false, 9),
        new AnchorRule("PostRender / Canvas", "ahud::postrender", false, false, true, false, 9),
        new AnchorRule("PostRender / Canvas", "drawtransition", true, false, true, false, 7),
        new AnchorRule("PostRender / Canvas", "drawhud", true, false, true, false, 8),
        new AnchorRule("PostRender / Canvas", "k2_drawline", true, false, true, false, 8),
        new AnchorRule("PostRender / Canvas", "k2_drawtext", true, false, true, false, 8),
        new AnchorRule("PostRender / Canvas", "k2_drawbox", true, false, true, false, 7),
        new AnchorRule("PostRender / Canvas", "k2_project", true, false, true, false, 8),
        new AnchorRule("PostRender / Canvas", "showhud", true, false, true, false, 6),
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

    /**
     * Collects .got / .got.plt Vaddr ranges from Section Headers (if present) and PT_DYNAMIC DT_PLTGOT.
     */
    private static List<VaddrRange> parseGotRanges(byte[] data, List<PtLoadSeg> segs) {
        List<VaddrRange> gotRanges = new ArrayList<>();
        if (data == null || data.length < 64) return gotRanges;

        // 1. Check ELF64 Section Headers for .got / .got.plt
        long eShoff = readU64(data, 40);
        int eShentsize = readU16(data, 58);
        int eShnum = readU16(data, 60);
        int eShstrndx = readU16(data, 62);
        if (eShoff > 0 && eShentsize >= 64 && eShnum > 0 && eShstrndx < eShnum) {
            long shstrHdr = eShoff + (long) eShstrndx * eShentsize;
            if (shstrHdr > 0 && shstrHdr + 64 <= data.length) {
                long strOff = readU64(data, (int) shstrHdr + 24);
                long strSz = readU64(data, (int) shstrHdr + 32);
                if (strOff > 0 && strOff + strSz <= data.length) {
                    for (int i = 0; i < eShnum; i++) {
                        long hdr = eShoff + (long) i * eShentsize;
                        if (hdr + 64 > data.length) break;
                        int nameIdx = readU32(data, (int) hdr);
                        long shAddr = readU64(data, (int) hdr + 16);
                        long shSize = readU64(data, (int) hdr + 32);
                        if (nameIdx >= 0 && nameIdx < strSz && shAddr > 0 && shSize > 0) {
                            String name = readCString(data, (int) (strOff + nameIdx), 32);
                            if (name.equals(".got") || name.equals(".got.plt") || name.equals(".data.rel.ro")) {
                                gotRanges.add(new VaddrRange(shAddr, shAddr + shSize));
                            }
                        }
                    }
                }
            }
        }

        // 2. Fallback: PT_DYNAMIC -> DT_PLTGOT (tag=3) covers GOT window even when sections are stripped
        long ePhoff = readU64(data, 32);
        int ePhentsize = readU16(data, 54);
        int ePhnum = readU16(data, 56);
        for (int i = 0; i < ePhnum; i++) {
            int pos = (int) (ePhoff + (long) i * ePhentsize);
            if (pos < 0 || pos + 56 > data.length) break;
            if (readU32(data, pos) == 2) { // PT_DYNAMIC
                long dynOff = readU64(data, pos + 8);
                long dynSz = readU64(data, pos + 32);
                long pltGot = 0L;
                long pltRelSz = 0L;
                for (long p = dynOff; p + 16 <= dynOff + dynSz && p + 16 <= data.length; p += 16) {
                    long tag = readU64(data, (int) p);
                    long val = readU64(data, (int) p + 8);
                    if (tag == 0) break;
                    if (tag == 3) pltGot = val;       // DT_PLTGOT
                    else if (tag == 2) pltRelSz = val; // DT_PLTRELSZ
                }
                if (pltGot > 0) {
                    long estSz = Math.max(0x10000L, pltRelSz);
                    long start = Math.max(0L, pltGot - 0x8000L);
                    gotRanges.add(new VaddrRange(start, pltGot + estSz));
                }
                break;
            }
        }
        return gotRanges;
    }

    private static String readCString(byte[] data, int off, int maxLen) {
        if (off < 0 || off >= data.length) return "";
        int end = off;
        int limit = Math.min(data.length, off + maxLen);
        while (end < limit && data[end] != 0) end++;
        return new String(data, off, end - off, StandardCharsets.US_ASCII);
    }

    private static List<VaddrRange> computeBssRanges(List<PtLoadSeg> segs) {
        List<VaddrRange> bss = new ArrayList<>();
        for (PtLoadSeg s : segs) {
            if (s.isWritable() && s.pMemsz > s.pFilesz + 0x1000L) {
                bss.add(new VaddrRange(s.bssStart(), s.bssEnd()));
            }
        }
        return bss;
    }

    private static long fileOffToVaddr(List<PtLoadSeg> segs, long fileOff) {
        for (PtLoadSeg s : segs) {
            if (fileOff >= s.pOffset && fileOff < s.pOffset + s.pFilesz) {
                return s.pVaddr + (fileOff - s.pOffset);
            }
        }
        return -1L;
    }

    private static int vaddrToFileOff(List<PtLoadSeg> segs, long vaddr) {
        for (PtLoadSeg s : segs) {
            if (vaddr >= s.pVaddr && vaddr < s.pVaddr + s.pFilesz) {
                return (int) (s.pOffset + (vaddr - s.pVaddr));
            }
        }
        return -1;
    }

    private static boolean isValidGlobalTarget(
            List<PtLoadSeg> segs, List<VaddrRange> bssRanges, List<VaddrRange> gotRanges, long vaddr) {
        // Always reject known .got / .got.plt / .data.rel.ro addresses!
        for (VaddrRange g : gotRanges) {
            if (g.contains(vaddr)) return false;
        }
        // Standard APK .so: strictly require .bss range (uninitialized globals: GWorld, GEngine, GNames, GUObjectArray)
        if (!bssRanges.isEmpty()) {
            for (VaddrRange b : bssRanges) {
                if (b.contains(vaddr)) return true;
            }
            return false;
        }
        // Fallback for RAM-dumped .so where pFilesz was expanded to pMemsz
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

    /**
     * Decodes ARM64 BL #imm26 instruction -> target virtual address, or -1 if not BL.
     */
    private static long decodeBlTarget(int inst, long instVaddr) {
        if ((inst & 0xFC000000) != 0x94000000) return -1L;
        long imm26 = inst & 0x03FFFFFFL;
        if ((imm26 & (1L << 25)) != 0) imm26 |= ~((1L << 26) - 1L);
        return instVaddr + (imm26 << 2);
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
        // Explicit UE4 false-positive exclusions
        if (lower.contains("drawmaterialtorendertarget")
                || lower.contains("sconstraintcanvas")
                || lower.contains("addchildtocanvas")
                || lower.startsWith("uenums.")
                || lower.contains("delegatesignature")
                || lower.startsWith("ubyteproperty")
                || lower.startsWith("uintproperty")
                || lower.startsWith("uboolproperty")
                || lower.startsWith("ufloatproperty")
                || lower.startsWith("uobjectproperty")) {
            return null;
        }
        for (AnchorRule r : RULES) {
            if (r.exactMatch) {
                if (lower.equals(r.keywordLower)) return r;
            } else {
                if (lower.contains(r.keywordLower)) return r;
            }
        }
        return null;
    }

    private static Map<Long, MatchedAnchor> collectAllAnchors(
            byte[] data, List<PtLoadSeg> segs, Ue4ScanReport report) {

        Map<Long, MatchedAnchor> anchors = new HashMap<>();
        int maxAnchors = 1600;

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

        // Pass B: Null-terminated UTF-16LE (UE4 Android TCHAR) strings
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
        return s.length() > 36 ? (s.substring(0, 33) + "...") : s;
    }

    /**
     * Scans a small singleton getter callee (e.g., FName::GetNames() / GetWorld()) for .bss ADRP+LDR/ADD.
     */
    private static int inspectSmallBlCalleeForBss(
            byte[] data, List<PtLoadSeg> segs, List<VaddrRange> bssRanges, List<VaddrRange> gotRanges,
            long baseVaddr, long calleeVaddr, MatchedAnchor ma, String tag, Ue4ScanReport report) {

        int calleeOff = vaddrToFileOff(segs, calleeVaddr);
        if (calleeOff < 0 || calleeOff + 16 >= data.length) return 0;

        // Only inspect compact getter functions (first 24 instructions; stop at RET 0xD65F03C0)
        int maxEnd = Math.min(data.length - 8, calleeOff + 24 * 4);
        int found = 0;
        for (int off = calleeOff; off < maxEnd; off += 4) {
            int inst = readU32(data, off);
            if (inst == 0xD65F03C0) break; // RET
            if ((inst & 0x9F000000) != 0x90000000) continue; // ADRP
            long instVaddr = calleeVaddr + (off - calleeOff);
            long page = decodeAdrpPage(inst, instVaddr);
            if (page <= 0) continue;
            int rd = inst & 0x1F;
            for (int k = 1; k <= 6 && off + k * 4 + 4 <= maxEnd; k++) {
                int next = readU32(data, off + k * 4);
                int ldrOff = decodeLdr64Imm(next, rd);
                int addOff = decodeAddImm12(next, rd);
                if (ldrOff >= 0) {
                    long targetVa = page + ldrOff;
                    if (isValidGlobalTarget(segs, bssRanges, gotRanges, targetVa)) {
                        long rva = targetVa - baseVaddr;
                        int conf = Math.min(93, (ma.rule.preferLdr ? 81 : 74) + ma.rule.bonusConf);
                        report.add(new Ue4OffsetCandidate(
                                ma.rule.category, rva, "BL->ADRP+LDR",
                                "via 0x" + Long.toHexString(calleeVaddr - baseVaddr).toUpperCase(Locale.US) + " (" + tag + ")",
                                conf));
                        found++;
                    }
                    break;
                } else if (addOff >= 0) {
                    long targetVa = page + addOff;
                    if (isValidGlobalTarget(segs, bssRanges, gotRanges, targetVa)) {
                        long rva = targetVa - baseVaddr;
                        int conf = Math.min(93, (ma.rule.preferLdr ? 74 : 81) + ma.rule.bonusConf);
                        report.add(new Ue4OffsetCandidate(
                                ma.rule.category, rva, "BL->ADRP+ADD",
                                "via 0x" + Long.toHexString(calleeVaddr - baseVaddr).toUpperCase(Locale.US) + " (" + tag + ")",
                                conf));
                        found++;
                    }
                    break;
                }
            }
            if (found >= 2) break;
        }
        return found;
    }

    private static void processXrefMatch(
            byte[] data, List<PtLoadSeg> segs, List<VaddrRange> bssRanges, List<VaddrRange> gotRanges,
            long baseVaddr, int xrefCodeOff, MatchedAnchor ma, Ue4ScanReport report) {

        String tag = (ma.isUtf16 ? "UTF16:\"" : "ASCII:\"") + shortLabel(ma.text) + "\"";
        long xrefRva = fileOffToVaddr(segs, xrefCodeOff) - baseVaddr;

        if (ma.rule.isFunctionTarget) {
            int fnOff = findFuncStartFileOff(data, xrefCodeOff, 1536);
            long fnRva = fileOffToVaddr(segs, fnOff) - baseVaddr;
            report.add(new Ue4OffsetCandidate(
                    ma.rule.category, fnRva, "XREF->FUNC",
                    tag + " (ref 0x" + Long.toHexString(xrefRva).toUpperCase(Locale.US) + ")",
                    Math.min(95, 80 + ma.rule.bonusConf)));
            return;
        }

        // 1. Scan ±256 bytes around XREF for direct .bss ADRP + (LDR/ADD)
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
                    long targetVa = page + ldrOff;
                    if (isValidGlobalTarget(segs, bssRanges, gotRanges, targetVa)) {
                        long rva = targetVa - baseVaddr;
                        int conf = Math.min(96, (ma.rule.preferLdr ? 84 : 76) + ma.rule.bonusConf);
                        report.add(new Ue4OffsetCandidate(
                                ma.rule.category, rva, "ADRP+LDR",
                                "near " + tag + " @ 0x" + Long.toHexString(xrefRva).toUpperCase(Locale.US),
                                conf));
                        foundGlobalsHere++;
                    }
                    break;
                } else if (addOff >= 0) {
                    long targetVa = page + addOff;
                    if (isValidGlobalTarget(segs, bssRanges, gotRanges, targetVa)) {
                        long rva = targetVa - baseVaddr;
                        int conf = Math.min(96, (ma.rule.preferLdr ? 76 : 84) + ma.rule.bonusConf);
                        report.add(new Ue4OffsetCandidate(
                                ma.rule.category, rva, "ADRP+ADD",
                                "near " + tag + " @ 0x" + Long.toHexString(xrefRva).toUpperCase(Locale.US),
                                conf));
                        foundGlobalsHere++;
                    }
                    break;
                }
                if ((next & 0x1F) == rd && ((next & 0x9F000000) == 0x90000000 || (next & 0x7F000000) == 0x52000000)) {
                    break;
                }
            }
        }

        // 2. Follow 1-level BL singleton getters within ±96 bytes (catches FName::GetNames() / GetWorld()!)
        if (ma.rule.allowBlFollow && foundGlobalsHere == 0) {
            int blStart = Math.max(0, (xrefCodeOff - 96) & ~3);
            int blEnd = Math.min(data.length - 4, (xrefCodeOff + 96) & ~3);
            Set<Long> visitedCallees = new HashSet<>();
            for (int off = blStart; off < blEnd; off += 4) {
                int inst = readU32(data, off);
                long instVaddr = fileOffToVaddr(segs, off);
                long calleeVa = decodeBlTarget(inst, instVaddr);
                if (calleeVa > 0 && visitedCallees.add(calleeVa)) {
                    foundGlobalsHere += inspectSmallBlCalleeForBss(
                            data, segs, bssRanges, gotRanges, baseVaddr, calleeVa, ma, tag, report);
                    if (visitedCallees.size() >= 4) break;
                }
            }
        }

        // 3. Fallback: record enclosing function RVA for manual ARM64 disassembly
        if (foundGlobalsHere == 0) {
            int fnOff = findFuncStartFileOff(data, xrefCodeOff, 1024);
            long fnRva = fileOffToVaddr(segs, fnOff) - baseVaddr;
            report.add(new Ue4OffsetCandidate(
                    ma.rule.category, fnRva, "FUNC-REF",
                    "caller of " + tag,
                    Math.min(72, 62 + ma.rule.bonusConf)));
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

        List<VaddrRange> bssRanges = computeBssRanges(segs);
        List<VaddrRange> gotRanges = parseGotRanges(soData, segs);
        if (!bssRanges.isEmpty()) {
            report.strictBssMode = true;
            report.bssStartRva = bssRanges.get(0).start - baseVaddr;
            report.bssEndRva = bssRanges.get(bssRanges.size() - 1).end - baseVaddr;
        }

        // 1. Exported ELF64 Symbol Check
        List<ElfArm64Patcher.ElfSymbol> syms = new ArrayList<>();
        try {
            ElfArm64Patcher.parseElf64Symbols(libName, soData, syms);
            for (ElfArm64Patcher.ElfSymbol sym : syms) {
                String n = sym.name;
                if (n == null || ElfArm64Patcher.isNoiseString(n)) continue;
                if (n.equals("GWorld") || n.endsWith("GWorldE")) {
                    report.add(new Ue4OffsetCandidate("GWorld", sym.vaddr - baseVaddr, "SYM", n, 98));
                } else if (n.equals("GEngine") || n.endsWith("GEngineE")) {
                    report.add(new Ue4OffsetCandidate("GEngine", sym.vaddr - baseVaddr, "SYM", n, 98));
                } else if (n.equals("GNames") || n.contains("NamePoolData") || n.contains("FName8GetNames")) {
                    report.add(new Ue4OffsetCandidate("GNames", sym.vaddr - baseVaddr, "SYM", n, 98));
                } else if (n.equals("GUObjectArray") || n.contains("GUObjectArray")) {
                    report.add(new Ue4OffsetCandidate("GUObjectArray", sym.vaddr - baseVaddr, "SYM", n, 98));
                } else if (n.contains("UObject12ProcessEvent")) {
                    report.add(new Ue4OffsetCandidate("ProcessEvent", sym.vaddr - baseVaddr, "SYM", n, 98));
                } else if (n.contains("PostRender") && (n.contains("Viewport") || n.contains("HUD") || n.contains("Canvas"))) {
                    report.add(new Ue4OffsetCandidate("PostRender / Canvas", sym.vaddr - baseVaddr, "SYM", n, 95));
                }
            }
        } catch (Throwable ignored) {}

        // 2. Single-pass ASCII + UTF-16LE Anchor Collection
        Map<Long, MatchedAnchor> anchors = collectAllAnchors(soData, segs, report);
        if (!anchors.isEmpty()) {
            HashMap<Long, Boolean> anchorPages = new HashMap<>(anchors.size() * 2);
            for (Long va : anchors.keySet()) {
                anchorPages.put(va & ~0xFFFL, Boolean.TRUE);
            }

            Map<String, Integer> catXrefCount = new HashMap<>();

            // 3. Single-pass ARM64 .text scan (ADRP+ADD + ADR)
            for (PtLoadSeg seg : segs) {
                if (!seg.isExec()) continue;
                int start = (int) Math.max(0, seg.pOffset);
                int end = (int) Math.min(soData.length - 8, seg.pOffset + seg.pFilesz - 8);
                start = (start + 3) & ~3;

                for (int off = start; off < end; off += 4) {
                    int inst = readU32(soData, off);
                    long instVaddr = seg.pVaddr + (off - seg.pOffset);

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
                                    if (c < 18) {
                                        catXrefCount.put(ma.rule.category, c + 1);
                                        report.totalXrefsFound++;
                                        processXrefMatch(soData, segs, bssRanges, gotRanges, baseVaddr, off, ma, report);
                                    }
                                }
                                break;
                            }
                            if ((next & 0x1F) == rd && ((next & 0x9F000000) == 0x90000000 || (next & 0x7F000000) == 0x52000000)) {
                                break;
                            }
                        }
                    } else if ((inst & 0x9F000000) == 0x10000000) {
                        long tgt = decodeAdrVaddr(inst, instVaddr);
                        MatchedAnchor ma = anchors.get(tgt);
                        if (ma != null) {
                            int c = catXrefCount.containsKey(ma.rule.category) ? catXrefCount.get(ma.rule.category) : 0;
                            if (c < 18) {
                                catXrefCount.put(ma.rule.category, c + 1);
                                report.totalXrefsFound++;
                                processXrefMatch(soData, segs, bssRanges, gotRanges, baseVaddr, off, ma, report);
                            }
                        }
                    }
                }
            }
        }

        // 4. Penalize generic runtime globals that appear across 3+ unrelated global categories
        Map<Long, Integer> crossCatCount = new HashMap<>();
        String[] globalCats = new String[]{"GWorld", "GEngine", "GNames", "GUObjectArray"};
        for (String gc : globalCats) {
            List<Ue4OffsetCandidate> list = report.grouped.get(gc);
            if (list == null) continue;
            for (Ue4OffsetCandidate c : list) {
                crossCatCount.put(c.rva, (crossCatCount.containsKey(c.rva) ? crossCatCount.get(c.rva) : 0) + 1);
            }
        }
        for (String gc : globalCats) {
            List<Ue4OffsetCandidate> list = report.grouped.get(gc);
            if (list == null) continue;
            for (Ue4OffsetCandidate c : list) {
                Integer cc = crossCatCount.get(c.rva);
                if (cc != null && cc >= 3) {
                    c.confidence = Math.max(25, c.confidence - 25);
                    c.detail = c.detail + " [shared-bss]";
                }
            }
        }

        // 5. Sort each category by confidence desc, then refCount desc, cap top 8
        for (List<Ue4OffsetCandidate> list : report.grouped.values()) {
            Collections.sort(list, new Comparator<Ue4OffsetCandidate>() {
                @Override
                public int compare(Ue4OffsetCandidate a, Ue4OffsetCandidate b) {
                    int cmp = Integer.compare(b.confidence, a.confidence);
                    if (cmp != 0) return cmp;
                    return Integer.compare(b.refCount, a.refCount);
                }
            });
            if (list.size() > 8) {
                list.subList(8, list.size()).clear();
            }
        }
        return report;
    }
}
