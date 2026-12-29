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
 * Detor APK Tool v8.4 Ultra — Complete Static ARM64 UE4 Offset Finder (Shipping-Ready, Zero VM / Zero Root):
 *  1. ELF64 PT_LOAD + PT_DYNAMIC (DT_PLTGOT) + optional Section Headers (.bss lock, .got/.data.rel.ro rejected)
 *  2. Full-.text .bss Hot-Pointer Frequency Histogram (surfaces GWorld, GEngine, GNames, GUObjectArray even with 0 logs!)
 *  3. Zero-String ARM64 GNames Chunk Pattern Scanner:
 *     - UE 4.18 TNameEntryArray: (LSR/ASR/SBFX/UBFX #14) + (AND #0x3FFF / UBFX #0,#14) + .bss ADRP+LDR/BL
 *     - UE 4.23+ FNamePool     : (LSR/ASR #16) + (AND #0xFFFF / UXTH) + .bss ADRP+ADD/LDR
 *  4. .data.rel.ro FNameNativeFuncPtr Table Scanner (finds K2_DrawLine, K2_DrawText, K2_Project, PostRender, DrawHUD)
 *  5. Shipping-safe UTF-16LE (TCHAR) + ASCII XREF Engine + 1-level BL singleton getter follower (CVar-free!)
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
        public boolean isReadable() { return (pFlags & 4) != 0; }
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
        public int bssHotRefs;

        public Ue4OffsetCandidate(String name, long rva, String method, String detail, int confidence) {
            this.name = name;
            this.rva = rva;
            this.method = method;
            this.detail = detail;
            this.confidence = confidence;
            this.refCount = 1;
            this.bssHotRefs = 0;
        }

        public String displayLine() {
            StringBuilder meta = new StringBuilder();
            meta.append(confidence).append("%");
            if (refCount > 1) meta.append(" x").append(refCount);
            if (bssHotRefs >= 5) meta.append(" hot=").append(bssHotRefs);
            return String.format(Locale.US, "[%s | %s | %s] 0x%X — %s",
                    name, method, meta.toString(), rva, detail);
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
        public int chunkPatternHits;
        public int nativeTableHits;
        public int uniqueBssHotGlobals;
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
            grouped.put("Top .bss Hot Pointers", new ArrayList<>());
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
                    ex.confidence = Math.min(98, ex.confidence + 3);
                    return;
                }
            }
            list.add(c);
        }

        public long getTopRva(String category) {
            List<Ue4OffsetCandidate> list = grouped.get(category);
            if (list == null || list.isEmpty()) return 0L;
            return list.get(0).rva;
        }

        public int totalFound() {
            int n = 0;
            for (List<Ue4OffsetCandidate> l : grouped.values()) n += l.size();
            return n;
        }

        public String toCppHeader() {
            StringBuilder sb = new StringBuilder();
            sb.append("// ============================================================\n");
            sb.append("// Detor APK Tool v8.4 Ultra — Static UE4 ARM64 Offset Dump\n");
            sb.append("// Target    : ").append(libName).append(" (").append(fileSize / (1024 * 1024)).append(" MB)\n");
            if (strictBssMode) {
                sb.append(String.format(Locale.US, "// .bss Lock : 0x%X - 0x%X (unique hot globals=%d)\n",
                        bssStartRva, bssEndRva, uniqueBssHotGlobals));
            }
            sb.append("// Signals   : ASCII=").append(asciiAnchorsMatched)
              .append(", UTF16=").append(utf16AnchorsMatched)
              .append(", XREFs=").append(totalXrefsFound)
              .append(", GNamesPat=").append(chunkPatternHits)
              .append(", NativeTbl=").append(nativeTableHits).append("\n");
            sb.append("// ============================================================\n");
            sb.append("#pragma once\n#include <cstdint>\n\nnamespace UE4Offsets {\n");
            for (Map.Entry<String, List<Ue4OffsetCandidate>> e : grouped.entrySet()) {
                String cat = e.getKey();
                boolean isHotList = cat.equals("Top .bss Hot Pointers");
                String key = cat.replaceAll("[^A-Za-z0-9_]", "");
                List<Ue4OffsetCandidate> list = e.getValue();
                if (isHotList) {
                    sb.append("\n    // --- Top .bss Hot Pointers (Shipping Fallback: GEngine / GWorld / GNames / GMalloc) ---\n");
                    int maxH = Math.min(list.size(), 10);
                    for (int i = 0; i < maxH; i++) {
                        Ue4OffsetCandidate c = list.get(i);
                        sb.append(String.format(Locale.US, "    constexpr uintptr_t HotBss_%-15d = 0x%X; // %s (%s)\n",
                                i + 1, c.rva, c.method, c.detail));
                    }
                    continue;
                }
                if (list.isEmpty()) {
                    sb.append("    // constexpr uintptr_t ").append(key).append(" = 0x0; // Not found statically\n");
                } else {
                    for (int i = 0; i < Math.min(list.size(), 5); i++) {
                        Ue4OffsetCandidate c = list.get(i);
                        String varName = (i == 0) ? key : (key + "_Alt" + i);
                        String extra = "";
                        if (c.refCount > 1) extra += " x" + c.refCount;
                        if (c.bssHotRefs >= 5) extra += " hot=" + c.bssHotRefs;
                        sb.append(String.format(Locale.US, "    constexpr uintptr_t %-22s = 0x%X; // %s (%d%%%s) %s\n",
                                varName, c.rva, c.method, c.confidence, extra, c.detail));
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
        // ---- GWorld (Shipping + Dev anchors, NO DrawMaterialToRenderTarget / WorldContext CVar noise) ----
        new AnchorRule("GWorld", "seamlesstravel flushlevelstreaming", false, true, false, true, 9),
        new AnchorRule("GWorld", "seamlesstravel to:", false, true, false, true, 8),
        new AnchorRule("GWorld", "failed to find world", false, true, false, true, 8),
        new AnchorRule("GWorld", "uworld::cleanupworld", false, true, false, true, 8),
        new AnchorRule("GWorld", "uworld::tick", false, true, false, true, 7),
        new AnchorRule("GWorld", "bringing world ", false, true, false, true, 7),
        new AnchorRule("GWorld", "persistentlevel", true, true, false, true, 6),
        new AnchorRule("GWorld", "worldsettings", true, true, false, true, 5),
        new AnchorRule("GWorld", "expect uworld or uwidget", false, true, false, true, 5),
        new AnchorRule("GWorld", "gworld", true, true, false, true, 9),

        // ---- GEngine (NO r.ScreenPercentage CVar!) ----
        new AnchorRule("GEngine", "failed to create gameviewportclient", false, true, false, true, 9),
        new AnchorRule("GEngine", "uengine::init", false, true, false, true, 8),
        new AnchorRule("GEngine", "exiting due to unreachable", false, true, false, true, 7),
        new AnchorRule("GEngine", "gameviewportclient", true, true, false, true, 6),
        new AnchorRule("GEngine", "gameviewport", true, true, false, true, 6),
        new AnchorRule("GEngine", "localplayers", true, true, false, true, 5),
        new AnchorRule("GEngine", "gengine", true, true, false, true, 9),

        // ---- GNames (Exact anchors — backed up by Zero-String >>14 & 0x3FFF scanner!) ----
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

        // ---- GUObjectArray (Proven .bss anchor on UE 4.18!) ----
        new AnchorRule("GUObjectArray", "gc.maxobjectsnotconsideredbygc", false, false, false, false, 10),
        new AnchorRule("GUObjectArray", "maxobjectsnotconsideredbygc", false, false, false, false, 9),
        new AnchorRule("GUObjectArray", "maximum number of uobjects", false, false, false, false, 9),
        new AnchorRule("GUObjectArray", "illegal call to staticfindobjectfast", false, false, false, false, 8),
        new AnchorRule("GUObjectArray", "fuobjectarray", false, false, false, false, 8),
        new AnchorRule("GUObjectArray", "guobjectarray", true, false, false, false, 10),
        new AnchorRule("GUObjectArray", "objobjects", true, false, false, false, 6),

        // ---- ProcessEvent ----
        new AnchorRule("ProcessEvent", "uobject::processevent", false, false, true, false, 10),
        new AnchorRule("ProcessEvent", "infinite script recursion", false, false, true, false, 9),
        new AnchorRule("ProcessEvent", "accessed none trying to call function", false, false, true, false, 8),
        new AnchorRule("ProcessEvent", "runaway loop detected", false, false, true, false, 7),
        new AnchorRule("ProcessEvent", "processevent", true, false, true, false, 8),
        new AnchorRule("ProcessEvent", "accessed none trying to read", false, false, true, false, 3),

        // ---- PostRender / Canvas (Also backed up by .data.rel.ro FNameNativeFuncPtr scanner!) ----
        new AnchorRule("PostRender / Canvas", "postrender", true, false, true, false, 9),
        new AnchorRule("PostRender / Canvas", "ugameviewportclient::draw", false, false, true, false, 9),
        new AnchorRule("PostRender / Canvas", "ahud::postrender", false, false, true, false, 9),
        new AnchorRule("PostRender / Canvas", "drawhud", true, false, true, false, 8),
        new AnchorRule("PostRender / Canvas", "k2_drawline", true, false, true, false, 8),
        new AnchorRule("PostRender / Canvas", "k2_drawtext", true, false, true, false, 8),
        new AnchorRule("PostRender / Canvas", "k2_drawbox", true, false, true, false, 7),
        new AnchorRule("PostRender / Canvas", "k2_project", true, false, true, false, 8),
    };

    // Exact ASCII function names to resolve via .data.rel.ro FNameNativeFuncPtr { const char*, NativeFunc } pairs
    private static final String[] NATIVE_FUNC_NAMES = new String[] {
        "K2_DrawLine", "K2_DrawText", "K2_DrawBox", "K2_DrawTexture",
        "K2_Project", "ReceiveDrawHUD", "DrawHUD", "PostRender",
        "K2_GetActorLocation", "GetControlRotation", "LineTraceSingle"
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

    private static List<VaddrRange> parseGotRanges(byte[] data, List<PtLoadSeg> segs) {
        List<VaddrRange> gotRanges = new ArrayList<>();
        if (data == null || data.length < 64) return gotRanges;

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
                    if (tag == 3) pltGot = val;
                    else if (tag == 2) pltRelSz = val;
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

    private static boolean isInExecSegment(List<PtLoadSeg> segs, long vaddr) {
        for (PtLoadSeg s : segs) {
            if (s.isExec() && vaddr >= s.pVaddr && vaddr < s.pVaddr + s.pFilesz) return true;
        }
        return false;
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
        for (VaddrRange g : gotRanges) {
            if (g.contains(vaddr)) return false;
        }
        if (!bssRanges.isEmpty()) {
            for (VaddrRange b : bssRanges) {
                if (b.contains(vaddr)) return true;
            }
            return false;
        }
        for (PtLoadSeg s : segs) {
            if (s.isWritable() && vaddr >= s.pVaddr && vaddr < s.pVaddr + s.pMemsz) {
                return true;
            }
        }
        return false;
    }

    // ---- ARM64 Instruction Decoders ----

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

    // UE 4.18 TNameEntryArray: ChunkIndex = Index >> 14
    private static boolean isShiftRight14(int inst) {
        int m = inst & 0xFFFFFC00;
        return m == 0x530E7C00 // LSR Wd, Wn, #14
                || m == 0x130E7C00 // ASR Wd, Wn, #14
                || m == 0xD34EFC00 // LSR Xd, Xn, #14
                || m == 0x934EFC00 // ASR Xd, Xn, #14
                || m == 0x934E7C00 // SBFX Xd, Xn, #14, #18
                || m == 0xD34E7C00; // UBFX Xd, Xn, #14, #18
    }

    // UE 4.18 TNameEntryArray: WithinChunkIndex = Index & 0x3FFF
    private static boolean isMask3FFF(int inst) {
        int m = inst & 0xFFFFFC00;
        return m == 0x12003400 // AND Wd, Wn, #0x3FFF
                || m == 0x92403400 // AND Xd, Xn, #0x3FFF
                || m == 0x53003400 // UBFX Wd, Wn, #0, #14
                || m == 0xD3403400; // UBFX Xd, Xn, #0, #14
    }

    // UE 4.23+ FNamePool: Block = Index >> 16
    private static boolean isShiftRight16(int inst) {
        int m = inst & 0xFFFFFC00;
        return m == 0x53107C00 || m == 0x13107C00;
    }

    // UE 4.23+ FNamePool: Offset = Index & 0xFFFF
    private static boolean isMaskFFFF(int inst) {
        int m = inst & 0xFFFFFC00;
        return m == 0x12003C00 || m == 0x92403C00 || m == 0x53003C00;
    }

    // Pointer array indexing: LDR Xd, [Xn, Xm/Wm, LSL #3]
    private static boolean isLdr64IndexedScale8(int inst) {
        return (inst & 0xFFE0EC00) == 0xF8607800
                || (inst & 0xFFE0EC00) == 0xF860D800
                || (inst & 0xFFE0EC00) == 0xF8605800;
    }

    private static AnchorRule matchRule(String candidate) {
        if (candidate == null || candidate.length() < 5 || candidate.length() > 160) return null;
        if (ElfArm64Patcher.isNoiseString(candidate)) return null;
        String lower = candidate.toLowerCase(Locale.US);
        // Reject CVar prefixes (except gc.maxobjectsnotconsideredbygc) & known UE4 false-positive strings
        if ((lower.startsWith("r.") || lower.startsWith("t.") || lower.startsWith("s.")
                || lower.startsWith("p.") || lower.startsWith("fx.") || lower.startsWith("net."))
                && !lower.contains("maxobjectsnotconsideredbygc")) {
            return null;
        }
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
            byte[] data, List<PtLoadSeg> segs, Ue4ScanReport report, Map<Long, String> nativeFuncNameVaddrs) {

        Map<Long, MatchedAnchor> anchors = new HashMap<>();
        int maxAnchors = 1600;
        Set<String> nativeFuncSet = new HashSet<>();
        for (String nf : NATIVE_FUNC_NAMES) nativeFuncSet.add(nf);

        // Pass A: Null-terminated ASCII strings (collects both anchor rules + exact NativeFunc names!)
        int start = -1;
        for (int i = 0; i < data.length; i++) {
            int b = data[i] & 0xFF;
            if (b >= 0x20 && b <= 0x7E) {
                if (start < 0) start = i;
            } else {
                if (b == 0 && start >= 0) {
                    int len = i - start;
                    if (len >= 5 && len <= 160) {
                        String s = new String(data, start, len, StandardCharsets.US_ASCII);
                        if (nativeFuncSet.contains(s)) {
                            long va = fileOffToVaddr(segs, start);
                            if (va > 0) nativeFuncNameVaddrs.put(va, s);
                        }
                        if (anchors.size() < maxAnchors) {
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

    /**
     * Scans non-exec readable data segments (.data.rel.ro / .rodata) for UE4 FNameNativeFuncPtr tables:
     *   struct { const char* NameUTF8; NativeFuncPtr Func; }
     * Works even on Shipping builds where all debug log strings are stripped!
     */
    private static void scanNativeFuncTables(
            byte[] data, List<PtLoadSeg> segs, long baseVaddr,
            Map<Long, String> nativeFuncNameVaddrs, Ue4ScanReport report) {
        if (nativeFuncNameVaddrs.isEmpty()) return;

        for (PtLoadSeg seg : segs) {
            if (seg.isExec() || !seg.isReadable()) continue;
            int start = (int) Math.max(0, (seg.pOffset + 7) & ~7L);
            int end = (int) Math.min(data.length - 16, seg.pOffset + seg.pFilesz - 16);
            for (int off = start; off <= end; off += 8) {
                long namePtr = readU64(data, off);
                String fnName = nativeFuncNameVaddrs.get(namePtr);
                if (fnName == null) continue;
                long fnPtr = readU64(data, off + 8);
                if (isInExecSegment(segs, fnPtr)) {
                    long fnRva = fnPtr - baseVaddr;
                    report.nativeTableHits++;
                    int conf = (fnName.contains("Draw") || fnName.contains("PostRender") || fnName.contains("Project")) ? 94 : 86;
                    report.add(new Ue4OffsetCandidate(
                            "PostRender / Canvas", fnRva, "NativeTbl",
                            fnName + " (FNameNativeFuncPtr)", conf));
                }
            }
        }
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
        return s.length() > 34 ? (s.substring(0, 31) + "...") : s;
    }

    private static int inspectSmallBlCalleeForBss(
            byte[] data, List<PtLoadSeg> segs, List<VaddrRange> bssRanges, List<VaddrRange> gotRanges,
            long baseVaddr, long calleeVaddr, String category, boolean preferLdr,
            int bonusConf, String tag, Ue4ScanReport report) {

        int calleeOff = vaddrToFileOff(segs, calleeVaddr);
        if (calleeOff < 0 || calleeOff + 16 >= data.length) return 0;

        int maxEnd = Math.min(data.length - 8, calleeOff + 24 * 4);
        int found = 0;
        for (int off = calleeOff; off < maxEnd; off += 4) {
            int inst = readU32(data, off);
            if (inst == 0xD65F03C0) break; // RET
            if ((inst & 0x9F000000) != 0x90000000) continue;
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
                        int conf = Math.min(94, (preferLdr ? 81 : 74) + bonusConf);
                        report.add(new Ue4OffsetCandidate(
                                category, rva, "BL->ADRP+LDR",
                                "via 0x" + Long.toHexString(calleeVaddr - baseVaddr).toUpperCase(Locale.US) + " (" + tag + ")",
                                conf));
                        found++;
                    }
                    break;
                } else if (addOff >= 0) {
                    long targetVa = page + addOff;
                    if (isValidGlobalTarget(segs, bssRanges, gotRanges, targetVa)) {
                        long rva = targetVa - baseVaddr;
                        int conf = Math.min(94, (preferLdr ? 74 : 81) + bonusConf);
                        report.add(new Ue4OffsetCandidate(
                                category, rva, "BL->ADRP+ADD",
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

    /**
     * When a zero-string UE4 chunk pattern (>>14 & 0x3FFF or >>16 & 0xFFFF) matches at `patOff`,
     * scans ±96 bytes for the .bss GNames pointer (ADRP+LDR/ADD or 1-level BL getter).
     */
    private static void extractGNamesNearChunkPattern(
            byte[] data, List<PtLoadSeg> segs, List<VaddrRange> bssRanges, List<VaddrRange> gotRanges,
            long baseVaddr, int patOff, boolean isUe418, boolean hasScale8Ldr, Ue4ScanReport report) {

        int start = Math.max(0, (patOff - 96) & ~3);
        int end = Math.min(data.length - 8, (patOff + 48) & ~3);
        long patRva = fileOffToVaddr(segs, patOff) - baseVaddr;
        String method = isUe418 ? "PAT(>>14&3FFF)" : "PAT(>>16&FFFF)";
        int baseConf = (isUe418 ? 82 : 78) + (hasScale8Ldr ? 6 : 0);
        int found = 0;

        for (int off = start; off < end; off += 4) {
            int inst = readU32(data, off);
            if ((inst & 0x9F000000) != 0x90000000) continue;
            long instVaddr = fileOffToVaddr(segs, off);
            if (instVaddr < 0) continue;
            long page = decodeAdrpPage(inst, instVaddr);
            if (page <= 0) continue;
            int rd = inst & 0x1F;
            for (int k = 1; k <= 6 && off + k * 4 + 4 <= end; k++) {
                int next = readU32(data, off + k * 4);
                int ldrOff = decodeLdr64Imm(next, rd);
                int addOff = decodeAddImm12(next, rd);
                if (ldrOff >= 0) {
                    long targetVa = page + ldrOff;
                    if (isValidGlobalTarget(segs, bssRanges, gotRanges, targetVa)) {
                        long rva = targetVa - baseVaddr;
                        report.add(new Ue4OffsetCandidate(
                                "GNames", rva, method,
                                "ADRP+LDR @ 0x" + Long.toHexString(patRva).toUpperCase(Locale.US),
                                baseConf));
                        found++;
                    }
                    break;
                } else if (addOff >= 0) {
                    long targetVa = page + addOff;
                    if (isValidGlobalTarget(segs, bssRanges, gotRanges, targetVa)) {
                        long rva = targetVa - baseVaddr;
                        report.add(new Ue4OffsetCandidate(
                                "GNames", rva, method,
                                "ADRP+ADD @ 0x" + Long.toHexString(patRva).toUpperCase(Locale.US),
                                baseConf - (isUe418 ? 3 : 0)));
                        found++;
                    }
                    break;
                }
            }
        }

        // Fallback: check compact BL FName::GetNames() getter right before chunk indexing
        if (found == 0) {
            Set<Long> callees = new HashSet<>();
            for (int off = start; off < patOff; off += 4) {
                int inst = readU32(data, off);
                long instVaddr = fileOffToVaddr(segs, off);
                long calleeVa = decodeBlTarget(inst, instVaddr);
                if (calleeVa > 0 && callees.add(calleeVa)) {
                    inspectSmallBlCalleeForBss(data, segs, bssRanges, gotRanges, baseVaddr,
                            calleeVa, "GNames", isUe418, hasScale8Ldr ? 5 : 2, method, report);
                    if (callees.size() >= 3) break;
                }
            }
        }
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

        int start = Math.max(0, (xrefCodeOff - 256) & ~3);
        int end = Math.min(data.length - 8, (xrefCodeOff + 256) & ~3);
        int foundGlobalsHere = 0;

        for (int off = start; off < end; off += 4) {
            if (off == xrefCodeOff) continue;
            int inst = readU32(data, off);
            if ((inst & 0x9F000000) != 0x90000000) continue;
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
                        int conf = Math.min(96, (ma.rule.preferLdr ? 83 : 75) + ma.rule.bonusConf);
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
                        int conf = Math.min(96, (ma.rule.preferLdr ? 75 : 83) + ma.rule.bonusConf);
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
                            data, segs, bssRanges, gotRanges, baseVaddr, calleeVa,
                            ma.rule.category, ma.rule.preferLdr, ma.rule.bonusConf, tag, report);
                    if (visitedCallees.size() >= 4) break;
                }
            }
        }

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

        // 2. Collect ASCII + UTF-16LE anchors & exact NativeFunc names in one pass
        Map<Long, String> nativeFuncNameVaddrs = new HashMap<>();
        Map<Long, MatchedAnchor> anchors = collectAllAnchors(soData, segs, report, nativeFuncNameVaddrs);

        // 3. Scan .data.rel.ro for FNameNativeFuncPtr tables (zero-log K2_DrawLine / PostRender / DrawHUD!)
        scanNativeFuncTables(soData, segs, baseVaddr, nativeFuncNameVaddrs, report);

        // 4. Single-pass ARM64 .text scan:
        //    (a) Full .bss Hot-Pointer Frequency Histogram (LDR vs ADD)
        //    (b) Anchor XREFs (ADRP+ADD + ADR)
        //    (c) Zero-String GNames Chunk Pattern (UE 4.18 >>14 & 0x3FFF + UE 4.23+ >>16 & 0xFFFF)
        HashMap<Long, Boolean> anchorPages = new HashMap<>(Math.max(16, anchors.size() * 2));
        for (Long va : anchors.keySet()) anchorPages.put(va & ~0xFFFL, Boolean.TRUE);

        // Fast .bss page range check so histogram only hashes actual .bss hits (low memory!)
        long bssMinPage = Long.MAX_VALUE;
        long bssMaxPage = Long.MIN_VALUE;
        for (VaddrRange b : bssRanges) {
            long sp = b.start & ~0xFFFL;
            long ep = (b.end + 0xFFFL) & ~0xFFFL;
            if (sp < bssMinPage) bssMinPage = sp;
            if (ep > bssMaxPage) bssMaxPage = ep;
        }
        // key = bssRva, val = int[]{ ldrCount, addCount }
        HashMap<Long, int[]> bssFreq = new HashMap<>(4096);
        Map<String, Integer> catXrefCount = new HashMap<>();

        for (PtLoadSeg seg : segs) {
            if (!seg.isExec()) continue;
            int start = (int) Math.max(0, seg.pOffset);
            int end = (int) Math.min(soData.length - 8, seg.pOffset + seg.pFilesz - 8);
            start = (start + 3) & ~3;

            for (int off = start; off < end; off += 4) {
                int inst = readU32(soData, off);
                long instVaddr = seg.pVaddr + (off - seg.pOffset);

                // (a) & (b) ADRP handler (handles BOTH .bss histogram & string anchor XREFs in ONE pass!)
                if ((inst & 0x9F000000) == 0x90000000) {
                    long page = decodeAdrpPage(inst, instVaddr);
                    boolean maybeAnchor = anchorPages.containsKey(page);
                    boolean maybeBss = (page >= bssMinPage && page <= bssMaxPage);
                    if (!maybeAnchor && !maybeBss) continue;

                    int rd = inst & 0x1F;
                    boolean anchorDone = !maybeAnchor;
                    boolean bssDone = !maybeBss;

                    for (int k = 1; k <= 8 && off + k * 4 + 4 <= end; k++) {
                        int next = readU32(soData, off + k * 4);
                        int addImm = decodeAddImm12(next, rd);
                        if (addImm >= 0) {
                            long tgtVa = page + addImm;
                            if (!anchorDone) {
                                MatchedAnchor ma = anchors.get(tgtVa);
                                if (ma != null) {
                                    int c = catXrefCount.containsKey(ma.rule.category) ? catXrefCount.get(ma.rule.category) : 0;
                                    if (c < 18) {
                                        catXrefCount.put(ma.rule.category, c + 1);
                                        report.totalXrefsFound++;
                                        processXrefMatch(soData, segs, bssRanges, gotRanges, baseVaddr, off, ma, report);
                                    }
                                }
                                anchorDone = true;
                            }
                            if (!bssDone && isValidGlobalTarget(segs, bssRanges, gotRanges, tgtVa)) {
                                long rva = tgtVa - baseVaddr;
                                int[] cnt = bssFreq.get(rva);
                                if (cnt == null) {
                                    if (bssFreq.size() < 24000) {
                                        bssFreq.put(rva, new int[]{0, 1});
                                    }
                                } else {
                                    cnt[1]++;
                                }
                                bssDone = true;
                            }
                            if (anchorDone && bssDone) break;
                        } else if (!bssDone) {
                            int ldrOff = decodeLdr64Imm(next, rd);
                            if (ldrOff >= 0) {
                                long tgtVa = page + ldrOff;
                                if (isValidGlobalTarget(segs, bssRanges, gotRanges, tgtVa)) {
                                    long rva = tgtVa - baseVaddr;
                                    int[] cnt = bssFreq.get(rva);
                                    if (cnt == null) {
                                        if (bssFreq.size() < 24000) {
                                            bssFreq.put(rva, new int[]{1, 0});
                                        }
                                    } else {
                                        cnt[0]++;
                                    }
                                }
                                bssDone = true;
                                if (anchorDone) break;
                            }
                        }
                        if ((next & 0x1F) == rd && ((next & 0x9F000000) == 0x90000000 || (next & 0x7F000000) == 0x52000000)) {
                            break;
                        }
                    }
                }
                // (b2) Short-range ADR anchor XREF
                else if ((inst & 0x9F000000) == 0x10000000) {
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
                // (c1) Zero-String UE 4.18 GNames TNameEntryArray pattern: (>>14) + (& 0x3FFF)
                else if (report.chunkPatternHits < 60 && isShiftRight14(inst)) {
                    boolean hasMask = false;
                    boolean hasScale8 = false;
                    int wStart = Math.max(start, off - 10 * 4);
                    int wEnd = Math.min(end, off + 14 * 4);
                    for (int w = wStart; w < wEnd; w += 4) {
                        int wi = readU32(soData, w);
                        if (isMask3FFF(wi)) hasMask = true;
                        if (isLdr64IndexedScale8(wi)) hasScale8 = true;
                    }
                    if (hasMask) {
                        report.chunkPatternHits++;
                        extractGNamesNearChunkPattern(soData, segs, bssRanges, gotRanges, baseVaddr, off, true, hasScale8, report);
                    }
                }
                // (c2) Zero-String UE 4.23+ GNames FNamePool pattern: (>>16) + (& 0xFFFF)
                else if (report.chunkPatternHits < 60 && isShiftRight16(inst)) {
                    boolean hasMask = false;
                    boolean hasScale8 = false;
                    int wStart = Math.max(start, off - 8 * 4);
                    int wEnd = Math.min(end, off + 10 * 4);
                    for (int w = wStart; w < wEnd; w += 4) {
                        int wi = readU32(soData, w);
                        if (isMaskFFFF(wi)) hasMask = true;
                        if (isLdr64IndexedScale8(wi)) hasScale8 = true;
                    }
                    if (hasMask && hasScale8) {
                        report.chunkPatternHits++;
                        extractGNamesNearChunkPattern(soData, segs, bssRanges, gotRanges, baseVaddr, off, false, true, report);
                    }
                }
            }
        }

        // 5. Populate "Top .bss Hot Pointers" & Cross-Score Global Candidates Using Hotness!
        report.uniqueBssHotGlobals = bssFreq.size();
        List<Map.Entry<Long, int[]>> hotEntries = new ArrayList<>(bssFreq.entrySet());
        Collections.sort(hotEntries, new Comparator<Map.Entry<Long, int[]>>() {
            @Override
            public int compare(Map.Entry<Long, int[]> a, Map.Entry<Long, int[]> b) {
                // Prioritize pointer loads (LDR) slightly over ADD for GEngine/GWorld/GNames discovery
                int scoreA = a.getValue()[0] * 2 + a.getValue()[1];
                int scoreB = b.getValue()[0] * 2 + b.getValue()[1];
                return Integer.compare(scoreB, scoreA);
            }
        });
        int topN = Math.min(hotEntries.size(), 12);
        for (int i = 0; i < topN; i++) {
            Map.Entry<Long, int[]> e = hotEntries.get(i);
            int ldrC = e.getValue()[0];
            int addC = e.getValue()[1];
            if (ldrC + addC < 4) break;
            String kind = (ldrC >= addC) ? "BSS-PTR" : "BSS-OBJ";
            Ue4OffsetCandidate hc = new Ue4OffsetCandidate(
                    "Top .bss Hot Pointers", e.getKey(), kind,
                    "LDR x" + ldrC + " | ADD x" + addC + " (total " + (ldrC + addC) + " refs)",
                    Math.min(96, 70 + Math.min(26, (ldrC + addC) / 10)));
            hc.bssHotRefs = ldrC + addC;
            report.add(hc);
        }

        // Cross-score global categories against .bss frequency & cross-category sharing
        Map<Long, Integer> crossCatCount = new HashMap<>();
        String[] globalCats = new String[]{"GWorld", "GEngine", "GNames", "GUObjectArray"};
        for (String gc : globalCats) {
            List<Ue4OffsetCandidate> list = report.grouped.get(gc);
            if (list == null) continue;
            for (Ue4OffsetCandidate c : list) {
                int[] cnt = bssFreq.get(c.rva);
                if (cnt != null) {
                    int total = cnt[0] + cnt[1];
                    c.bssHotRefs = total;
                    if (total >= 30) c.confidence = Math.min(98, c.confidence + 6);
                    else if (total >= 8) c.confidence = Math.min(97, c.confidence + 3);
                    else if (total <= 2 && !c.method.equals("SYM") && !c.method.equals("FUNC-REF")) {
                        c.confidence = Math.max(40, c.confidence - 12); // likely static CVar / local init flag
                    }
                }
                crossCatCount.put(c.rva, (crossCatCount.containsKey(c.rva) ? crossCatCount.get(c.rva) : 0) + 1);
            }
        }
        for (String gc : globalCats) {
            List<Ue4OffsetCandidate> list = report.grouped.get(gc);
            if (list == null) continue;
            for (Ue4OffsetCandidate c : list) {
                Integer cc = crossCatCount.get(c.rva);
                if (cc != null && cc >= 3) {
                    c.confidence = Math.max(30, c.confidence - 20);
                    c.detail = c.detail + " [shared-bss]";
                }
            }
        }

        // 6. Final Sort & Cap
        for (Map.Entry<String, List<Ue4OffsetCandidate>> entry : report.grouped.entrySet()) {
            List<Ue4OffsetCandidate> list = entry.getValue();
            if (entry.getKey().equals("Top .bss Hot Pointers")) continue; // already sorted by frequency
            Collections.sort(list, new Comparator<Ue4OffsetCandidate>() {
                @Override
                public int compare(Ue4OffsetCandidate a, Ue4OffsetCandidate b) {
                    int cmp = Integer.compare(b.confidence, a.confidence);
                    if (cmp != 0) return cmp;
                    cmp = Integer.compare(b.refCount, a.refCount);
                    if (cmp != 0) return cmp;
                    return Integer.compare(b.bssHotRefs, a.bssHotRefs);
                }
            });
            if (list.size() > 8) {
                list.subList(8, list.size()).clear();
            }
        }
        return report;
    }
}
