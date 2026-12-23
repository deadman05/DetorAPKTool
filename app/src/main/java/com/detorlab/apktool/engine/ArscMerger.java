package com.detorlab.apktool.engine;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Pure-Java Android resources.arsc Merger for Universal Anti-Split (.APKS -> Single .APK).
 * Merges base.apk resources.arsc with density/language/feature split resources.arsc files:
 *  - Appends split global string pools without shifting base string indices or styled spans
 *  - Remaps split keyStrings and typeIds cleanly into base package (0x7f)
 *  - Supports standard, FLAG_SPARSE (0x01), FLAG_OFFSET16 (0x02), FLAG_COMPLEX (0x01), and FLAG_COMPACT (0x08)
 */
public class ArscMerger {

    private static final int RES_STRING_POOL_TYPE = 0x0001;
    private static final int RES_TABLE_TYPE = 0x0002;
    private static final int RES_TABLE_PACKAGE_TYPE = 0x0200;
    private static final int RES_TABLE_TYPE_TYPE = 0x0201;
    private static final int RES_TABLE_TYPE_SPEC_TYPE = 0x0202;

    private static final int FLAG_SPARSE = 0x01;
    private static final int FLAG_OFFSET16 = 0x02;
    private static final int ENTRY_FLAG_COMPLEX = 0x0001;
    private static final int ENTRY_FLAG_COMPACT = 0x0008;
    private static final int TYPE_STRING = 0x03;

    public static class MergeStats {
        public int splitTablesMerged = 0;
        public int typeChunksAdded = 0;
        public int stringsAppended = 0;
    }

    public static byte[] merge(byte[] baseArsc, List<byte[]> splitArscs, MergeStats stats) {
        if (baseArsc == null || splitArscs == null || splitArscs.isEmpty()) {
            return baseArsc;
        }

        ByteBuffer baseBuf = ByteBuffer.wrap(baseArsc).order(ByteOrder.LITTLE_ENDIAN);
        if (baseArsc.length < 12 || (baseBuf.getShort(0) & 0xFFFF) != RES_TABLE_TYPE) {
            return baseArsc;
        }

        int tableHeaderSize = baseBuf.getShort(2) & 0xFFFF;
        int pos = tableHeaderSize;

        int globalPoolOffset = -1;
        int globalPoolSize = 0;
        int basePkgOffset = -1;
        int basePkgSize = 0;
        int basePkgId = 0x7f;

        while (pos + 8 <= baseArsc.length) {
            int type = baseBuf.getShort(pos) & 0xFFFF;
            int size = baseBuf.getInt(pos + 4);
            if (size <= 0 || pos + size > baseArsc.length) break;
            if (type == RES_STRING_POOL_TYPE && globalPoolOffset == -1) {
                globalPoolOffset = pos;
                globalPoolSize = size;
            } else if (type == RES_TABLE_PACKAGE_TYPE && basePkgOffset == -1) {
                basePkgOffset = pos;
                basePkgSize = size;
                basePkgId = baseBuf.getInt(pos + 8);
            }
            pos += size;
        }

        if (globalPoolOffset < 0 || basePkgOffset < 0) {
            return baseArsc;
        }

        // Parse base global string pool
        StringPoolData baseGlobalPool = parsePool(baseArsc, globalPoolOffset, globalPoolSize);

        // Parse base package internals
        int pkgHeaderSize = baseBuf.getShort(basePkgOffset + 2) & 0xFFFF;
        int typeStringsRel = baseBuf.getInt(basePkgOffset + 268);
        int keyStringsRel = baseBuf.getInt(basePkgOffset + 276);

        int typeStringsAbs = basePkgOffset + typeStringsRel;
        int keyStringsAbs = basePkgOffset + keyStringsRel;
        int typeStringsSize = baseBuf.getInt(typeStringsAbs + 4);
        int keyStringsSize = baseBuf.getInt(keyStringsAbs + 4);

        List<String> baseTypeStrings = new ArrayList<>();
        AxmlParser.parseStringPool(baseArsc, baseBuf, typeStringsAbs, baseTypeStrings);
        Map<String, Integer> baseTypeNameToId = new HashMap<>();
        for (int i = 0; i < baseTypeStrings.size(); i++) {
            if (!baseTypeStrings.get(i).isEmpty()) {
                baseTypeNameToId.put(baseTypeStrings.get(i), i + 1);
            }
        }

        StringPoolData baseKeyPool = parsePool(baseArsc, keyStringsAbs, keyStringsSize);
        Map<String, Integer> baseKeyNameToIdx = new HashMap<>();
        for (int i = 0; i < baseKeyPool.strings.size(); i++) {
            baseKeyNameToIdx.putIfAbsent(baseKeyPool.strings.get(i), i);
        }

        // Track existing TypeSpec IDs in base package
        Set<Integer> baseTypeSpecIds = new HashSet<>();
        int childStart = keyStringsAbs + keyStringsSize;
        int pkgEnd = basePkgOffset + basePkgSize;
        int scanPos = basePkgOffset + pkgHeaderSize;
        while (scanPos + 8 <= pkgEnd) {
            int cType = baseBuf.getShort(scanPos) & 0xFFFF;
            int cSize = baseBuf.getInt(scanPos + 4);
            if (cSize <= 0 || scanPos + cSize > pkgEnd) break;
            if (cType == RES_TABLE_TYPE_SPEC_TYPE) {
                baseTypeSpecIds.add(baseBuf.get(scanPos + 8) & 0xFF);
            }
            scanPos += cSize;
        }

        List<String> appendedGlobalStrings = new ArrayList<>();
        List<String> appendedKeyStrings = new ArrayList<>();
        List<byte[]> extraPkgChunks = new ArrayList<>();

        for (byte[] splitArsc : splitArscs) {
            if (splitArsc == null || splitArsc.length < 12) continue;
            ByteBuffer sBuf = ByteBuffer.wrap(splitArsc).order(ByteOrder.LITTLE_ENDIAN);
            if ((sBuf.getShort(0) & 0xFFFF) != RES_TABLE_TYPE) continue;

            int sPos = sBuf.getShort(2) & 0xFFFF;
            int sGlobalOff = -1;
            int sPkgOff = -1;
            int sPkgSize = 0;

            while (sPos + 8 <= splitArsc.length) {
                int type = sBuf.getShort(sPos) & 0xFFFF;
                int size = sBuf.getInt(sPos + 4);
                if (size <= 0 || sPos + size > splitArsc.length) break;
                if (type == RES_STRING_POOL_TYPE && sGlobalOff == -1) {
                    sGlobalOff = sPos;
                } else if (type == RES_TABLE_PACKAGE_TYPE) {
                    int pkgId = sBuf.getInt(sPos + 8);
                    if (pkgId == basePkgId) {
                        sPkgOff = sPos;
                        sPkgSize = size;
                    }
                }
                sPos += size;
            }

            if (sGlobalOff < 0 || sPkgOff < 0) continue;

            // Append split global strings
            List<String> splitGlobalStrings = new ArrayList<>();
            AxmlParser.parseStringPool(splitArsc, sBuf, sGlobalOff, splitGlobalStrings);
            int globalStringDelta = baseGlobalPool.strings.size() + appendedGlobalStrings.size();
            appendedGlobalStrings.addAll(splitGlobalStrings);
            stats.stringsAppended += splitGlobalStrings.size();

            // Read split package typeStrings & keyStrings
            int sPkgHdr = sBuf.getShort(sPkgOff + 2) & 0xFFFF;
            int sTypeRel = sBuf.getInt(sPkgOff + 268);
            int sKeyRel = sBuf.getInt(sPkgOff + 276);

            List<String> splitTypeStrings = new ArrayList<>();
            if (sTypeRel > 0 && sPkgOff + sTypeRel + 28 <= splitArsc.length) {
                AxmlParser.parseStringPool(splitArsc, sBuf, sPkgOff + sTypeRel, splitTypeStrings);
            }

            List<String> splitKeyStrings = new ArrayList<>();
            if (sKeyRel > 0 && sPkgOff + sKeyRel + 28 <= splitArsc.length) {
                AxmlParser.parseStringPool(splitArsc, sBuf, sPkgOff + sKeyRel, splitKeyStrings);
            }

            // Build split key -> base key remap table
            int[] keyRemap = new int[splitKeyStrings.size()];
            for (int i = 0; i < splitKeyStrings.size(); i++) {
                String kName = splitKeyStrings.get(i);
                Integer existingIdx = baseKeyNameToIdx.get(kName);
                if (existingIdx != null) {
                    keyRemap[i] = existingIdx;
                } else {
                    int newIdx = baseKeyPool.strings.size() + appendedKeyStrings.size();
                    appendedKeyStrings.add(kName);
                    baseKeyNameToIdx.put(kName, newIdx);
                    keyRemap[i] = newIdx;
                }
            }

            // Walk split package chunks and collect remapped TYPE_TYPE (and missing TYPE_SPEC)
            int sChildPos = sPkgOff + sPkgHdr;
            int sPkgEnd = sPkgOff + sPkgSize;
            while (sChildPos + 8 <= sPkgEnd) {
                int cType = sBuf.getShort(sChildPos) & 0xFFFF;
                int cSize = sBuf.getInt(sChildPos + 4);
                if (cSize <= 0 || sChildPos + cSize > sPkgEnd) break;

                if (cType == RES_TABLE_TYPE_SPEC_TYPE) {
                    int origTypeId = sBuf.get(sChildPos + 8) & 0xFF;
                    int mappedTypeId = mapTypeId(origTypeId, splitTypeStrings, baseTypeNameToId);
                    if (!baseTypeSpecIds.contains(mappedTypeId)) {
                        byte[] copy = Arrays.copyOfRange(splitArsc, sChildPos, sChildPos + cSize);
                        copy[8] = (byte) mappedTypeId;
                        extraPkgChunks.add(copy);
                        baseTypeSpecIds.add(mappedTypeId);
                    }
                } else if (cType == RES_TABLE_TYPE_TYPE) {
                    byte[] copy = Arrays.copyOfRange(splitArsc, sChildPos, sChildPos + cSize);
                    int origTypeId = copy[8] & 0xFF;
                    int mappedTypeId = mapTypeId(origTypeId, splitTypeStrings, baseTypeNameToId);
                    copy[8] = (byte) mappedTypeId;

                    remapTypeChunk(copy, globalStringDelta, keyRemap);
                    extraPkgChunks.add(copy);
                    stats.typeChunksAdded++;
                }
                sChildPos += cSize;
            }
            stats.splitTablesMerged++;
        }

        if (extraPkgChunks.isEmpty()) {
            return baseArsc;
        }

        // Rebuild base global string pool
        byte[] newGlobalPool = rebuildPoolWithAppended(baseGlobalPool, appendedGlobalStrings);

        // Rebuild base package: header + typeStrings + (rebuilt) keyStrings + existing children + extra chunks
        byte[] newKeyPool = appendedKeyStrings.isEmpty()
                ? Arrays.copyOfRange(baseArsc, keyStringsAbs, keyStringsAbs + keyStringsSize)
                : rebuildPoolWithAppended(baseKeyPool, appendedKeyStrings);

        ByteArrayOutputStream pkgOut = new ByteArrayOutputStream(basePkgSize + 65536);
        // Package header
        pkgOut.write(baseArsc, basePkgOffset, pkgHeaderSize);
        // Anything between pkgHeader and keyStrings (typically typeStrings pool)
        int beforeKeyLen = keyStringsAbs - (basePkgOffset + pkgHeaderSize);
        if (beforeKeyLen > 0) {
            pkgOut.write(baseArsc, basePkgOffset + pkgHeaderSize, beforeKeyLen);
        }
        int newKeyRel = pkgOut.size();
        pkgOut.write(newKeyPool, 0, newKeyPool.length);

        // Original children after keyStrings pool
        int remainingBasePkgLen = pkgEnd - childStart;
        if (remainingBasePkgLen > 0) {
            pkgOut.write(baseArsc, childStart, remainingBasePkgLen);
        }
        // Appended split TYPE chunks
        for (byte[] chunk : extraPkgChunks) {
            pkgOut.write(chunk, 0, chunk.length);
        }

        byte[] newPkgBytes = pkgOut.toByteArray();
        ByteBuffer newPkgBuf = ByteBuffer.wrap(newPkgBytes).order(ByteOrder.LITTLE_ENDIAN);
        newPkgBuf.putInt(4, newPkgBytes.length);
        newPkgBuf.putInt(276, newKeyRel);

        // Assemble final ResTable
        ByteArrayOutputStream finalOut = new ByteArrayOutputStream(baseArsc.length + newPkgBytes.length);
        finalOut.write(baseArsc, 0, tableHeaderSize);
        finalOut.write(newGlobalPool, 0, newGlobalPool.length);
        // Any bytes between globalPool and basePkg
        int betweenGlobalAndPkg = basePkgOffset - (globalPoolOffset + globalPoolSize);
        if (betweenGlobalAndPkg > 0) {
            finalOut.write(baseArsc, globalPoolOffset + globalPoolSize, betweenGlobalAndPkg);
        }
        finalOut.write(newPkgBytes, 0, newPkgBytes.length);
        // Any trailing packages after basePkg
        int trailingLen = baseArsc.length - (basePkgOffset + basePkgSize);
        if (trailingLen > 0) {
            finalOut.write(baseArsc, basePkgOffset + basePkgSize, trailingLen);
        }

        byte[] result = finalOut.toByteArray();
        ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN).putInt(4, result.length);
        return result;
    }

    private static int mapTypeId(int origTypeId, List<String> splitTypeStrings, Map<String, Integer> baseTypeNameToId) {
        if (origTypeId >= 1 && origTypeId <= splitTypeStrings.size()) {
            String tName = splitTypeStrings.get(origTypeId - 1);
            Integer mapped = baseTypeNameToId.get(tName);
            if (mapped != null) return mapped;
        }
        return origTypeId;
    }

    private static void remapTypeChunk(byte[] chunk, int globalStringDelta, int[] keyRemap) {
        ByteBuffer buf = ByteBuffer.wrap(chunk).order(ByteOrder.LITTLE_ENDIAN);
        int headerSize = buf.getShort(2) & 0xFFFF;
        int flags = buf.get(9) & 0xFF;
        int entryCount = buf.getInt(12);
        int entriesStart = buf.getInt(16);

        boolean isSparse = (flags & FLAG_SPARSE) != 0;
        boolean isOffset16 = (flags & FLAG_OFFSET16) != 0;

        for (int i = 0; i < entryCount; i++) {
            int entryRelOffset;
            if (isSparse) {
                int idxOff = headerSize + i * 4;
                if (idxOff + 4 > chunk.length) break;
                int offsetDiv4 = buf.getShort(idxOff + 2) & 0xFFFF;
                entryRelOffset = offsetDiv4 * 4;
            } else if (isOffset16) {
                int idxOff = headerSize + i * 2;
                if (idxOff + 2 > chunk.length) break;
                int offsetDiv4 = buf.getShort(idxOff) & 0xFFFF;
                if (offsetDiv4 == 0xFFFF) continue;
                entryRelOffset = offsetDiv4 * 4;
            } else {
                int idxOff = headerSize + i * 4;
                if (idxOff + 4 > chunk.length) break;
                entryRelOffset = buf.getInt(idxOff);
                if (entryRelOffset == -1) continue;
            }

            int entryPos = entriesStart + entryRelOffset;
            if (entryPos < entriesStart || entryPos + 8 > chunk.length) continue;

            int entryFlags = buf.getShort(entryPos + 2) & 0xFFFF;

            if ((entryFlags & ENTRY_FLAG_COMPACT) != 0) {
                // Compact 8-byte entry: uint16 key, uint16 flags (upper byte = dataType), uint32 data
                int origKey = buf.getShort(entryPos) & 0xFFFF;
                if (origKey < keyRemap.length && keyRemap[origKey] <= 0xFFFF) {
                    buf.putShort(entryPos, (short) keyRemap[origKey]);
                }
                int dataType = (entryFlags >> 8) & 0xFF;
                if (dataType == TYPE_STRING) {
                    int origStrIdx = buf.getInt(entryPos + 4);
                    if (origStrIdx >= 0) {
                        buf.putInt(entryPos + 4, origStrIdx + globalStringDelta);
                    }
                }
            } else {
                int entrySize = buf.getShort(entryPos) & 0xFFFF;
                int origKey = buf.getInt(entryPos + 4);
                if (origKey >= 0 && origKey < keyRemap.length) {
                    buf.putInt(entryPos + 4, keyRemap[origKey]);
                }

                if ((entryFlags & ENTRY_FLAG_COMPLEX) != 0) {
                    if (entryPos + 16 > chunk.length) continue;
                    int mapCount = buf.getInt(entryPos + 12);
                    int mapPos = entryPos + entrySize;
                    for (int m = 0; m < mapCount; m++) {
                        if (mapPos + 12 > chunk.length) break;
                        int valType = buf.get(mapPos + 7) & 0xFF;
                        if (valType == TYPE_STRING) {
                            int origStrIdx = buf.getInt(mapPos + 8);
                            if (origStrIdx >= 0) {
                                buf.putInt(mapPos + 8, origStrIdx + globalStringDelta);
                            }
                        }
                        mapPos += 12;
                    }
                } else {
                    int valPos = entryPos + entrySize;
                    if (valPos + 8 <= chunk.length) {
                        int valType = buf.get(valPos + 3) & 0xFF;
                        if (valType == TYPE_STRING) {
                            int origStrIdx = buf.getInt(valPos + 4);
                            if (origStrIdx >= 0) {
                                buf.putInt(valPos + 4, origStrIdx + globalStringDelta);
                            }
                        }
                    }
                }
            }
        }
    }

    private static class StringPoolData {
        int headerSize;
        int stringCount;
        int styleCount;
        int flags;
        boolean isUtf8;
        int[] stringOffsets;
        int[] styleOffsets;
        byte[] rawStringsBlock;
        byte[] rawStylesBlock;
        final List<String> strings = new ArrayList<>();
    }

    private static StringPoolData parsePool(byte[] data, int offset, int chunkSize) {
        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        StringPoolData p = new StringPoolData();
        p.headerSize = buf.getShort(offset + 2) & 0xFFFF;
        p.stringCount = buf.getInt(offset + 8);
        p.styleCount = buf.getInt(offset + 12);
        p.flags = buf.getInt(offset + 16);
        p.isUtf8 = (p.flags & (1 << 8)) != 0;
        int stringsStart = buf.getInt(offset + 20);
        int stylesStart = buf.getInt(offset + 24);

        p.stringOffsets = new int[p.stringCount];
        for (int i = 0; i < p.stringCount; i++) {
            p.stringOffsets[i] = buf.getInt(offset + p.headerSize + i * 4);
        }

        p.styleOffsets = new int[p.styleCount];
        int styleOffBase = offset + p.headerSize + p.stringCount * 4;
        for (int i = 0; i < p.styleCount; i++) {
            p.styleOffsets[i] = buf.getInt(styleOffBase + i * 4);
        }

        int stringsAbsStart = offset + stringsStart;
        int stringsAbsEnd = (p.styleCount > 0 && stylesStart > 0) ? (offset + stylesStart) : (offset + chunkSize);
        if (stringsAbsEnd >= stringsAbsStart && stringsAbsEnd <= data.length) {
            p.rawStringsBlock = Arrays.copyOfRange(data, stringsAbsStart, stringsAbsEnd);
        } else {
            p.rawStringsBlock = new byte[0];
        }

        if (p.styleCount > 0 && stylesStart > 0) {
            int stylesAbsStart = offset + stylesStart;
            int stylesAbsEnd = offset + chunkSize;
            p.rawStylesBlock = Arrays.copyOfRange(data, stylesAbsStart, stylesAbsEnd);
        } else {
            p.rawStylesBlock = new byte[0];
        }

        AxmlParser.parseStringPool(data, buf, offset, p.strings);
        return p;
    }

    private static byte[] rebuildPoolWithAppended(StringPoolData base, List<String> extraStrings) {
        if (extraStrings.isEmpty()) {
            // Re-serialize untouched
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            writeStringPool(bos, base, new int[0], new byte[0]);
            return bos.toByteArray();
        }

        ByteArrayOutputStream appendedBytes = new ByteArrayOutputStream();
        int[] extraOffsets = new int[extraStrings.size()];
        int baseBlockLen = base.rawStringsBlock.length;

        for (int i = 0; i < extraStrings.size(); i++) {
            extraOffsets[i] = baseBlockLen + appendedBytes.size();
            String s = extraStrings.get(i);
            if (s == null) s = "";
            if (base.isUtf8) {
                writeUtf8Entry(appendedBytes, s);
            } else {
                writeUtf16Entry(appendedBytes, s);
            }
        }

        ByteArrayOutputStream bos = new ByteArrayOutputStream(baseBlockLen + appendedBytes.size() + 4096);
        writeStringPool(bos, base, extraOffsets, appendedBytes.toByteArray());
        return bos.toByteArray();
    }

    private static void writeStringPool(
            ByteArrayOutputStream out,
            StringPoolData base,
            int[] extraOffsets,
            byte[] extraStringBytes
    ) {
        int newStringCount = base.stringCount + extraOffsets.length;
        int newFlags = base.flags & ~1; // Clear SORTED_FLAG
        int newStringsStart = base.headerSize + (newStringCount + base.styleCount) * 4;

        int rawStringsLen = base.rawStringsBlock.length + extraStringBytes.length;
        int strPad = (4 - (rawStringsLen % 4)) % 4;
        int paddedStringsLen = rawStringsLen + strPad;

        int newStylesStart = (base.styleCount > 0) ? (newStringsStart + paddedStringsLen) : 0;
        int totalSize = newStringsStart + paddedStringsLen + base.rawStylesBlock.length;
        int tailPad = (4 - (totalSize % 4)) % 4;
        totalSize += tailPad;

        ByteBuffer hdr = ByteBuffer.allocate(base.headerSize).order(ByteOrder.LITTLE_ENDIAN);
        hdr.putShort(0, (short) RES_STRING_POOL_TYPE);
        hdr.putShort(2, (short) base.headerSize);
        hdr.putInt(4, totalSize);
        hdr.putInt(8, newStringCount);
        hdr.putInt(12, base.styleCount);
        hdr.putInt(16, newFlags);
        hdr.putInt(20, newStringsStart);
        hdr.putInt(24, newStylesStart);
        out.write(hdr.array(), 0, base.headerSize);

        ByteBuffer offBuf = ByteBuffer.allocate((newStringCount + base.styleCount) * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (int o : base.stringOffsets) offBuf.putInt(o);
        for (int o : extraOffsets) offBuf.putInt(o);
        for (int o : base.styleOffsets) offBuf.putInt(o);
        out.write(offBuf.array(), 0, offBuf.capacity());

        out.write(base.rawStringsBlock, 0, base.rawStringsBlock.length);
        out.write(extraStringBytes, 0, extraStringBytes.length);
        for (int i = 0; i < strPad; i++) out.write(0);
        if (base.rawStylesBlock.length > 0) {
            out.write(base.rawStylesBlock, 0, base.rawStylesBlock.length);
        }
        for (int i = 0; i < tailPad; i++) out.write(0);
    }

    private static void writeUtf8Entry(ByteArrayOutputStream out, String s) {
        int u16Len = s.length();
        byte[] u8 = s.getBytes(StandardCharsets.UTF_8);
        int u8Len = u8.length;

        if (u16Len > 0x7F) {
            out.write(((u16Len >> 8) & 0x7F) | 0x80);
            out.write(u16Len & 0xFF);
        } else {
            out.write(u16Len);
        }
        if (u8Len > 0x7F) {
            out.write(((u8Len >> 8) & 0x7F) | 0x80);
            out.write(u8Len & 0xFF);
        } else {
            out.write(u8Len);
        }
        out.write(u8, 0, u8.length);
        out.write(0); // Null terminator
    }

    private static void writeUtf16Entry(ByteArrayOutputStream out, String s) {
        int charLen = s.length();
        if (charLen > 0x7FFF) {
            int high = ((charLen >> 16) & 0x7FFF) | 0x8000;
            int low = charLen & 0xFFFF;
            out.write(high & 0xFF);
            out.write((high >> 8) & 0xFF);
            out.write(low & 0xFF);
            out.write((low >> 8) & 0xFF);
        } else {
            out.write(charLen & 0xFF);
            out.write((charLen >> 8) & 0xFF);
        }
        byte[] u16 = s.getBytes(StandardCharsets.UTF_16LE);
        out.write(u16, 0, u16.length);
        out.write(0);
        out.write(0); // UTF-16 null terminator
    }
}
