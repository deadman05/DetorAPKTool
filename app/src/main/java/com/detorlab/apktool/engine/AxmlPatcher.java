package com.detorlab.apktool.engine;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Pure-Java Binary AndroidManifest.xml (AXML) Patcher:
 *  1) Anti-Split Cleanup: removes isSplitRequired, requiredSplitTypes, splitTypes,
 *     and <meta-data com.android.vending.splits.required / com.android.vending.splits>
 *  2) Manifest Ad Cleanup: removes known Ad SDK <activity>, <service>, <receiver> elements
 *  3) Developer Mods: optionally flips allowBackup / debuggable flags to true
 */
public class AxmlPatcher {

    public static class Options {
        public boolean stripSplitFlags = false;
        public boolean disableAdComponents = false;
        public boolean forceAllowBackup = false;
        public boolean forceDebuggable = false;
    }

    public static class Result {
        public byte[] patchedBytes;
        public int splitFlagsRemoved = 0;
        public int adComponentsRemoved = 0;
        public int manifestFlagsModified = 0;
        public boolean modified = false;
    }

    private static final int ATTR_DEBUGGABLE = 0x0101000f;
    private static final int ATTR_ALLOW_BACKUP = 0x01010280;
    private static final int ATTR_IS_SPLIT_REQUIRED = 0x01010591;
    private static final int ATTR_REQUIRED_SPLIT_TYPES = 0x0101064e;
    private static final int ATTR_SPLIT_TYPES = 0x0101064f;

    private static final Set<String> SPLIT_META_NAMES = new HashSet<>(Arrays.asList(
            "com.android.vending.splits.required",
            "com.android.vending.splits",
            "com.android.vending.derived.apk.id",
            "com.android.vending.stamp.source",
            "com.android.vending.stamp.type"
    ));

    private static final String[] AD_COMPONENT_PREFIXES = {
            "com.google.android.gms.ads.AdActivity",
            "com.google.android.gms.ads.AdService",
            "com.google.android.gms.ads.OutOfContextTestingActivity",
            "com.applovin.adview.",
            "com.applovin.sdk.AppLovinWebViewActivity",
            "com.unity3d.services.ads.adunit.",
            "com.unity3d.ads.adplayer.",
            "com.facebook.ads.AudienceNetworkActivity",
            "com.ironsource.sdk.controller.",
            "com.bytedance.sdk.openadsdk.activity.",
            "sg.bigo.ads.api.AdActivity",
            "sg.bigo.ads.controller.",
            "com.vungle.ads.internal.ui.",
            "com.mbridge.msdk.activity.",
            "com.mbridge.msdk.reward.player.",
            "com.chartboost.sdk.view.",
            "com.startapp.sdk.ads.",
            "com.inmobi.ads.rendering.",
            "io.bidmachine.rendering.ad.",
            "com.fyber.inneractive.sdk.activities.",
            "com.yandex.mobile.ads.common.AdActivity"
    };

    public static Result patch(byte[] raw, Options opts) {
        Result res = new Result();
        res.patchedBytes = raw;
        if (raw == null || raw.length < 16) return res;

        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        int fileType = buf.getShort(0) & 0xFFFF;
        if (fileType != 0x0003) return res; // Not binary AXML

        List<String> strings = new ArrayList<>();
        int[] resMap = new int[0];

        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length);
        // Reserve 8-byte AXML header (will update total file size at end)
        out.write(raw, 0, 8);

        int offset = 8;
        int skipElementDepth = 0;

        while (offset + 8 <= raw.length) {
            int chunkType = buf.getShort(offset) & 0xFFFF;
            int headerSize = buf.getShort(offset + 2) & 0xFFFF;
            int chunkSize = buf.getInt(offset + 4);
            if (chunkSize <= 0 || offset + chunkSize > raw.length) break;

            if (chunkType == AxmlParser.RES_STRING_POOL_TYPE) {
                AxmlParser.parseStringPool(raw, buf, offset, strings);
                out.write(raw, offset, chunkSize);
            } else if (chunkType == AxmlParser.RES_XML_RESOURCE_MAP_TYPE) {
                int count = (chunkSize - headerSize) / 4;
                resMap = new int[count];
                for (int i = 0; i < count; i++) {
                    resMap[i] = buf.getInt(offset + headerSize + i * 4);
                }
                out.write(raw, offset, chunkSize);
            } else if (chunkType == AxmlParser.RES_XML_START_ELEMENT_TYPE) {
                if (skipElementDepth > 0) {
                    skipElementDepth++;
                    offset += chunkSize;
                    continue;
                }

                int nameIdx = buf.getInt(offset + 20);
                int attrStart = buf.getShort(offset + 24) & 0xFFFF;
                int attrSize = buf.getShort(offset + 26) & 0xFFFF;
                int attrCount = buf.getShort(offset + 28) & 0xFFFF;
                int idIdx = buf.getShort(offset + 30) & 0xFFFF;
                int classIdx = buf.getShort(offset + 32) & 0xFFFF;
                int styleIdx = buf.getShort(offset + 34) & 0xFFFF;
                String tagName = AxmlParser.getString(strings, nameIdx);

                int step = attrSize > 0 ? attrSize : 20;
                int attrBase = offset + headerSize + attrStart;

                // Check if entire element should be removed (split meta-data or ad component)
                String androidNameVal = findAttrStringValue(raw, buf, strings, attrBase, attrCount, step, "name");

                if (opts.stripSplitFlags && "meta-data".equals(tagName)
                        && androidNameVal != null && SPLIT_META_NAMES.contains(androidNameVal)) {
                    skipElementDepth = 1;
                    res.splitFlagsRemoved++;
                    res.modified = true;
                    offset += chunkSize;
                    continue;
                }

                if (opts.disableAdComponents
                        && ("activity".equals(tagName) || "service".equals(tagName) || "receiver".equals(tagName))
                        && androidNameVal != null && isAdComponent(androidNameVal)) {
                    skipElementDepth = 1;
                    res.adComponentsRemoved++;
                    res.modified = true;
                    offset += chunkSize;
                    continue;
                }

                // Filter or mutate attributes on <manifest> and <application>
                if ("manifest".equals(tagName) || "application".equals(tagName)) {
                    byte[] rebuilt = rebuildStartElement(
                            raw, buf, offset, headerSize, chunkSize, attrStart, step, attrCount,
                            idIdx, classIdx, styleIdx, strings, resMap, tagName, opts, res);
                    out.write(rebuilt, 0, rebuilt.length);
                } else {
                    out.write(raw, offset, chunkSize);
                }
            } else if (chunkType == AxmlParser.RES_XML_END_ELEMENT_TYPE) {
                if (skipElementDepth > 0) {
                    skipElementDepth--;
                    offset += chunkSize;
                    continue;
                }
                out.write(raw, offset, chunkSize);
            } else {
                if (skipElementDepth == 0) {
                    out.write(raw, offset, chunkSize);
                }
            }

            offset += chunkSize;
        }

        if (res.modified) {
            byte[] finalBytes = out.toByteArray();
            ByteBuffer.wrap(finalBytes).order(ByteOrder.LITTLE_ENDIAN).putInt(4, finalBytes.length);
            res.patchedBytes = finalBytes;
        }
        return res;
    }

    private static byte[] rebuildStartElement(
            byte[] raw,
            ByteBuffer buf,
            int offset,
            int headerSize,
            int chunkSize,
            int attrStart,
            int step,
            int attrCount,
            int idIdx,
            int classIdx,
            int styleIdx,
            List<String> strings,
            int[] resMap,
            String tagName,
            Options opts,
            Result res
    ) {
        int attrBase = offset + headerSize + attrStart;
        List<byte[]> keptAttrs = new ArrayList<>();
        int newIdIdx = idIdx;
        int newClassIdx = classIdx;
        int newStyleIdx = styleIdx;

        for (int i = 0; i < attrCount; i++) {
            int pos = attrBase + i * step;
            if (pos + step > raw.length) break;

            int attrNameIdx = buf.getInt(pos + 4);
            int resId = (attrNameIdx >= 0 && attrNameIdx < resMap.length) ? resMap[attrNameIdx] : 0;
            String attrName = AxmlParser.getString(strings, attrNameIdx);
            int valueType = buf.get(pos + 15) & 0xFF;

            boolean removeThis = false;
            if (opts.stripSplitFlags) {
                if (resId == ATTR_IS_SPLIT_REQUIRED || "isSplitRequired".equals(attrName)
                        || resId == ATTR_REQUIRED_SPLIT_TYPES || "requiredSplitTypes".equals(attrName)
                        || resId == ATTR_SPLIT_TYPES || "splitTypes".equals(attrName)) {
                    removeThis = true;
                    res.splitFlagsRemoved++;
                    res.modified = true;
                }
            }

            if (removeThis) {
                int oneBased = i + 1;
                if (newIdIdx == oneBased) newIdIdx = 0;
                else if (newIdIdx > oneBased) newIdIdx--;
                if (newClassIdx == oneBased) newClassIdx = 0;
                else if (newClassIdx > oneBased) newClassIdx--;
                if (newStyleIdx == oneBased) newStyleIdx = 0;
                else if (newStyleIdx > oneBased) newStyleIdx--;
                continue;
            }

            byte[] attrCopy = Arrays.copyOfRange(raw, pos, pos + step);
            ByteBuffer ab = ByteBuffer.wrap(attrCopy).order(ByteOrder.LITTLE_ENDIAN);

            if ("application".equals(tagName) && valueType == 0x12) {
                if (opts.forceAllowBackup && (resId == ATTR_ALLOW_BACKUP || "allowBackup".equals(attrName))) {
                    ab.putInt(16, -1); // true
                    res.manifestFlagsModified++;
                    res.modified = true;
                } else if (opts.forceDebuggable && (resId == ATTR_DEBUGGABLE || "debuggable".equals(attrName))) {
                    ab.putInt(16, -1); // true
                    res.manifestFlagsModified++;
                    res.modified = true;
                }
            }

            keptAttrs.add(attrCopy);
        }

        int prefixLen = attrBase - offset;
        int tailStart = attrBase + attrCount * step;
        int tailLen = Math.max(0, (offset + chunkSize) - tailStart);
        int newSize = prefixLen + keptAttrs.size() * step + tailLen;

        byte[] rebuilt = new byte[newSize];
        System.arraycopy(raw, offset, rebuilt, 0, prefixLen);
        int writePos = prefixLen;
        for (byte[] a : keptAttrs) {
            System.arraycopy(a, 0, rebuilt, writePos, a.length);
            writePos += a.length;
        }
        if (tailLen > 0) {
            System.arraycopy(raw, tailStart, rebuilt, writePos, tailLen);
        }

        ByteBuffer rb = ByteBuffer.wrap(rebuilt).order(ByteOrder.LITTLE_ENDIAN);
        rb.putInt(4, newSize);
        rb.putShort(28, (short) keptAttrs.size());
        rb.putShort(30, (short) newIdIdx);
        rb.putShort(32, (short) newClassIdx);
        rb.putShort(34, (short) newStyleIdx);
        return rebuilt;
    }

    private static String findAttrStringValue(
            byte[] raw, ByteBuffer buf, List<String> strings,
            int attrBase, int attrCount, int step, String targetAttrName
    ) {
        for (int i = 0; i < attrCount; i++) {
            int pos = attrBase + i * step;
            if (pos + 20 > raw.length) break;
            int attrNameIdx = buf.getInt(pos + 4);
            if (targetAttrName.equals(AxmlParser.getString(strings, attrNameIdx))) {
                int rawValIdx = buf.getInt(pos + 8);
                int valType = buf.get(pos + 15) & 0xFF;
                int valData = buf.getInt(pos + 16);
                return AxmlParser.decodeAttrValue(strings, rawValIdx, valType, valData);
            }
        }
        return null;
    }

    private static boolean isAdComponent(String className) {
        for (String prefix : AD_COMPONENT_PREFIXES) {
            if (className.startsWith(prefix)) return true;
        }
        return false;
    }
}
