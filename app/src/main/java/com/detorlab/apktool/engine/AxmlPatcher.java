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
 * Pure-Java Binary AndroidManifest.xml (AXML) Patcher v3.0:
 *  - Multi-string pool appending (zero shift of existing string indices)
 *  - APK Cloner: package rename + auto-expands relative component class names + renames provider authorities
 *  - Quick Branding Editor: custom android:label (App Name), versionName, versionCode
 *  - Permission Remover: strips user-selected <uses-permission> tags cleanly
 *  - SSL Pinning Bypass: strips android:networkSecurityConfig attribute from <application>
 *  - Signature Killer Proxy Injector: sets <application android:name="com.detorlab.sigkill.SigKillApp">
 *  - Anti-Split Cleanup & Manifest Ad Component Removal
 */
public class AxmlPatcher {

    public static class Options {
        public boolean stripSplitFlags = false;
        public boolean disableAdComponents = false;
        public boolean forceAllowBackup = false;
        public boolean forceDebuggable = false;
        public boolean stripNetworkSecurityConfig = false;
        public String injectApplicationClass = null;

        // v3.0 Quick Editor & Cloner fields
        public String newAppName = null;
        public String newPackageName = null;
        public String newVersionName = null;
        public int newVersionCode = -1;
        public final Set<String> removePermissions = new HashSet<>();
    }

    public static class Result {
        public byte[] patchedBytes;
        public String packageName = "";
        public String originalApplicationClass = null;
        public boolean applicationHooked = false;
        public int splitFlagsRemoved = 0;
        public int adComponentsRemoved = 0;
        public int permissionsRemoved = 0;
        public int manifestFlagsModified = 0;
        public boolean modified = false;
    }

    private static final int RES_XML_START_NAMESPACE_TYPE = 0x0100;
    private static final int ATTR_LABEL = 0x01010001;
    private static final int ATTR_NAME = 0x01010003;
    private static final int ATTR_DEBUGGABLE = 0x0101000f;
    private static final int ATTR_AUTHORITIES = 0x01010018;
    private static final int ATTR_VERSION_CODE = 0x0101021b;
    private static final int ATTR_VERSION_NAME = 0x0101021c;
    private static final int ATTR_ALLOW_BACKUP = 0x01010280;
    private static final int ATTR_NETWORK_SECURITY_CONFIG = 0x01010527;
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
        if (fileType != 0x0003) return res;

        // Pass 1: Collect string pool, resource map, namespace URI, original package & Application class,
        // and any relative class names / provider authorities that need rewriting if cloning package!
        List<String> origStrings = new ArrayList<>();
        int[] resMap = new int[0];
        int stringPoolOff = -1;
        int stringPoolSize = 0;
        int androidNsUriIdx = -1;
        int nameAttrIdx = -1;

        List<String> extraStrings = new ArrayList<>();
        Map<String, Integer> extraStringMap = new HashMap<>();

        int scanOff = 8;
        while (scanOff + 8 <= raw.length) {
            int cType = buf.getShort(scanOff) & 0xFFFF;
            int cHdr = buf.getShort(scanOff + 2) & 0xFFFF;
            int cSize = buf.getInt(scanOff + 4);
            if (cSize <= 0 || scanOff + cSize > raw.length) break;

            if (cType == AxmlParser.RES_STRING_POOL_TYPE && stringPoolOff == -1) {
                stringPoolOff = scanOff;
                stringPoolSize = cSize;
                AxmlParser.parseStringPool(raw, buf, scanOff, origStrings);
            } else if (cType == AxmlParser.RES_XML_RESOURCE_MAP_TYPE) {
                int count = (cSize - cHdr) / 4;
                resMap = new int[count];
                for (int i = 0; i < count; i++) {
                    resMap[i] = buf.getInt(scanOff + cHdr + i * 4);
                    if (resMap[i] == ATTR_NAME) nameAttrIdx = i;
                }
            } else if (cType == RES_XML_START_NAMESPACE_TYPE && cSize >= 24) {
                int uriIdx = buf.getInt(scanOff + 20);
                if ("http://schemas.android.com/apk/res/android".equals(AxmlParser.getString(origStrings, uriIdx))) {
                    androidNsUriIdx = uriIdx;
                }
            } else if (cType == AxmlParser.RES_XML_START_ELEMENT_TYPE) {
                int nameIdx = buf.getInt(scanOff + 20);
                int attrStart = buf.getShort(scanOff + 24) & 0xFFFF;
                int attrSize = buf.getShort(scanOff + 26) & 0xFFFF;
                int attrCount = buf.getShort(scanOff + 28) & 0xFFFF;
                int step = attrSize > 0 ? attrSize : 20;
                int attrBase = scanOff + cHdr + attrStart;
                String tagName = AxmlParser.getString(origStrings, nameIdx);

                if ("manifest".equals(tagName)) {
                    String pkg = findAttrStringValue(raw, buf, origStrings, attrBase, attrCount, step, "package");
                    if (pkg != null) res.packageName = pkg;
                } else if ("application".equals(tagName)) {
                    String appName = findAttrByResIdOrName(raw, buf, origStrings, resMap, attrBase, attrCount, step, ATTR_NAME, "name");
                    if (appName != null && !appName.isEmpty()) {
                        res.originalApplicationClass = resolveClassName(res.packageName, appName);
                    }
                }
            }
            scanOff += cSize;
        }

        if (androidNsUriIdx < 0) {
            for (int i = 0; i < origStrings.size(); i++) {
                if ("http://schemas.android.com/apk/res/android".equals(origStrings.get(i))) {
                    androidNsUriIdx = i;
                    break;
                }
            }
        }

        boolean isCloning = opts.newPackageName != null && !opts.newPackageName.trim().isEmpty()
                && !opts.newPackageName.trim().equals(res.packageName);
        String targetClonePkg = isCloning ? opts.newPackageName.trim() : null;

        // Pre-scan components when cloning so we know all strings to append to StringPool upfront
        Map<String, String> cloneRewriteValues = new HashMap<>();
        if (isCloning) {
            int pOff = 8;
            while (pOff + 8 <= raw.length) {
                int cType = buf.getShort(pOff) & 0xFFFF;
                int cHdr = buf.getShort(pOff + 2) & 0xFFFF;
                int cSize = buf.getInt(pOff + 4);
                if (cSize <= 0 || pOff + cSize > raw.length) break;
                if (cType == AxmlParser.RES_XML_START_ELEMENT_TYPE) {
                    int nameIdx = buf.getInt(pOff + 20);
                    int attrStart = buf.getShort(pOff + 24) & 0xFFFF;
                    int attrSize = buf.getShort(pOff + 26) & 0xFFFF;
                    int attrCount = buf.getShort(pOff + 28) & 0xFFFF;
                    int step = attrSize > 0 ? attrSize : 20;
                    int attrBase = pOff + cHdr + attrStart;
                    String tag = AxmlParser.getString(origStrings, nameIdx);

                    if ("activity".equals(tag) || "activity-alias".equals(tag) || "service".equals(tag)
                            || "receiver".equals(tag) || "provider".equals(tag) || "application".equals(tag)) {
                        String compName = findAttrByResIdOrName(raw, buf, origStrings, resMap, attrBase, attrCount, step, ATTR_NAME, "name");
                        if (compName != null && (compName.startsWith(".") || !compName.contains("."))) {
                            String expanded = resolveClassName(res.packageName, compName);
                            cloneRewriteValues.put("NAME:" + compName, expanded);
                            allocExtraString(origStrings.size(), extraStrings, extraStringMap, expanded);
                        }
                    }
                    if ("provider".equals(tag)) {
                        String auth = findAttrByResIdOrName(raw, buf, origStrings, resMap, attrBase, attrCount, step, ATTR_AUTHORITIES, "authorities");
                        if (auth != null && !auth.isEmpty()) {
                            String newAuth = auth.contains(res.packageName)
                                    ? auth.replace(res.packageName, targetClonePkg)
                                    : (auth + ".detorclone");
                            cloneRewriteValues.put("AUTH:" + auth, newAuth);
                            allocExtraString(origStrings.size(), extraStrings, extraStringMap, newAuth);
                        }
                    }
                    if ("permission".equals(tag) || "uses-permission".equals(tag) || "uses-permission-sdk-23".equals(tag)) {
                        String permName = findAttrByResIdOrName(raw, buf, origStrings, resMap, attrBase, attrCount, step, ATTR_NAME, "name");
                        if (permName != null && res.packageName != null && !res.packageName.isEmpty()
                                && permName.contains(res.packageName)) {
                            String newPerm = permName.replace(res.packageName, targetClonePkg);
                            cloneRewriteValues.put("PERM:" + permName, newPerm);
                            allocExtraString(origStrings.size(), extraStrings, extraStringMap, newPerm);
                        }
                    }
                }
                pOff += cSize;
            }
            allocExtraString(origStrings.size(), extraStrings, extraStringMap, targetClonePkg);
        }

        boolean doInjectApp = opts.injectApplicationClass != null
                && !opts.injectApplicationClass.isEmpty()
                && !opts.injectApplicationClass.equals(res.originalApplicationClass)
                && stringPoolOff >= 0
                && nameAttrIdx >= 0
                && androidNsUriIdx >= 0;

        int injectedAppClassStrIdx = doInjectApp
                ? allocExtraString(origStrings.size(), extraStrings, extraStringMap, opts.injectApplicationClass)
                : -1;
        int newAppNameStrIdx = (opts.newAppName != null && !opts.newAppName.trim().isEmpty())
                ? allocExtraString(origStrings.size(), extraStrings, extraStringMap, opts.newAppName.trim())
                : -1;
        int newVersionNameStrIdx = (opts.newVersionName != null && !opts.newVersionName.trim().isEmpty())
                ? allocExtraString(origStrings.size(), extraStrings, extraStringMap, opts.newVersionName.trim())
                : -1;
        int newPkgStrIdx = isCloning
                ? allocExtraString(origStrings.size(), extraStrings, extraStringMap, targetClonePkg)
                : -1;

        byte[] rebuiltStringPool = null;
        if (!extraStrings.isEmpty() && stringPoolOff >= 0) {
            rebuiltStringPool = appendStringsToPool(raw, stringPoolOff, stringPoolSize, extraStrings);
            if (rebuiltStringPool == null) {
                doInjectApp = false;
                newAppNameStrIdx = -1;
                newVersionNameStrIdx = -1;
                newPkgStrIdx = -1;
                isCloning = false;
            }
        }

        // Pass 2: Rebuild AXML stream
        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length + 1024);
        out.write(raw, 0, 8);

        int offset = 8;
        int skipElementDepth = 0;

        while (offset + 8 <= raw.length) {
            int chunkType = buf.getShort(offset) & 0xFFFF;
            int headerSize = buf.getShort(offset + 2) & 0xFFFF;
            int chunkSize = buf.getInt(offset + 4);
            if (chunkSize <= 0 || offset + chunkSize > raw.length) break;

            if (chunkType == AxmlParser.RES_STRING_POOL_TYPE && offset == stringPoolOff && rebuiltStringPool != null) {
                out.write(rebuiltStringPool, 0, rebuiltStringPool.length);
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
                String tagName = AxmlParser.getString(origStrings, nameIdx);

                int step = attrSize > 0 ? attrSize : 20;
                int attrBase = offset + headerSize + attrStart;
                String androidNameVal = findAttrStringValue(raw, buf, origStrings, attrBase, attrCount, step, "name");

                // Strip split meta-data
                if (opts.stripSplitFlags && "meta-data".equals(tagName)
                        && androidNameVal != null && SPLIT_META_NAMES.contains(androidNameVal)) {
                    skipElementDepth = 1;
                    res.splitFlagsRemoved++;
                    res.modified = true;
                    offset += chunkSize;
                    continue;
                }

                // Strip user-selected permissions
                if (!opts.removePermissions.isEmpty()
                        && ("uses-permission".equals(tagName) || "uses-permission-sdk-23".equals(tagName))
                        && androidNameVal != null && opts.removePermissions.contains(androidNameVal)) {
                    skipElementDepth = 1;
                    res.permissionsRemoved++;
                    res.modified = true;
                    offset += chunkSize;
                    continue;
                }

                // Strip Ad components
                if (opts.disableAdComponents
                        && ("activity".equals(tagName) || "service".equals(tagName) || "receiver".equals(tagName))
                        && androidNameVal != null && isAdComponent(androidNameVal)) {
                    skipElementDepth = 1;
                    res.adComponentsRemoved++;
                    res.modified = true;
                    offset += chunkSize;
                    continue;
                }

                boolean needsRebuild = "manifest".equals(tagName) || "application".equals(tagName)
                        || (isCloning && ("activity".equals(tagName) || "activity-alias".equals(tagName)
                        || "service".equals(tagName) || "receiver".equals(tagName) || "provider".equals(tagName)
                        || "permission".equals(tagName) || "uses-permission".equals(tagName) || "uses-permission-sdk-23".equals(tagName)));

                if (needsRebuild) {
                    byte[] rebuilt = rebuildStartElement(
                            raw, buf, offset, headerSize, chunkSize, attrStart, step, attrCount,
                            idIdx, classIdx, styleIdx, origStrings, resMap, tagName, opts, res,
                            doInjectApp && "application".equals(tagName),
                            androidNsUriIdx, nameAttrIdx, injectedAppClassStrIdx,
                            newAppNameStrIdx, newVersionNameStrIdx, newPkgStrIdx,
                            isCloning, cloneRewriteValues, extraStringMap);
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

    private static int allocExtraString(int baseSize, List<String> extraList, Map<String, Integer> map, String val) {
        Integer existing = map.get(val);
        if (existing != null) return existing;
        int idx = baseSize + extraList.size();
        extraList.add(val);
        map.put(val, idx);
        return idx;
    }

    private static byte[] rebuildStartElement(
            byte[] raw, ByteBuffer buf, int offset, int headerSize, int chunkSize,
            int attrStart, int step, int attrCount, int idIdx, int classIdx, int styleIdx,
            List<String> origStrings, int[] resMap, String tagName, Options opts, Result res,
            boolean injectAppName, int androidNsUriIdx, int nameAttrIdx, int injectedAppClassStrIdx,
            int newAppNameStrIdx, int newVersionNameStrIdx, int newPkgStrIdx,
            boolean isCloning, Map<String, String> cloneRewrites, Map<String, Integer> extraStringMap
    ) {
        int attrBase = offset + headerSize + attrStart;
        List<byte[]> keptAttrs = new ArrayList<>();
        List<Integer> keptResIds = new ArrayList<>();
        int newIdIdx = idIdx;
        int newClassIdx = classIdx;
        int newStyleIdx = styleIdx;
        boolean replacedExistingAppName = false;

        for (int i = 0; i < attrCount; i++) {
            int pos = attrBase + i * step;
            if (pos + step > raw.length) break;

            int attrNameIdx = buf.getInt(pos + 4);
            int resId = (attrNameIdx >= 0 && attrNameIdx < resMap.length) ? resMap[attrNameIdx] : 0;
            String attrName = AxmlParser.getString(origStrings, attrNameIdx);
            int rawValIdx = buf.getInt(pos + 8);
            int valueType = buf.get(pos + 15) & 0xFF;
            int valueData = buf.getInt(pos + 16);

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
            if (!removeThis && opts.stripNetworkSecurityConfig && "application".equals(tagName)) {
                if (resId == ATTR_NETWORK_SECURITY_CONFIG || "networkSecurityConfig".equals(attrName)) {
                    removeThis = true;
                    res.manifestFlagsModified++;
                    res.modified = true;
                }
            }

            if (removeThis) {
                int oneBased = keptAttrs.size() + 1;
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

            if ("manifest".equals(tagName)) {
                if (newPkgStrIdx >= 0 && "package".equals(attrName)) {
                    setStringAttr(ab, newPkgStrIdx);
                    res.manifestFlagsModified++;
                    res.modified = true;
                } else if (newVersionNameStrIdx >= 0 && (resId == ATTR_VERSION_NAME || "versionName".equals(attrName))) {
                    setStringAttr(ab, newVersionNameStrIdx);
                    res.manifestFlagsModified++;
                    res.modified = true;
                } else if (opts.newVersionCode > 0 && (resId == ATTR_VERSION_CODE || "versionCode".equals(attrName))) {
                    ab.putInt(8, -1);
                    ab.putShort(12, (short) 8);
                    ab.put(14, (byte) 0);
                    ab.put(15, (byte) 0x10);
                    ab.putInt(16, opts.newVersionCode);
                    res.manifestFlagsModified++;
                    res.modified = true;
                }
            } else if ("application".equals(tagName)) {
                if (injectAppName && (resId == ATTR_NAME || "name".equals(attrName))) {
                    setStringAttr(ab, injectedAppClassStrIdx);
                    replacedExistingAppName = true;
                    res.applicationHooked = true;
                    res.modified = true;
                } else if (newAppNameStrIdx >= 0 && (resId == ATTR_LABEL || "label".equals(attrName))) {
                    setStringAttr(ab, newAppNameStrIdx);
                    res.manifestFlagsModified++;
                    res.modified = true;
                } else if (valueType == 0x12) {
                    if (opts.forceAllowBackup && (resId == ATTR_ALLOW_BACKUP || "allowBackup".equals(attrName))) {
                        ab.putInt(16, -1);
                        res.manifestFlagsModified++;
                        res.modified = true;
                    } else if (opts.forceDebuggable && (resId == ATTR_DEBUGGABLE || "debuggable".equals(attrName))) {
                        ab.putInt(16, -1);
                        res.manifestFlagsModified++;
                        res.modified = true;
                    }
                } else if (isCloning && (resId == ATTR_NAME || "name".equals(attrName))) {
                    String origVal = AxmlParser.decodeAttrValue(origStrings, rawValIdx, valueType, valueData);
                    String expanded = cloneRewrites.get("NAME:" + origVal);
                    if (expanded != null && extraStringMap.containsKey(expanded)) {
                        setStringAttr(ab, extraStringMap.get(expanded));
                        res.modified = true;
                    }
                }
            } else if (isCloning) {
                if (resId == ATTR_NAME || "name".equals(attrName)) {
                    String origVal = AxmlParser.decodeAttrValue(origStrings, rawValIdx, valueType, valueData);
                    String replacement = ("permission".equals(tagName) || "uses-permission".equals(tagName) || "uses-permission-sdk-23".equals(tagName))
                            ? cloneRewrites.get("PERM:" + origVal)
                            : cloneRewrites.get("NAME:" + origVal);
                    if (replacement != null && extraStringMap.containsKey(replacement)) {
                        setStringAttr(ab, extraStringMap.get(replacement));
                        res.modified = true;
                    }
                } else if ("provider".equals(tagName) && (resId == ATTR_AUTHORITIES || "authorities".equals(attrName))) {
                    String origVal = AxmlParser.decodeAttrValue(origStrings, rawValIdx, valueType, valueData);
                    String newAuth = cloneRewrites.get("AUTH:" + origVal);
                    if (newAuth != null && extraStringMap.containsKey(newAuth)) {
                        setStringAttr(ab, extraStringMap.get(newAuth));
                        res.modified = true;
                    }
                }
            }

            keptAttrs.add(attrCopy);
            keptResIds.add(resId);
        }

        if (injectAppName && !replacedExistingAppName && step >= 20) {
            byte[] newAttr = new byte[step];
            ByteBuffer nb = ByteBuffer.wrap(newAttr).order(ByteOrder.LITTLE_ENDIAN);
            nb.putInt(0, androidNsUriIdx);
            nb.putInt(4, nameAttrIdx);
            setStringAttr(nb, injectedAppClassStrIdx);

            int insertIdx = keptAttrs.size();
            for (int i = 0; i < keptResIds.size(); i++) {
                int rid = keptResIds.get(i);
                if (rid == 0 || rid > ATTR_NAME) {
                    insertIdx = i;
                    break;
                }
            }
            keptAttrs.add(insertIdx, newAttr);

            int oneBasedInsert = insertIdx + 1;
            if (newIdIdx >= oneBasedInsert) newIdIdx++;
            if (newClassIdx >= oneBasedInsert) newClassIdx++;
            if (newStyleIdx >= oneBasedInsert) newStyleIdx++;

            res.applicationHooked = true;
            res.modified = true;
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
        if (tailLen > 0) System.arraycopy(raw, tailStart, rebuilt, writePos, tailLen);

        ByteBuffer rb = ByteBuffer.wrap(rebuilt).order(ByteOrder.LITTLE_ENDIAN);
        rb.putInt(4, newSize);
        rb.putShort(28, (short) keptAttrs.size());
        rb.putShort(30, (short) newIdIdx);
        rb.putShort(32, (short) newClassIdx);
        rb.putShort(34, (short) newStyleIdx);
        return rebuilt;
    }

    private static void setStringAttr(ByteBuffer ab, int strIdx) {
        ab.putInt(8, strIdx);
        ab.putShort(12, (short) 8);
        ab.put(14, (byte) 0);
        ab.put(15, (byte) 0x03);
        ab.putInt(16, strIdx);
    }

    private static byte[] appendStringsToPool(byte[] raw, int offset, int chunkSize, List<String> extras) {
        try {
            ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
            int headerSize = buf.getShort(offset + 2) & 0xFFFF;
            int stringCount = buf.getInt(offset + 8);
            int styleCount = buf.getInt(offset + 12);
            int flags = buf.getInt(offset + 16);
            boolean isUtf8 = (flags & (1 << 8)) != 0;
            int stringsStart = buf.getInt(offset + 20);
            int stylesStart = buf.getInt(offset + 24);

            int[] stringOffsets = new int[stringCount];
            for (int i = 0; i < stringCount; i++) {
                stringOffsets[i] = buf.getInt(offset + headerSize + i * 4);
            }
            int[] styleOffsets = new int[styleCount];
            int styleOffBase = offset + headerSize + stringCount * 4;
            for (int i = 0; i < styleCount; i++) {
                styleOffsets[i] = buf.getInt(styleOffBase + i * 4);
            }

            int strBlockStart = offset + stringsStart;
            int strBlockEnd = (styleCount > 0 && stylesStart > 0) ? (offset + stylesStart) : (offset + chunkSize);
            byte[] baseStrBlock = Arrays.copyOfRange(raw, strBlockStart, strBlockEnd);
            byte[] stylesBlock = (styleCount > 0 && stylesStart > 0)
                    ? Arrays.copyOfRange(raw, offset + stylesStart, offset + chunkSize)
                    : new byte[0];

            ByteArrayOutputStream encodedExtras = new ByteArrayOutputStream();
            int[] extraOffsets = new int[extras.size()];
            for (int i = 0; i < extras.size(); i++) {
                extraOffsets[i] = baseStrBlock.length + encodedExtras.size();
                String extra = extras.get(i);
                if (extra == null) extra = "";
                if (isUtf8) {
                    int u16Len = extra.length();
                    byte[] u8 = extra.getBytes(StandardCharsets.UTF_8);
                    int u8Len = u8.length;
                    if (u16Len > 0x7F) {
                        encodedExtras.write(((u16Len >> 8) & 0x7F) | 0x80);
                        encodedExtras.write(u16Len & 0xFF);
                    } else {
                        encodedExtras.write(u16Len);
                    }
                    if (u8Len > 0x7F) {
                        encodedExtras.write(((u8Len >> 8) & 0x7F) | 0x80);
                        encodedExtras.write(u8Len & 0xFF);
                    } else {
                        encodedExtras.write(u8Len);
                    }
                    encodedExtras.write(u8, 0, u8.length);
                    encodedExtras.write(0);
                } else {
                    int charLen = extra.length();
                    encodedExtras.write(charLen & 0xFF);
                    encodedExtras.write((charLen >> 8) & 0xFF);
                    byte[] u16 = extra.getBytes(StandardCharsets.UTF_16LE);
                    encodedExtras.write(u16, 0, u16.length);
                    encodedExtras.write(0);
                    encodedExtras.write(0);
                }
            }
            byte[] extraBytes = encodedExtras.toByteArray();

            int newStringCount = stringCount + extras.size();
            int newFlags = flags & ~1;
            int newStringsStart = headerSize + (newStringCount + styleCount) * 4;
            int rawStrTotal = baseStrBlock.length + extraBytes.length;
            int strPad = (4 - (rawStrTotal % 4)) % 4;
            int paddedStrLen = rawStrTotal + strPad;
            int newStylesStart = (styleCount > 0) ? (newStringsStart + paddedStrLen) : 0;
            int totalSize = newStringsStart + paddedStrLen + stylesBlock.length;
            int tailPad = (4 - (totalSize % 4)) % 4;
            totalSize += tailPad;

            ByteArrayOutputStream out = new ByteArrayOutputStream(totalSize);
            ByteBuffer hdr = ByteBuffer.allocate(headerSize).order(ByteOrder.LITTLE_ENDIAN);
            hdr.putShort(0, (short) AxmlParser.RES_STRING_POOL_TYPE);
            hdr.putShort(2, (short) headerSize);
            hdr.putInt(4, totalSize);
            hdr.putInt(8, newStringCount);
            hdr.putInt(12, styleCount);
            hdr.putInt(16, newFlags);
            hdr.putInt(20, newStringsStart);
            hdr.putInt(24, newStylesStart);
            out.write(hdr.array(), 0, headerSize);

            ByteBuffer offBuf = ByteBuffer.allocate((newStringCount + styleCount) * 4).order(ByteOrder.LITTLE_ENDIAN);
            for (int o : stringOffsets) offBuf.putInt(o);
            for (int o : extraOffsets) offBuf.putInt(o);
            for (int o : styleOffsets) offBuf.putInt(o);
            out.write(offBuf.array(), 0, offBuf.capacity());

            out.write(baseStrBlock, 0, baseStrBlock.length);
            out.write(extraBytes, 0, extraBytes.length);
            for (int i = 0; i < strPad; i++) out.write(0);
            if (stylesBlock.length > 0) out.write(stylesBlock, 0, stylesBlock.length);
            for (int i = 0; i < tailPad; i++) out.write(0);
            return out.toByteArray();
        } catch (Exception e) {
            return null;
        }
    }

    private static String resolveClassName(String pkg, String rawName) {
        if (rawName == null || rawName.isEmpty()) return null;
        if (rawName.startsWith(".")) {
            return (pkg != null && !pkg.isEmpty()) ? (pkg + rawName) : rawName.substring(1);
        }
        if (!rawName.contains(".") && pkg != null && !pkg.isEmpty()) {
            return pkg + "." + rawName;
        }
        return rawName;
    }

    private static String findAttrByResIdOrName(
            byte[] raw, ByteBuffer buf, List<String> strings, int[] resMap,
            int attrBase, int attrCount, int step, int targetResId, String targetAttrName
    ) {
        for (int i = 0; i < attrCount; i++) {
            int pos = attrBase + i * step;
            if (pos + 20 > raw.length) break;
            int attrNameIdx = buf.getInt(pos + 4);
            int resId = (attrNameIdx >= 0 && attrNameIdx < resMap.length) ? resMap[attrNameIdx] : 0;
            if (resId == targetResId || targetAttrName.equals(AxmlParser.getString(strings, attrNameIdx))) {
                int rawValIdx = buf.getInt(pos + 8);
                int valType = buf.get(pos + 15) & 0xFF;
                int valData = buf.getInt(pos + 16);
                return AxmlParser.decodeAttrValue(strings, rawValIdx, valType, valData);
            }
        }
        return null;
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
