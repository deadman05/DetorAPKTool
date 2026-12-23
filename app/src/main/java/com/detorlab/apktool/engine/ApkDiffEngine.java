package com.detorlab.apktool.engine;

import android.content.Context;

import com.detorlab.apktool.model.ApkEntryInfo;
import com.detorlab.apktool.model.ScanReport;
import com.detorlab.apktool.util.FileHelper;

import java.io.File;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Compares Original APK (A) vs Modded APK (B) to reveal added .dex/.so files,
 * injected permissions, certificate tampering, new Ad SDKs, and injected Telegram links.
 */
public class ApkDiffEngine {

    public static String compare(Context context, File apkA, File apkB) throws Exception {
        ScanReport rA = ApkScanner.scan(context, apkA);
        ScanReport rB = ApkScanner.scan(context, apkB);

        StringBuilder sb = new StringBuilder();
        sb.append("=== DETOR APK DIFF REPORT ===\n");
        sb.append("APK A (Orig): ").append(rA.displayName).append(" (v").append(rA.versionName).append(", ").append(FileHelper.formatSize(rA.fileSizeBytes)).append(")\n");
        sb.append("APK B (Mod) : ").append(rB.displayName).append(" (v").append(rB.versionName).append(", ").append(FileHelper.formatSize(rB.fileSizeBytes)).append(")\n");
        sb.append("Package     : ").append(rA.packageName.equals(rB.packageName) ? rA.packageName : (rA.packageName + " -> " + rB.packageName)).append("\n\n");

        // 1. Signature Verification
        boolean sameCert = rA.certSha256 != null && rA.certSha256.equals(rB.certSha256);
        sb.append("[1] SIGNATURE CHECK:\n");
        sb.append(sameCert
                ? "  MATCH: Same developer certificate (Official / Untampered)\n\n"
                : "  MISMATCH: APK B is RE-SIGNED with a different certificate!\n"
                  + "    Cert A: " + rA.certSubject + "\n"
                  + "    Cert B: " + rB.certSubject + "\n\n");

        // 2. Permissions Diff
        Set<String> permsA = new HashSet<>(rA.allPermissions);
        Set<String> permsB = new HashSet<>(rB.allPermissions);
        List<String> addedPerms = new ArrayList<>();
        List<String> removedPerms = new ArrayList<>();
        for (String p : permsB) if (!permsA.contains(p)) addedPerms.add(p);
        for (String p : permsA) if (!permsB.contains(p)) removedPerms.add(p);

        sb.append("[2] PERMISSIONS DIFF:\n");
        if (addedPerms.isEmpty() && removedPerms.isEmpty()) {
            sb.append("  No permission changes.\n\n");
        } else {
            for (String p : addedPerms) sb.append("  + ADDED  : ").append(p).append("\n");
            for (String p : removedPerms) sb.append("  - REMOVED: ").append(p).append("\n");
            sb.append("\n");
        }

        // 3. Injected Telegram Links & New Ad SDKs
        List<String> newTg = new ArrayList<>();
        for (String t : rB.telegramLinks) if (!rA.telegramLinks.contains(t)) newTg.add(t);
        List<String> newAds = new ArrayList<>();
        for (String a : rB.detectedAdSdks) if (!rA.detectedAdSdks.contains(a)) newAds.add(a);

        sb.append("[3] INJECTED TELEGRAM LINKS & ADS IN APK B:\n");
        if (newTg.isEmpty() && newAds.isEmpty()) {
            sb.append("  No new Telegram popups or Ad SDKs injected.\n\n");
        } else {
            for (String t : newTg) sb.append("  + NEW TG LINK: ").append(t).append("\n");
            for (String a : newAds) sb.append("  + NEW AD SDK : ").append(a).append("\n");
            sb.append("\n");
        }

        // 4. ZIP File Changes (DEX / SO / Assets)
        Map<String, Long> mapA = new HashMap<>();
        for (ApkEntryInfo e : rA.zipEntries) mapA.put(e.path, e.uncompressedSize);
        Map<String, Long> mapB = new HashMap<>();
        for (ApkEntryInfo e : rB.zipEntries) mapB.put(e.path, e.uncompressedSize);

        List<String> addedFiles = new ArrayList<>();
        List<String> removedFiles = new ArrayList<>();
        List<String> modifiedKeyFiles = new ArrayList<>();

        for (Map.Entry<String, Long> e : mapB.entrySet()) {
            String path = e.getKey();
            if (path.startsWith("META-INF/")) continue;
            if (!mapA.containsKey(path)) {
                addedFiles.add(path + " (" + FileHelper.formatSize(e.getValue()) + ")");
            } else if (!e.getValue().equals(mapA.get(path))) {
                if (path.endsWith(".dex") || path.endsWith(".so") || path.equals("AndroidManifest.xml") || path.equals("resources.arsc")) {
                    modifiedKeyFiles.add(path + " (" + FileHelper.formatSize(mapA.get(path)) + " -> " + FileHelper.formatSize(e.getValue()) + ")");
                }
            }
        }
        for (String path : mapA.keySet()) {
            if (!path.startsWith("META-INF/") && !mapB.containsKey(path)) {
                removedFiles.add(path);
            }
        }

        sb.append("[4] FILE STRUCTURE DIFF:\n");
        sb.append("  Added files: ").append(addedFiles.size())
                .append(" | Removed: ").append(removedFiles.size())
                .append(" | Modified core files: ").append(modifiedKeyFiles.size()).append("\n");

        int limit = Math.min(addedFiles.size(), 30);
        for (int i = 0; i < limit; i++) sb.append("  + ").append(addedFiles.get(i)).append("\n");
        if (addedFiles.size() > limit) sb.append("  ... +").append(addedFiles.size() - limit).append(" more added files\n");

        for (String mf : modifiedKeyFiles) sb.append("  ~ ").append(mf).append("\n");

        int remLim = Math.min(removedFiles.size(), 15);
        for (int i = 0; i < remLim; i++) sb.append("  - ").append(removedFiles.get(i)).append("\n");
        if (removedFiles.size() > remLim) sb.append("  ... -").append(removedFiles.size() - remLim).append(" more removed\n");

        return sb.toString();
    }
}
