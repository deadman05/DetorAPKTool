package com.detorlab.apktool;

import com.detorlab.apktool.model.ScanReport;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class SharedApkState {
    private static File currentApkFile;
    private static final List<File> currentSplitFiles = new ArrayList<>();
    private static String currentApkName;
    private static String currentPackageName;
    private static ScanReport latestReport;

    private static final Map<String, byte[]> pendingFileOverrides = new LinkedHashMap<>();
    private static final Set<String> pendingFileDeletes = new LinkedHashSet<>();

    public static void setCurrentApk(File file, String displayName) {
        setCurrentApkBundle(file, null, displayName, null);
    }

    public static void setCurrentApkBundle(File baseOrBundleFile, List<File> splits, String displayName, String packageName) {
        boolean changed = (currentApkFile == null && baseOrBundleFile != null)
                || (currentApkFile != null && !currentApkFile.equals(baseOrBundleFile));
        currentApkFile = baseOrBundleFile;
        currentSplitFiles.clear();
        if (splits != null) {
            currentSplitFiles.addAll(splits);
        }
        currentApkName = displayName;
        currentPackageName = packageName;
        if (changed) {
            clearPendingFileEdits();
        }
    }

    public static File getCurrentApkFile() {
        return currentApkFile;
    }

    public static List<File> getCurrentSplitFiles() {
        return new ArrayList<>(currentSplitFiles);
    }

    public static boolean isSplitTarget() {
        if (!currentSplitFiles.isEmpty()) return true;
        if (currentApkFile != null) {
            String lower = currentApkFile.getName().toLowerCase(Locale.US);
            return lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm");
        }
        return false;
    }

    public static long getTotalTargetBytes() {
        long total = currentApkFile != null ? currentApkFile.length() : 0;
        for (File f : currentSplitFiles) {
            if (f.exists()) total += f.length();
        }
        return total;
    }

    public static String getCurrentApkName() {
        return currentApkName != null ? currentApkName : (currentApkFile != null ? currentApkFile.getName() : null);
    }

    public static String getCurrentPackageName() {
        if (currentPackageName != null && !currentPackageName.isEmpty()) return currentPackageName;
        if (latestReport != null && latestReport.packageName != null && !"Unknown".equals(latestReport.packageName)) {
            return latestReport.packageName;
        }
        return null;
    }

    public static void setCurrentPackageName(String pkg) {
        currentPackageName = pkg;
    }

    public static void setLatestReport(ScanReport report) {
        latestReport = report;
        if (report != null && report.packageName != null && !"Unknown".equals(report.packageName)) {
            currentPackageName = report.packageName;
        }
    }

    public static ScanReport getLatestReport() {
        return latestReport;
    }

    public static synchronized void putPendingFileOverride(String entryPath, byte[] bytes) {
        if (entryPath == null || entryPath.trim().isEmpty() || bytes == null) return;
        String clean = entryPath.trim();
        if (clean.startsWith("/")) clean = clean.substring(1);
        pendingFileDeletes.remove(clean);
        pendingFileOverrides.put(clean, bytes);
    }

    public static synchronized void removePendingFileOverride(String entryPath) {
        if (entryPath != null) pendingFileOverrides.remove(entryPath);
    }

    public static synchronized Map<String, byte[]> getPendingFileOverrides() {
        return new LinkedHashMap<>(pendingFileOverrides);
    }

    public static synchronized void markPendingFileDelete(String entryPath) {
        if (entryPath == null || entryPath.trim().isEmpty()) return;
        String clean = entryPath.trim();
        if (clean.startsWith("/")) clean = clean.substring(1);
        pendingFileOverrides.remove(clean);
        pendingFileDeletes.add(clean);
    }

    public static synchronized void unmarkPendingFileDelete(String entryPath) {
        if (entryPath != null) pendingFileDeletes.remove(entryPath);
    }

    public static synchronized Set<String> getPendingFileDeletes() {
        return new LinkedHashSet<>(pendingFileDeletes);
    }

    public static synchronized int getPendingEditCount() {
        return pendingFileOverrides.size() + pendingFileDeletes.size();
    }

    public static synchronized void clearPendingFileEdits() {
        pendingFileOverrides.clear();
        pendingFileDeletes.clear();
    }
}
