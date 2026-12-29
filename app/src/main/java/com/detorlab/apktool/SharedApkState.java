package com.detorlab.apktool;

import com.detorlab.apktool.engine.ElfArm64Patcher;
import com.detorlab.apktool.engine.GameProtectionAnalyzer;
import com.detorlab.apktool.engine.Ue4StaticOffsetFinder;
import com.detorlab.apktool.engine.NativeAutoHookEngine;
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

    // v5.0 Pro: Shared APK File Explorer Edits & Deletes
    private static final Map<String, byte[]> pendingFileOverrides = new LinkedHashMap<>();
    private static final Set<String> pendingFileDeletes = new LinkedHashSet<>();

    // v7.0 Ultra: Shared Pro Lab State (Dumper <-> Patcher <-> Mod Menu <-> RAM Lab <-> 1-Click)
    private static final List<ElfArm64Patcher.NativePatchRule> sharedNativeQueue = new ArrayList<>();
    private static String selectedNativeLibPath = null;
    private static ElfArm64Patcher.NativeScanResult lastNativeScan = null;
    private static NativeAutoHookEngine.AutoScanReport lastAutoNativeReport = null;
    private static GameProtectionAnalyzer.AnalysisReport lastProtectionReport = null;
    private static Ue4StaticOffsetFinder.Ue4ScanReport lastUe4Report = null;
    private static String modMenuTitle = "";
    private static String modMenuAuthor = "@DetorLab";
    private static String modMenuAccentHex = "#10B981";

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
            sharedNativeQueue.clear();
            selectedNativeLibPath = null;
            lastNativeScan = null;
            lastAutoNativeReport = null;
            lastProtectionReport = null;
        lastUe4Report = null;
        }
    }

    public static File getCurrentApkFile() { return currentApkFile; }
    public static List<File> getCurrentSplitFiles() { return new ArrayList<>(currentSplitFiles); }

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

    public static void setCurrentPackageName(String pkg) { currentPackageName = pkg; }

    public static void setLatestReport(ScanReport report) {
        latestReport = report;
        if (report != null && report.packageName != null && !"Unknown".equals(report.packageName)) {
            currentPackageName = report.packageName;
        }
    }

    public static ScanReport getLatestReport() { return latestReport; }

    // File Explorer shared queues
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

    // Pro Lab shared native offset queue & scan caches
    public static synchronized List<ElfArm64Patcher.NativePatchRule> getNativePatchQueue() {
        return sharedNativeQueue;
    }

    public static synchronized void addOrReplaceNativeRule(ElfArm64Patcher.NativePatchRule rule) {
        if (rule == null) return;
        for (int i = 0; i < sharedNativeQueue.size(); i++) {
            ElfArm64Patcher.NativePatchRule cur = sharedNativeQueue.get(i);
            if (cur.libPath.equals(rule.libPath) && cur.fileOffset == rule.fileOffset) {
                sharedNativeQueue.set(i, rule);
                return;
            }
        }
        sharedNativeQueue.add(rule);
    }

    public static synchronized void clearNativePatchQueue() {
        sharedNativeQueue.clear();
    }

    public static String getSelectedNativeLibPath() { return selectedNativeLibPath; }
    public static void setSelectedNativeLibPath(String libPath) { selectedNativeLibPath = libPath; }

    public static ElfArm64Patcher.NativeScanResult getLastNativeScan() { return lastNativeScan; }
    public static void setLastNativeScan(ElfArm64Patcher.NativeScanResult res) { lastNativeScan = res; }

    public static NativeAutoHookEngine.AutoScanReport getLastAutoNativeReport() { return lastAutoNativeReport; }
    public static void setLastAutoNativeReport(NativeAutoHookEngine.AutoScanReport rep) { lastAutoNativeReport = rep; }

    public static GameProtectionAnalyzer.AnalysisReport getLastProtectionReport() { return lastProtectionReport; }
    public static Ue4StaticOffsetFinder.Ue4ScanReport getLastUe4Report() { return lastUe4Report; }
    public static void setLastUe4Report(Ue4StaticOffsetFinder.Ue4ScanReport rep) { lastUe4Report = rep; }
    public static void setLastProtectionReport(GameProtectionAnalyzer.AnalysisReport rep) { lastProtectionReport = rep; }

    public static String getModMenuTitle() { return modMenuTitle; }
    public static void setModMenuTitle(String t) { modMenuTitle = t != null ? t : ""; }

    public static String getModMenuAuthor() { return modMenuAuthor; }
    public static void setModMenuAuthor(String a) { modMenuAuthor = (a != null && !a.trim().isEmpty()) ? a.trim() : "@DetorLab"; }

    public static String getModMenuAccentHex() { return modMenuAccentHex; }
    public static void setModMenuAccentHex(String hex) {
        if (hex != null && hex.startsWith("#") && hex.length() == 7) modMenuAccentHex = hex;
    }
}
