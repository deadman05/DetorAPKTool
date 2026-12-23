package com.detorlab.apktool;

import com.detorlab.apktool.model.ScanReport;
import java.io.File;

public class SharedApkState {
    private static File currentApkFile;
    private static String currentApkName;
    private static ScanReport latestReport;

    public static void setCurrentApk(File file, String displayName) {
        currentApkFile = file;
        currentApkName = displayName;
    }

    public static File getCurrentApkFile() {
        return currentApkFile;
    }

    public static String getCurrentApkName() {
        return currentApkName != null ? currentApkName : (currentApkFile != null ? currentApkFile.getName() : null);
    }

    public static void setLatestReport(ScanReport report) {
        latestReport = report;
    }

    public static ScanReport getLatestReport() {
        return latestReport;
    }
}
