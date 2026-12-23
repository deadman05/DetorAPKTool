package com.detorlab.apktool.model;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class ScanReport {
    public File apkFile;
    public String displayName = "Unknown";
    public String packageName = "Unknown";
    public String versionName = "?";
    public String versionCode = "?";
    public String minSdk = "?";
    public String targetSdk = "?";
    public long fileSizeBytes = 0;

    public String sha256 = "";
    public String md5 = "";

    public int safetyScore = 100;
    public String riskLevel = "SAFE";

    public final List<String> allPermissions = new ArrayList<>();
    public final List<String> highRiskPermissions = new ArrayList<>();
    public final Set<String> detectedAdSdks = new LinkedHashSet<>();
    public final Set<String> detectedTrackers = new LinkedHashSet<>();
    public final Set<String> telegramLinks = new LinkedHashSet<>();
    public final Set<String> telegramClasses = new LinkedHashSet<>();
    public final List<String> suspiciousFindings = new ArrayList<>();
    public final Set<String> extractedUrls = new LinkedHashSet<>();
    public final Set<String> nativeAbis = new LinkedHashSet<>();
    public final List<ApkEntryInfo> zipEntries = new ArrayList<>();
    public final List<String> dexClassNames = new ArrayList<>();

    public int dexCount = 0;
    public String certSha256 = "Not found";
    public String certSubject = "Unknown";
    public String certIssuer = "Unknown";
    public boolean isDebugSigned = false;
    public String decodedManifest = "";
}
