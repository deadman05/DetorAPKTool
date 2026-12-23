package com.detorlab.apktool.model;

import android.graphics.drawable.Drawable;
import java.util.ArrayList;
import java.util.List;

public class InstalledAppInfo {
    public String appName;
    public String packageName;
    public String versionName;
    public String apkPath;
    public final List<String> splitPaths = new ArrayList<>();
    public long totalSizeBytes;
    public boolean isSystemApp;
    public boolean isSplitApk;
    public Drawable icon;
}
