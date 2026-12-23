package com.detorlab.apktool.model;

import android.graphics.drawable.Drawable;

public class InstalledAppInfo {
    public String appName;
    public String packageName;
    public String versionName;
    public String apkPath;
    public long sizeBytes;
    public boolean isSystemApp;
    public boolean isSplitApk;
    public Drawable icon;
}
