package com.detorlab.apktool.util;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.ParcelFileDescriptor;
import android.provider.MediaStore;
import android.provider.OpenableColumns;

import androidx.core.content.FileProvider;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Locale;

public class FileHelper {

    public static File copyUriToCache(Context context, Uri uri, String fallbackName) throws IOException {
        String name = getFileName(context, uri);
        if (name == null || name.trim().isEmpty()) {
            name = fallbackName;
        }
        name = name.replaceAll("[^a-zA-Z0-9._-]", "_");
        File dir = new File(context.getCacheDir(), "picked_apks");
        if (!dir.exists()) dir.mkdirs();
        File out = new File(dir, name);
        InputStream is = null;
        ParcelFileDescriptor pfd = null;
        try {
            try {
                is = context.getContentResolver().openInputStream(uri);
            } catch (Exception firstErr) {
                pfd = context.getContentResolver().openFileDescriptor(uri, "r");
                if (pfd != null) {
                    is = new FileInputStream(pfd.getFileDescriptor());
                } else {
                    throw new IOException(firstErr.getMessage(), firstErr);
                }
            }
            if (is == null) throw new IOException("Cannot open selected file");
            try (OutputStream os = new FileOutputStream(out)) {
                byte[] buf = new byte[65536];
                int len;
                while ((len = is.read(buf)) > 0) {
                    os.write(buf, 0, len);
                }
            }
        } finally {
            if (is != null) try { is.close(); } catch (Exception ignored) {}
            if (pfd != null) try { pfd.close(); } catch (Exception ignored) {}
        }
        return out;
    }

    public static String getFileName(Context context, Uri uri) {
        String result = null;
        if ("content".equals(uri.getScheme())) {
            try (Cursor cursor = context.getContentResolver().query(uri, null, null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    int idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (idx >= 0) result = cursor.getString(idx);
                }
            } catch (Exception ignored) {}
        }
        if (result == null) {
            String path = uri.getPath();
            if (path != null) {
                int slash = path.lastIndexOf('/');
                result = slash != -1 ? path.substring(slash + 1) : path;
            }
        }
        return result;
    }

    public static String saveToDownloads(Context context, File sourceFile, String outFileName, String subFolder) throws IOException {
        String cleanName = outFileName.replaceAll("[^a-zA-Z0-9._-]", "_");
        boolean isSingleApk = cleanName.toLowerCase(Locale.US).endsWith(".apk");
        String mimeType = isSingleApk ? "application/vnd.android.package-archive" : "application/octet-stream";

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ContentResolver resolver = context.getContentResolver();
            ContentValues values = new ContentValues();
            values.put(MediaStore.Downloads.DISPLAY_NAME, cleanName);
            values.put(MediaStore.Downloads.MIME_TYPE, mimeType);
            values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/DetorAPKTool/" + subFolder);
            Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri == null) throw new IOException("MediaStore insert failed");
            try (InputStream is = new FileInputStream(sourceFile);
                 OutputStream os = resolver.openOutputStream(uri)) {
                if (os == null) throw new IOException("Cannot write to Downloads");
                byte[] buf = new byte[65536];
                int len;
                while ((len = is.read(buf)) > 0) {
                    os.write(buf, 0, len);
                }
            }
            return "Downloads/DetorAPKTool/" + subFolder + "/" + cleanName;
        } else {
            File dir = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "DetorAPKTool/" + subFolder);
            if (!dir.exists()) dir.mkdirs();
            File dest = new File(dir, cleanName);
            try (InputStream is = new FileInputStream(sourceFile);
                 OutputStream os = new FileOutputStream(dest)) {
                byte[] buf = new byte[65536];
                int len;
                while ((len = is.read(buf)) > 0) {
                    os.write(buf, 0, len);
                }
            }
            return dest.getAbsolutePath();
        }
    }

    public static void installSingleApk(Context context, File apkFile) {
        Uri uri = FileProvider.getUriForFile(context, context.getPackageName() + ".fileprovider", apkFile);
        Intent intent = new Intent(Intent.ACTION_VIEW);
        intent.setDataAndType(uri, "application/vnd.android.package-archive");
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
        context.startActivity(intent);
    }

    public static void shareFile(Context context, File file) {
        Uri uri = FileProvider.getUriForFile(context, context.getPackageName() + ".fileprovider", file);
        boolean isApk = file.getName().toLowerCase(Locale.US).endsWith(".apk");
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType(isApk ? "application/vnd.android.package-archive" : "application/octet-stream");
        intent.putExtra(Intent.EXTRA_STREAM, uri);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        context.startActivity(Intent.createChooser(intent, "Share via"));
    }

    public static void uninstallPackage(Context context, String packageName) {
        Intent intent = new Intent(Intent.ACTION_DELETE);
        intent.setData(Uri.parse("package:" + packageName));
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        context.startActivity(intent);
    }

    public static boolean isPackageInstalled(Context context, String packageName) {
        if (packageName == null || packageName.isEmpty()) return false;
        try {
            context.getPackageManager().getPackageInfo(packageName, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    public static boolean isBundleExtension(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.US);
        return lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm");
    }

    public static String formatSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024) return String.format(Locale.US, "%.2f MB", mb);
        return String.format(Locale.US, "%.2f GB", mb / 1024.0);
    }

    public static String saveTextToDownloads(Context context, String textContent, String outFileName, String subFolder) throws IOException {
        File tmp = new File(context.getCacheDir(), "export_" + System.currentTimeMillis() + ".txt");
        try (OutputStream os = new FileOutputStream(tmp)) {
            os.write(textContent.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        try {
            String cleanName = outFileName.replaceAll("[^a-zA-Z0-9._-]", "_");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ContentResolver resolver = context.getContentResolver();
                ContentValues values = new ContentValues();
                values.put(MediaStore.Downloads.DISPLAY_NAME, cleanName);
                values.put(MediaStore.Downloads.MIME_TYPE, "text/plain");
                values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/DetorAPKTool/" + subFolder);
                Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri == null) throw new IOException("MediaStore insert failed");
                try (InputStream is = new FileInputStream(tmp);
                     OutputStream os = resolver.openOutputStream(uri)) {
                    if (os == null) throw new IOException("Cannot write text file");
                    byte[] buf = new byte[16384];
                    int len;
                    while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                }
                return "Downloads/DetorAPKTool/" + subFolder + "/" + cleanName;
            } else {
                File dir = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "DetorAPKTool/" + subFolder);
                if (!dir.exists()) dir.mkdirs();
                File dest = new File(dir, cleanName);
                try (InputStream is = new FileInputStream(tmp);
                     OutputStream os = new FileOutputStream(dest)) {
                    byte[] buf = new byte[16384];
                    int len;
                    while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                }
                return dest.getAbsolutePath();
            }
        } finally {
            tmp.delete();
        }
    }

}
