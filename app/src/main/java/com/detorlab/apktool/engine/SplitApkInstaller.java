package com.detorlab.apktool.engine;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Native Android PackageInstaller Session installer for .APKS, .XAPK, .APKM and .APK files.
 * Streams every split APK directly into a single atomic install session (zero root needed).
 */
public class SplitApkInstaller {

    public interface LogCallback {
        void onLog(String line);
    }

    public static boolean ensureInstallPermission(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            if (!context.getPackageManager().canRequestPackageInstalls()) {
                Intent settingsIntent = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES);
                settingsIntent.setData(Uri.parse("package:" + context.getPackageName()));
                settingsIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(settingsIntent);
                return false;
            }
        }
        return true;
    }

    public static void installFile(Context context, File file, LogCallback log) throws Exception {
        String lower = file.getName().toLowerCase(Locale.US);
        boolean isBundle = lower.endsWith(".apks") || lower.endsWith(".xapk")
                || lower.endsWith(".apkm") || lower.endsWith(".zip");

        PackageInstaller installer = context.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL);

        int sessionId = installer.createSession(params);
        PackageInstaller.Session session = null;

        try {
            session = installer.openSession(sessionId);

            if (isBundle) {
                log.onLog("[Installer] Opening Split Bundle: " + file.getName());
                int count = 0;
                try (ZipFile zipFile = new ZipFile(file)) {
                    List<ZipEntry> apkEntries = new ArrayList<>();
                    Enumeration<? extends ZipEntry> en = zipFile.entries();
                    while (en.hasMoreElements()) {
                        ZipEntry entry = en.nextElement();
                        String name = entry.getName();
                        if (!entry.isDirectory()
                                && !name.startsWith("__MACOSX/")
                                && name.toLowerCase(Locale.US).endsWith(".apk")) {
                            apkEntries.add(entry);
                        }
                    }

                    if (apkEntries.isEmpty()) {
                        throw new IllegalStateException("Is archive ke andar koi .apk file nahi mili!");
                    }

                    log.onLog("[Installer] Streaming " + apkEntries.size() + " split APK(s) into Android session...");
                    for (ZipEntry entry : apkEntries) {
                        count++;
                        String splitName = sanitizeSplitName(entry.getName(), count);
                        long size = entry.getSize() > 0 ? entry.getSize() : -1L;
                        log.onLog("   -> Adding split [" + count + "/" + apkEntries.size() + "]: " + splitName);

                        try (InputStream is = zipFile.getInputStream(entry);
                             OutputStream os = session.openWrite(splitName, 0, size)) {
                            copyStream(is, os);
                            session.fsync(os);
                        }
                    }
                }
            } else {
                log.onLog("[Installer] Streaming single APK: " + file.getName());
                try (InputStream is = new FileInputStream(file);
                     OutputStream os = session.openWrite("base.apk", 0, file.length())) {
                    copyStream(is, os);
                    session.fsync(os);
                }
            }

            // Explicit Intent required on Android 14+ with FLAG_MUTABLE
            Intent callbackIntent = new Intent(context, InstallResultReceiver.class);
            callbackIntent.setAction(InstallResultReceiver.ACTION_INSTALL_COMPLETE);

            int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                piFlags |= PendingIntent.FLAG_MUTABLE;
            }
            PendingIntent pendingIntent = PendingIntent.getBroadcast(
                    context, sessionId, callbackIntent, piFlags);

            log.onLog("[Installer] Committing install session...");
            session.commit(pendingIntent.getIntentSender());
        } catch (Exception e) {
            if (session != null) {
                try { session.abandon(); } catch (Exception ignored) {}
            }
            throw e;
        } finally {
            if (session != null) {
                try { session.close(); } catch (Exception ignored) {}
            }
        }
    }

    private static String sanitizeSplitName(String rawPath, int index) {
        String name = rawPath;
        int slash = name.lastIndexOf('/');
        if (slash >= 0) name = name.substring(slash + 1);
        name = name.replaceAll("[^a-zA-Z0-9._-]", "_");
        if (name.isEmpty()) name = "split_" + index + ".apk";
        return index + "_" + name;
    }

    private static void copyStream(InputStream is, OutputStream os) throws Exception {
        byte[] buf = new byte[65536];
        int len;
        while ((len = is.read(buf)) > 0) {
            os.write(buf, 0, len);
        }
    }
}
