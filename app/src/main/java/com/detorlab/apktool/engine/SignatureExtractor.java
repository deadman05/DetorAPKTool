package com.detorlab.apktool.engine;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.util.Base64;

import java.io.File;
import java.io.InputStream;
import java.security.cert.Certificate;
import java.util.Enumeration;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Extracts original X.509 signing certificate bytes from an APK prior to patching
 * so SigKillHook can spoof the exact original signature at runtime.
 */
public class SignatureExtractor {

    @SuppressWarnings("deprecation")
    public static String extractBase64Cert(Context context, File apkFile) {
        // Method 1: Android PackageManager (supports APK Signature Scheme v1, v2, v3)
        try {
            PackageManager pm = context.getPackageManager();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageInfo info = pm.getPackageArchiveInfo(
                        apkFile.getAbsolutePath(), PackageManager.GET_SIGNING_CERTIFICATES);
                if (info != null && info.signingInfo != null) {
                    Signature[] sigs = info.signingInfo.hasMultipleSigners()
                            ? info.signingInfo.getApkContentsSigners()
                            : info.signingInfo.getSigningCertificateHistory();
                    if (sigs != null && sigs.length > 0) {
                        return Base64.encodeToString(sigs[0].toByteArray(), Base64.NO_WRAP);
                    }
                }
            }
            PackageInfo legacy = pm.getPackageArchiveInfo(
                    apkFile.getAbsolutePath(), PackageManager.GET_SIGNATURES);
            if (legacy != null && legacy.signatures != null && legacy.signatures.length > 0) {
                return Base64.encodeToString(legacy.signatures[0].toByteArray(), Base64.NO_WRAP);
            }
        } catch (Throwable ignored) {}

        // Method 2: JarFile fallback (v1 META-INF certs)
        try (JarFile jar = new JarFile(apkFile, true)) {
            Enumeration<JarEntry> entries = jar.entries();
            byte[] buf = new byte[8192];
            while (entries.hasMoreElements()) {
                JarEntry je = entries.nextElement();
                if (je.isDirectory() || je.getName().startsWith("META-INF/")) continue;
                try (InputStream is = jar.getInputStream(je)) {
                    while (is.read(buf) > 0) {
                        // Exhaust entry to populate certificates
                    }
                }
                Certificate[] certs = je.getCertificates();
                if (certs != null && certs.length > 0) {
                    return Base64.encodeToString(certs[0].getEncoded(), Base64.NO_WRAP);
                }
            }
        } catch (Throwable ignored) {}

        return null;
    }
}
