package com.detorlab.apktool.util;

import android.content.Context;
import android.content.SharedPreferences;

import com.android.apksig.ApkSigner;
import com.detorlab.apktool.MainActivity;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Collections;

/**
 * Manages built-in DetorLab PKCS12 signing key and optional user-imported custom keystores (.p12 / .jks / .bks).
 */
public class KeystoreManager {

    private static final String KEY_USE_CUSTOM = "ks_use_custom";
    private static final String KEY_ALIAS = "ks_alias";
    private static final String KEY_STORE_PASS = "ks_store_pass";
    private static final String KEY_KEY_PASS = "ks_key_pass";
    private static final String KEY_TYPE = "ks_type";
    private static final String KEY_NAME = "ks_display_name";
    private static final String CUSTOM_KS_FILE = "custom_signer.ks";

    public static boolean isUsingCustomKeystore(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
        return prefs.getBoolean(KEY_USE_CUSTOM, false) && getCustomKeystoreFile(context).exists();
    }

    public static String getActiveKeystoreLabel(Context context) {
        if (isUsingCustomKeystore(context)) {
            SharedPreferences prefs = context.getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
            return "Custom Keystore (" + prefs.getString(KEY_NAME, "custom.p12") + " | alias: "
                    + prefs.getString(KEY_ALIAS, "?") + ")";
        }
        return "Built-in DetorLab Key (detor_signer.p12)";
    }

    public static File getCustomKeystoreFile(Context context) {
        return new File(context.getFilesDir(), CUSTOM_KS_FILE);
    }

    public static void importCustomKeystore(
            Context context,
            File sourceFile,
            String displayName,
            String storePass,
            String alias,
            String keyPass
    ) throws Exception {
        String detectedType = detectAndVerifyKeystore(sourceFile, storePass, alias, keyPass);
        File dst = getCustomKeystoreFile(context);
        try (InputStream is = new FileInputStream(sourceFile);
             OutputStream os = new FileOutputStream(dst)) {
            byte[] buf = new byte[16384];
            int len;
            while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
        }

        SharedPreferences prefs = context.getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit()
                .putBoolean(KEY_USE_CUSTOM, true)
                .putString(KEY_NAME, displayName)
                .putString(KEY_TYPE, detectedType)
                .putString(KEY_STORE_PASS, storePass)
                .putString(KEY_ALIAS, alias)
                .putString(KEY_KEY_PASS, keyPass)
                .apply();
    }

    public static void resetToDefault(Context context) {
        File dst = getCustomKeystoreFile(context);
        if (dst.exists()) dst.delete();
        SharedPreferences prefs = context.getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().putBoolean(KEY_USE_CUSTOM, false).apply();
    }

    private static String detectAndVerifyKeystore(File file, String storePass, String alias, String keyPass) throws Exception {
        String[] types = {"PKCS12", "BKS", "JKS"};
        Exception lastError = null;
        for (String type : types) {
            try {
                KeyStore ks = KeyStore.getInstance(type);
                try (InputStream is = new FileInputStream(file)) {
                    ks.load(is, storePass.toCharArray());
                }
                String useAlias = (alias != null && !alias.isEmpty()) ? alias : ks.aliases().nextElement();
                PrivateKey pk = (PrivateKey) ks.getKey(useAlias, keyPass.toCharArray());
                X509Certificate cert = (X509Certificate) ks.getCertificate(useAlias);
                if (pk != null && cert != null) {
                    return type;
                }
            } catch (Exception e) {
                lastError = e;
            }
        }
        throw new Exception("Keystore verify failed (wrong password/alias or unsupported format): "
                + (lastError != null ? lastError.getMessage() : "unknown"));
    }

    public static ApkSigner.SignerConfig loadActiveSignerConfig(Context context) throws Exception {
        if (isUsingCustomKeystore(context)) {
            SharedPreferences prefs = context.getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
            String type = prefs.getString(KEY_TYPE, "PKCS12");
            String storePass = prefs.getString(KEY_STORE_PASS, "");
            String alias = prefs.getString(KEY_ALIAS, "");
            String keyPass = prefs.getString(KEY_KEY_PASS, storePass);

            KeyStore ks = KeyStore.getInstance(type);
            try (InputStream is = new FileInputStream(getCustomKeystoreFile(context))) {
                ks.load(is, storePass.toCharArray());
            }
            String useAlias = !alias.isEmpty() ? alias : ks.aliases().nextElement();
            PrivateKey pk = (PrivateKey) ks.getKey(useAlias, keyPass.toCharArray());
            X509Certificate cert = (X509Certificate) ks.getCertificate(useAlias);
            if (pk == null || cert == null) {
                throw new IllegalStateException("Custom keystore key/cert null");
            }
            return new ApkSigner.SignerConfig.Builder(useAlias, pk, Collections.singletonList(cert)).build();
        }

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream is = context.getAssets().open("detor_signer.p12")) {
            ks.load(is, "detorlab".toCharArray());
        }
        String alias = ks.aliases().nextElement();
        PrivateKey privateKey = (PrivateKey) ks.getKey(alias, "detorlab".toCharArray());
        X509Certificate cert = (X509Certificate) ks.getCertificate(alias);
        return new ApkSigner.SignerConfig.Builder("detor", privateKey, Collections.singletonList(cert)).build();
    }
}
