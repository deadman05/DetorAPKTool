package com.detorlab.apktool.engine;

import android.content.Context;

import com.android.apksig.ApkSigner;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Enumeration;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

public class ApkRepackerSigner {

    public interface LogCallback {
        void onLog(String line);
    }

    public static File patchAndSignApk(
            Context context,
            File inputApk,
            DexAdPatcher.PatchOptions options,
            LogCallback log
    ) throws Exception {
        File workDir = new File(context.getCacheDir(), "patch_work_" + System.currentTimeMillis());
        if (!workDir.exists()) workDir.mkdirs();

        File alignedApk = new File(workDir, "aligned.apk");
        File signedApk = new File(context.getCacheDir(),
                stripExtension(inputApk.getName()) + "_detor_patched.apk");

        int totalStubbedAds = 0;
        int totalStubbedTg = 0;
        int totalNeutralizedStrings = 0;

        log.onLog("[1/4] Opening APK: " + inputApk.getName());

        try (ZipFile zipFile = new ZipFile(inputApk);
             CountingOutputStream cos = new CountingOutputStream(new BufferedOutputStream(new FileOutputStream(alignedApk)));
             ZipOutputStream zos = new ZipOutputStream(cos)) {

            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();

                if (name.startsWith("META-INF/")) {
                    String upper = name.toUpperCase();
                    if (upper.endsWith(".SF") || upper.endsWith(".RSA")
                            || upper.endsWith(".DSA") || upper.endsWith(".EC")
                            || upper.equals("META-INF/MANIFEST.MF")) {
                        continue;
                    }
                }

                if (entry.isDirectory()) {
                    continue;
                }

                byte[] entryData;
                if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                    log.onLog("[2/4] Scanning & Patching " + name + "...");
                    File rawDex = new File(workDir, name);
                    File patchedDex = new File(workDir, "p_" + name);
                    copyStreamToFile(zipFile.getInputStream(entry), rawDex);

                    DexAdPatcher.DexStats st = DexAdPatcher.patchDexFile(rawDex, patchedDex, options);
                    totalStubbedAds += st.stubbedAdMethods;
                    totalStubbedTg += st.stubbedTelegramPopups;
                    totalNeutralizedStrings += st.neutralizedStrings;

                    if (st.modified && patchedDex.exists()) {
                        log.onLog("      -> Patched " + name + ": " + st.stubbedAdMethods
                                + " ad stubs, " + st.stubbedTelegramPopups
                                + " TG popups, " + st.neutralizedStrings + " strings");
                        entryData = readFileBytes(patchedDex);
                    } else {
                        log.onLog("      -> Clean (0 ad hooks) in " + name);
                        entryData = readFileBytes(rawDex);
                    }
                    rawDex.delete();
                    patchedDex.delete();
                } else {
                    entryData = readStreamBytes(zipFile.getInputStream(entry));
                }

                boolean mustStore = name.equals("resources.arsc")
                        || (name.startsWith("lib/") && name.endsWith(".so"))
                        || entry.getMethod() == ZipEntry.STORED;

                int alignment = 0;
                if (options.alignAndSign && mustStore) {
                    alignment = (name.startsWith("lib/") && name.endsWith(".so")) ? 4096 : 4;
                }

                writeAlignedEntry(zos, cos, name, entryData, mustStore, alignment);
                entryData = null;
            }
        }

        log.onLog("[3/4] Repack & Alignment complete.");
        log.onLog("      Summary -> Ad methods stubbed: " + totalStubbedAds
                + " | Telegram popups removed: " + totalStubbedTg
                + " | URLs neutralized: " + totalNeutralizedStrings);

        if (options.alignAndSign) {
            log.onLog("[4/4] Signing APK (v1 + v2 + v3) with DetorLab Keystore...");
            signApkWithAssetKeystore(context, alignedApk, signedApk);
            log.onLog("[DONE] Signed APK ready: " + signedApk.getName());
        } else {
            copyFile(alignedApk, signedApk);
            log.onLog("[DONE] Unsigned APK ready: " + signedApk.getName());
        }

        deleteDir(workDir);
        return signedApk;
    }

    public static File quickResignOnly(Context context, File inputApk) throws Exception {
        DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
        opts.stubAdSdks = false;
        opts.neutralizeAdUrls = false;
        opts.removeTelegramPopups = false;
        opts.alignAndSign = true;
        return patchAndSignApk(context, inputApk, opts, line -> {});
    }

    private static void writeAlignedEntry(
            ZipOutputStream zos,
            CountingOutputStream cos,
            String name,
            byte[] data,
            boolean stored,
            int alignment
    ) throws IOException {
        ZipEntry newEntry = new ZipEntry(name);
        if (stored) {
            newEntry.setMethod(ZipEntry.STORED);
            newEntry.setSize(data.length);
            newEntry.setCompressedSize(data.length);
            CRC32 crc = new CRC32();
            crc.update(data);
            newEntry.setCrc(crc.getValue());

            if (alignment > 0) {
                zos.flush();
                int nameLen = name.getBytes(StandardCharsets.UTF_8).length;
                long dataStart = cos.getCount() + 30 + nameLen;
                int remainder = (int) (dataStart % alignment);
                if (remainder != 0) {
                    int pad = alignment - remainder;
                    newEntry.setExtra(new byte[pad]);
                }
            }
        } else {
            newEntry.setMethod(ZipEntry.DEFLATED);
        }

        zos.putNextEntry(newEntry);
        zos.write(data);
        zos.closeEntry();
    }

    public static void signApkWithAssetKeystore(Context context, File inputApk, File outputApk) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream is = context.getAssets().open("detor_signer.p12")) {
            ks.load(is, "detorlab".toCharArray());
        }
        String alias = ks.aliases().nextElement();
        PrivateKey privateKey = (PrivateKey) ks.getKey(alias, "detorlab".toCharArray());
        X509Certificate cert = (X509Certificate) ks.getCertificate(alias);

        ApkSigner.SignerConfig signerConfig = new ApkSigner.SignerConfig.Builder(
                "detor", privateKey, Collections.singletonList(cert)).build();

        ApkSigner signer = new ApkSigner.Builder(Collections.singletonList(signerConfig))
                .setInputApk(inputApk)
                .setOutputApk(outputApk)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setMinSdkVersion(21)
                .build();
        signer.sign();
    }

    private static String stripExtension(String name) {
        int idx = name.lastIndexOf('.');
        return idx > 0 ? name.substring(0, idx) : name;
    }

    private static void copyStreamToFile(InputStream is, File out) throws IOException {
        try (InputStream in = is; OutputStream os = new FileOutputStream(out)) {
            byte[] buf = new byte[16384];
            int len;
            while ((len = in.read(buf)) > 0) os.write(buf, 0, len);
        }
    }

    private static void copyFile(File src, File dst) throws IOException {
        copyStreamToFile(new FileInputStream(src), dst);
    }

    private static byte[] readFileBytes(File f) throws IOException {
        try (InputStream is = new FileInputStream(f)) {
            return readStreamBytes(is);
        }
    }

    private static byte[] readStreamBytes(InputStream is) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int len;
        while ((len = is.read(buf)) > 0) bos.write(buf, 0, len);
        return bos.toByteArray();
    }

    private static void deleteDir(File dir) {
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) {
                if (f.isDirectory()) deleteDir(f);
                else f.delete();
            }
        }
        dir.delete();
    }

    private static class CountingOutputStream extends OutputStream {
        private final OutputStream out;
        private long count = 0;

        CountingOutputStream(OutputStream out) {
            this.out = out;
        }

        long getCount() {
            return count;
        }

        @Override
        public void write(int b) throws IOException {
            out.write(b);
            count++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
            count += len;
        }

        @Override
        public void flush() throws IOException {
            out.flush();
        }

        @Override
        public void close() throws IOException {
            out.close();
        }
    }
}
