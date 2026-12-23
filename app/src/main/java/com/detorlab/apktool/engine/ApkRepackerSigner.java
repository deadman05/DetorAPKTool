package com.detorlab.apktool.engine;

import android.content.Context;

import com.android.apksig.ApkSigner;
import com.detorlab.apktool.util.FileHelper;

import java.io.BufferedOutputStream;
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
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * v1.2 Streaming OOM-Safe Repacker & Signer:
 *  - Streams large native .so & Unity asset files with 64KB buffer (zero OOM on big games)
 *  - Full Split APK Bundle (.apks/.xapk/.apkm & installed splitSourceDirs) patching
 *  - Aligns & signs every split APK with identical DetorLab key so Android installs cleanly
 */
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
        File signedApk = new File(context.getCacheDir(),
                stripExtension(inputApk.getName()) + "_detor_patched.apk");
        patchSingleApkToDest(context, inputApk, signedApk, options, log, true);
        return signedApk;
    }

    public static File patchAndSignSplitBundle(
            Context context,
            File baseOrArchiveFile,
            List<File> extraSplitFiles,
            String cleanDisplayName,
            DexAdPatcher.PatchOptions options,
            LogCallback log
    ) throws Exception {
        File workDir = new File(context.getCacheDir(), "split_work_" + System.currentTimeMillis());
        if (!workDir.exists()) workDir.mkdirs();

        String safeBaseName = sanitizeName(cleanDisplayName != null ? cleanDisplayName : stripExtension(baseOrArchiveFile.getName()));
        File outputApks = new File(context.getCacheDir(), safeBaseName + "_detor_patched.apks");

        try {
            List<File> inputApks = new ArrayList<>();

            if (extraSplitFiles != null && !extraSplitFiles.isEmpty()) {
                inputApks.add(baseOrArchiveFile);
                inputApks.addAll(extraSplitFiles);
                log.onLog("[SplitMode] Installed Split App detected: " + inputApks.size() + " APKs (1 base + " + extraSplitFiles.size() + " splits)");
            } else if (FileHelper.isBundleExtension(baseOrArchiveFile.getName())) {
                log.onLog("[SplitMode] Extracting bundle: " + baseOrArchiveFile.getName());
                File extDir = new File(workDir, "extracted");
                extDir.mkdirs();
                try (ZipFile zf = new ZipFile(baseOrArchiveFile)) {
                    Enumeration<? extends ZipEntry> en = zf.entries();
                    int idx = 0;
                    while (en.hasMoreElements()) {
                        ZipEntry e = en.nextElement();
                        String n = e.getName();
                        if (e.isDirectory() || n.startsWith("__MACOSX/") || !n.toLowerCase(Locale.US).endsWith(".apk")) {
                            continue;
                        }
                        idx++;
                        String leaf = n.contains("/") ? n.substring(n.lastIndexOf('/') + 1) : n;
                        File dst = new File(extDir, leaf);
                        if (dst.exists()) dst = new File(extDir, idx + "_" + leaf);
                        copyStreamToFile(zf.getInputStream(e), dst);
                        inputApks.add(dst);
                    }
                }
                if (inputApks.isEmpty()) {
                    throw new IllegalStateException("Bundle ke andar koi .apk file nahi mili!");
                }
                log.onLog("[SplitMode] Found " + inputApks.size() + " APKs inside bundle.");
            } else {
                // Single APK fallback
                return patchAndSignApk(context, baseOrArchiveFile, options, log);
            }

            File signedDir = new File(workDir, "signed");
            signedDir.mkdirs();
            List<File> signedApks = new ArrayList<>();

            for (int i = 0; i < inputApks.size(); i++) {
                File part = inputApks.get(i);
                String partName = part.getName();
                File signedPart = new File(signedDir, partName);
                boolean hasDex = apkContainsDex(part);

                log.onLog("");
                log.onLog("[Part " + (i + 1) + "/" + inputApks.size() + "] " + partName
                        + " (" + FileHelper.formatSize(part.length()) + ")"
                        + (hasDex ? " -> DEX Patch + Sign" : " -> Align + Re-Sign Split"));

                if (hasDex) {
                    patchSingleApkToDest(context, part, signedPart, options, log, false);
                } else {
                    DexAdPatcher.PatchOptions resignOpts = new DexAdPatcher.PatchOptions();
                    resignOpts.stubAdSdks = false;
                    resignOpts.neutralizeAdUrls = false;
                    resignOpts.removeTelegramPopups = false;
                    resignOpts.alignAndSign = options.alignAndSign;
                    patchSingleApkToDest(context, part, signedPart, resignOpts, log, false);
                }
                signedApks.add(signedPart);
            }

            log.onLog("");
            log.onLog("[Bundle] Packing " + signedApks.size() + " signed APKs into " + outputApks.getName() + "...");
            packApksBundle(signedApks, outputApks);
            log.onLog("[DONE] Patched Split Bundle ready: " + outputApks.getName()
                    + " (" + FileHelper.formatSize(outputApks.length()) + ")");
            return outputApks;
        } finally {
            deleteDir(workDir);
        }
    }

    public static void packApksBundle(List<File> apkFiles, File outputApks) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(new BufferedOutputStream(new FileOutputStream(outputApks)))) {
            for (File apk : apkFiles) {
                ZipEntry entry = new ZipEntry(apk.getName());
                entry.setMethod(ZipEntry.STORED);
                entry.setSize(apk.length());
                entry.setCompressedSize(apk.length());
                entry.setCrc(computeFileCrc32(apk));
                zos.putNextEntry(entry);
                try (InputStream is = new FileInputStream(apk)) {
                    copyStream(is, zos);
                }
                zos.closeEntry();
            }
        }
    }

    public static File quickResignOnly(Context context, File inputApk) throws Exception {
        DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
        opts.stubAdSdks = false;
        opts.neutralizeAdUrls = false;
        opts.removeTelegramPopups = false;
        opts.alignAndSign = true;
        return patchAndSignApk(context, inputApk, opts, line -> {});
    }

    private static void patchSingleApkToDest(
            Context context,
            File inputApk,
            File outputSignedApk,
            DexAdPatcher.PatchOptions options,
            LogCallback log,
            boolean verboseHeader
    ) throws Exception {
        File workDir = new File(context.getCacheDir(), "apk_work_" + System.nanoTime());
        if (!workDir.exists()) workDir.mkdirs();
        File alignedApk = new File(workDir, "aligned.apk");

        int totalStubbedAds = 0;
        int totalStubbedTg = 0;
        int totalNeutralizedStrings = 0;

        if (verboseHeader) {
            log.onLog("[1/4] Opening APK: " + inputApk.getName());
        }

        try {
            try (ZipFile zipFile = new ZipFile(inputApk);
                 CountingOutputStream cos = new CountingOutputStream(new BufferedOutputStream(new FileOutputStream(alignedApk)));
                 ZipOutputStream zos = new ZipOutputStream(cos)) {

                Enumeration<? extends ZipEntry> entries = zipFile.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    String name = entry.getName();

                    if (name.startsWith("META-INF/")) {
                        String upper = name.toUpperCase(Locale.US);
                        if (upper.endsWith(".SF") || upper.endsWith(".RSA")
                                || upper.endsWith(".DSA") || upper.endsWith(".EC")
                                || upper.equals("META-INF/MANIFEST.MF")) {
                            continue;
                        }
                    }

                    if (entry.isDirectory()) {
                        continue;
                    }

                    boolean mustStore = name.equals("resources.arsc")
                            || (name.startsWith("lib/") && name.endsWith(".so"))
                            || entry.getMethod() == ZipEntry.STORED;

                    int alignment = 0;
                    if (options.alignAndSign && mustStore) {
                        alignment = (name.startsWith("lib/") && name.endsWith(".so")) ? 4096 : 4;
                    }

                    boolean shouldPatchDex = (options.stubAdSdks || options.neutralizeAdUrls || options.removeTelegramPopups)
                            && name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/");

                    if (shouldPatchDex) {
                        log.onLog("   -> Patching " + name + "...");
                        File rawDex = new File(workDir, name);
                        File patchedDex = new File(workDir, "p_" + name);
                        copyStreamToFile(zipFile.getInputStream(entry), rawDex);

                        DexAdPatcher.DexStats st = DexAdPatcher.patchDexFile(rawDex, patchedDex, options);
                        totalStubbedAds += st.stubbedAdMethods;
                        totalStubbedTg += st.stubbedTelegramPopups;
                        totalNeutralizedStrings += st.neutralizedStrings;

                        File finalDex;
                        if (st.modified && patchedDex.exists()) {
                            log.onLog("      Patched " + name + ": " + st.stubbedAdMethods
                                    + " ad stubs, " + st.stubbedTelegramPopups
                                    + " TG popups, " + st.neutralizedStrings + " strings");
                            finalDex = patchedDex;
                        } else {
                            log.onLog("      Clean (0 ad hooks) in " + name);
                            finalDex = rawDex;
                        }

                        writeAlignedFileEntry(zos, cos, name, finalDex, mustStore, alignment);
                        rawDex.delete();
                        patchedDex.delete();
                    } else {
                        // Stream directly without loading huge .so or Unity assets into RAM!
                        writeAlignedZipStreamEntry(zos, cos, zipFile, entry, mustStore, alignment);
                    }
                }
            }

            if (totalStubbedAds > 0 || totalStubbedTg > 0 || totalNeutralizedStrings > 0 || verboseHeader) {
                log.onLog("   Summary -> Ad stubs: " + totalStubbedAds
                        + " | TG popups: " + totalStubbedTg
                        + " | URLs neutralized: " + totalNeutralizedStrings);
            }

            if (options.alignAndSign) {
                log.onLog("   Signing (v1 + v2 + v3)...");
                signApkWithAssetKeystore(context, alignedApk, outputSignedApk);
            } else {
                copyFile(alignedApk, outputSignedApk);
            }

            if (verboseHeader) {
                log.onLog("[DONE] Signed APK ready: " + outputSignedApk.getName());
            }
        } finally {
            deleteDir(workDir);
        }
    }

    private static boolean apkContainsDex(File apkFile) {
        try (ZipFile zf = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                String n = en.nextElement().getName();
                if (n.startsWith("classes") && n.endsWith(".dex") && !n.contains("/")) {
                    return true;
                }
            }
        } catch (Exception ignored) {}
        return false;
    }

    private static void writeAlignedFileEntry(
            ZipOutputStream zos,
            CountingOutputStream cos,
            String name,
            File file,
            boolean stored,
            int alignment
    ) throws IOException {
        ZipEntry newEntry = new ZipEntry(name);
        if (stored) {
            long size = file.length();
            newEntry.setMethod(ZipEntry.STORED);
            newEntry.setSize(size);
            newEntry.setCompressedSize(size);
            newEntry.setCrc(computeFileCrc32(file));
            applyAlignmentPadding(zos, cos, newEntry, name, alignment);
        } else {
            newEntry.setMethod(ZipEntry.DEFLATED);
        }

        zos.putNextEntry(newEntry);
        try (InputStream is = new FileInputStream(file)) {
            copyStream(is, zos);
        }
        zos.closeEntry();
    }

    private static void writeAlignedZipStreamEntry(
            ZipOutputStream zos,
            CountingOutputStream cos,
            ZipFile zipFile,
            ZipEntry srcEntry,
            boolean stored,
            int alignment
    ) throws IOException {
        String name = srcEntry.getName();
        ZipEntry newEntry = new ZipEntry(name);
        if (stored) {
            long size = srcEntry.getSize();
            long crc = srcEntry.getCrc();
            if (size < 0 || crc < 0) {
                // Rare fallback: compute size & CRC via stream pass
                CRC32 calc = new CRC32();
                long total = 0;
                try (InputStream is = zipFile.getInputStream(srcEntry)) {
                    byte[] buf = new byte[65536];
                    int len;
                    while ((len = is.read(buf)) > 0) {
                        calc.update(buf, 0, len);
                        total += len;
                    }
                }
                size = total;
                crc = calc.getValue();
            }
            newEntry.setMethod(ZipEntry.STORED);
            newEntry.setSize(size);
            newEntry.setCompressedSize(size);
            newEntry.setCrc(crc);
            applyAlignmentPadding(zos, cos, newEntry, name, alignment);
        } else {
            newEntry.setMethod(ZipEntry.DEFLATED);
        }

        zos.putNextEntry(newEntry);
        try (InputStream is = zipFile.getInputStream(srcEntry)) {
            copyStream(is, zos);
        }
        zos.closeEntry();
    }

    private static void applyAlignmentPadding(
            ZipOutputStream zos,
            CountingOutputStream cos,
            ZipEntry entry,
            String name,
            int alignment
    ) throws IOException {
        if (alignment > 0) {
            zos.flush();
            int nameLen = name.getBytes(StandardCharsets.UTF_8).length;
            long dataStart = cos.getCount() + 30 + nameLen;
            int remainder = (int) (dataStart % alignment);
            if (remainder != 0) {
                int pad = alignment - remainder;
                entry.setExtra(new byte[pad]);
            }
        }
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

    private static long computeFileCrc32(File file) throws IOException {
        CRC32 crc = new CRC32();
        try (InputStream is = new FileInputStream(file)) {
            byte[] buf = new byte[65536];
            int len;
            while ((len = is.read(buf)) > 0) {
                crc.update(buf, 0, len);
            }
        }
        return crc.getValue();
    }

    private static String stripExtension(String name) {
        int idx = name.lastIndexOf('.');
        return idx > 0 ? name.substring(0, idx) : name;
    }

    private static String sanitizeName(String s) {
        String clean = s.replaceAll("[^a-zA-Z0-9._-]", "_");
        return clean.isEmpty() ? "app" : clean;
    }

    private static void copyStream(InputStream is, OutputStream os) throws IOException {
        byte[] buf = new byte[65536];
        int len;
        while ((len = is.read(buf)) > 0) {
            os.write(buf, 0, len);
        }
    }

    private static void copyStreamToFile(InputStream is, File out) throws IOException {
        try (InputStream in = is; OutputStream os = new FileOutputStream(out)) {
            copyStream(in, os);
        }
    }

    private static void copyFile(File src, File dst) throws IOException {
        copyStreamToFile(new FileInputStream(src), dst);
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
