package com.detorlab.apktool.engine;

import android.content.Context;

import com.android.apksig.ApkSigner;
import com.detorlab.apktool.util.FileHelper;
import com.detorlab.apktool.util.KeystoreManager;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * v2.1 Universal Anti-Split Merger, Ad Patcher & MT-Style Signature Killer Engine:
 *  - Extracts original APK X.509 cert before patching
 *  - Injects customized SigKillApp PMS Hook DEX + hooks <application android:name> in binary Manifest
 *  - Merges split APKs + resources.arsc into ONE standalone universal .APK
 *  - Patches 40+ Ad SDKs, Manifest Ad components, Telegram popups, and FLAG_SECURE
 */
public class ApkRepackerSigner {

    public interface LogCallback {
        void onLog(String line);
    }

    public static File mergeAndPatchToUniversalApk(
            Context context,
            File baseOrArchiveFile,
            List<File> extraSplitFiles,
            String cleanDisplayName,
            DexAdPatcher.PatchOptions options,
            String outputSuffix,
            LogCallback log
    ) throws Exception {
        File workDir = new File(context.getCacheDir(), "universal_work_" + System.currentTimeMillis());
        if (!workDir.exists()) workDir.mkdirs();

        String safeBase = sanitizeName(cleanDisplayName != null ? cleanDisplayName : stripExtension(baseOrArchiveFile.getName()));
        File alignedApk = new File(workDir, "universal_aligned.apk");
        File outputApk = new File(context.getCacheDir(), safeBase + outputSuffix + ".apk");

        try {
            // 1. Resolve base APK and split APKs
            File baseApk;
            List<File> splitApks = new ArrayList<>();

            if (extraSplitFiles != null && !extraSplitFiles.isEmpty()) {
                baseApk = baseOrArchiveFile;
                splitApks.addAll(extraSplitFiles);
                log.onLog("[Anti-Split] Loaded installed Split App: 1 base + " + splitApks.size() + " split(s)");
            } else if (FileHelper.isBundleExtension(baseOrArchiveFile.getName())) {
                log.onLog("[Anti-Split] Unpacking bundle: " + baseOrArchiveFile.getName());
                File extDir = new File(workDir, "bundle_parts");
                extDir.mkdirs();
                List<File> extracted = extractApksFromArchive(baseOrArchiveFile, extDir);
                if (extracted.isEmpty()) {
                    throw new IllegalStateException("Archive ke andar koi .apk file nahi mili!");
                }
                baseApk = selectBaseApk(extracted);
                for (File f : extracted) {
                    if (!f.equals(baseApk)) splitApks.add(f);
                }
                log.onLog("[Anti-Split] Base: " + baseApk.getName() + " + " + splitApks.size() + " split(s)");
            } else {
                baseApk = baseOrArchiveFile;
                log.onLog("[Single APK] Opening: " + baseApk.getName());
            }

            // 1b. Extract original signing certificate if Signature Killer is enabled
            String origSigBase64 = null;
            if (options.killSignature) {
                origSigBase64 = SignatureExtractor.extractBase64Cert(context, baseApk);
                if (origSigBase64 != null && !origSigBase64.isEmpty()) {
                    log.onLog("[SigKill] Extracted original X.509 signature (" + origSigBase64.length() + " Base64 chars)");
                } else {
                    log.onLog("[SigKill] Warning: original certificate not found — skipping PMS hook");
                }
            }

            // Check Pairip warning
            if (apkHasPairip(baseApk, splitApks)) {
                log.onLog("[Note] Google Play Integrity (Pairip) detected in this APK. Java PMS + Play Store installer spoof apply hoga; agar phir bhi 'Get from Play' aaye toh native libpairipcore.so check active hai.");
            }

            // 2. Patch binary AndroidManifest.xml (Anti-Split + Ad cleanup + SigKillApp hook)
            byte[] baseManifestRaw = readZipEntryBytes(baseApk, "AndroidManifest.xml");
            byte[] finalManifest = baseManifestRaw;
            String targetPkgName = "";
            String origAppClass = null;
            boolean sigKillManifestHooked = false;

            if (baseManifestRaw != null) {
                AxmlPatcher.Options axOpts = new AxmlPatcher.Options();
                axOpts.stripSplitFlags = !splitApks.isEmpty() || options.mergeUniversalApk;
                axOpts.disableAdComponents = options.disableManifestAds;
                axOpts.forceAllowBackup = options.forceAllowBackup;
                axOpts.forceDebuggable = options.forceDebuggable;
                if (options.killSignature && origSigBase64 != null) {
                    axOpts.injectApplicationClass = SigKillInjector.PROXY_APP_CLASS;
                }

                AxmlPatcher.Result axRes = AxmlPatcher.patch(baseManifestRaw, axOpts);
                finalManifest = axRes.patchedBytes;
                targetPkgName = axRes.packageName;
                origAppClass = axRes.originalApplicationClass;
                sigKillManifestHooked = axRes.applicationHooked;

                if (axRes.modified) {
                    log.onLog("[Manifest] Patched binary AndroidManifest.xml -> splitFlags="
                            + axRes.splitFlagsRemoved + ", adComponents=" + axRes.adComponentsRemoved
                            + ", flags=" + axRes.manifestFlagsModified
                            + (sigKillManifestHooked ? ", Application -> SigKillApp" : ""));
                }
                if (sigKillManifestHooked) {
                    String origDesc = SigKillInjector.toDescriptorIfCustom(origAppClass);
                    options.unfinalClassDescriptor = origDesc;
                    log.onLog("[SigKill] Chaining proxy: SigKillApp -> "
                            + (origAppClass != null ? origAppClass : "android.app.Application"));
                }
            }

            // 3. Merge resources.arsc from base + density/language splits
            byte[] finalArsc = readZipEntryBytes(baseApk, "resources.arsc");
            if (finalArsc != null && !splitApks.isEmpty()) {
                List<byte[]> splitArscs = new ArrayList<>();
                for (File sp : splitApks) {
                    byte[] spArsc = readZipEntryBytes(sp, "resources.arsc");
                    if (spArsc != null && spArsc.length > 12) {
                        splitArscs.add(spArsc);
                    }
                }
                if (!splitArscs.isEmpty()) {
                    log.onLog("[Resources] Merging " + splitArscs.size() + " split resources.arsc table(s)...");
                    try {
                        ArscMerger.MergeStats mStats = new ArscMerger.MergeStats();
                        finalArsc = ArscMerger.merge(finalArsc, splitArscs, mStats);
                        log.onLog("[Resources] Merged " + mStats.splitTablesMerged + " tables ("
                                + mStats.typeChunksAdded + " configs, +" + mStats.stringsAppended + " strings)");
                    } catch (Exception e) {
                        log.onLog("[Resources] Warning: fallback to base resources.arsc (" + e.getMessage() + ")");
                    }
                }
            }

            // 4. Stream & merge all entries into ONE standalone aligned APK
            int totalStubbedAds = 0;
            int totalStubbedTg = 0;
            int totalNeutralizedStrings = 0;
            int totalFlagSecure = 0;
            int highestDexIndex = 0;

            Set<String> writtenEntries = new HashSet<>();

            try (CountingOutputStream cos = new CountingOutputStream(new BufferedOutputStream(new FileOutputStream(alignedApk)));
                 ZipOutputStream zos = new ZipOutputStream(cos)) {

                if (finalManifest != null) {
                    writeAlignedBytesEntry(zos, cos, "AndroidManifest.xml", finalManifest, false, 0);
                    writtenEntries.add("AndroidManifest.xml");
                }
                if (finalArsc != null) {
                    writeAlignedBytesEntry(zos, cos, "resources.arsc", finalArsc, true, options.alignAndSign ? 4 : 0);
                    writtenEntries.add("resources.arsc");
                }

                // Process Base APK
                log.onLog("[Base] Packing & patching " + baseApk.getName() + "...");
                try (ZipFile baseZip = new ZipFile(baseApk)) {
                    Enumeration<? extends ZipEntry> entries = baseZip.entries();
                    while (entries.hasMoreElements()) {
                        ZipEntry entry = entries.nextElement();
                        String name = entry.getName();
                        if (shouldSkipEntry(entry, name, writtenEntries)) continue;

                        if (isRootDex(name)) {
                            highestDexIndex = Math.max(highestDexIndex, parseDexIndex(name));
                            if (options.anyDexPatchEnabled()) {
                                log.onLog("   -> Patching " + name + "...");
                                File rawDex = new File(workDir, name);
                                File patchedDex = new File(workDir, "p_" + name);
                                copyStreamToFile(baseZip.getInputStream(entry), rawDex);

                                DexAdPatcher.DexStats st = DexAdPatcher.patchDexFile(rawDex, patchedDex, options);
                                totalStubbedAds += st.stubbedAdMethods;
                                totalStubbedTg += st.stubbedTelegramPopups;
                                totalNeutralizedStrings += st.neutralizedStrings;
                                totalFlagSecure += st.flagSecureBypassed;

                                File useDex = (st.modified && patchedDex.exists()) ? patchedDex : rawDex;
                                if (st.modified) {
                                    log.onLog("      Patched " + name + ": " + st.stubbedAdMethods
                                            + " ads, " + st.stubbedTelegramPopups + " TG, "
                                            + st.neutralizedStrings + " urls"
                                            + (st.flagSecureBypassed > 0 ? ", " + st.flagSecureBypassed + " FLAG_SECURE" : "")
                                            + (st.unfinaledAppClass ? ", un-finaled App" : ""));
                                }
                                writeAlignedFileEntry(zos, cos, name, useDex, false, 0);
                                rawDex.delete();
                                patchedDex.delete();
                            } else {
                                writeAlignedZipStreamEntry(zos, cos, baseZip, entry, name, false, 0);
                            }
                            writtenEntries.add(name);
                            continue;
                        }

                        boolean mustStore = isNativeLib(name) || entry.getMethod() == ZipEntry.STORED;
                        int alignment = (options.alignAndSign && mustStore) ? (isNativeLib(name) ? 4096 : 4) : 0;
                        writeAlignedZipStreamEntry(zos, cos, baseZip, entry, name, mustStore, alignment);
                        writtenEntries.add(name);
                    }
                }

                // Merge every Split APK's files
                for (int i = 0; i < splitApks.size(); i++) {
                    File sp = splitApks.get(i);
                    int mergedFiles = 0;
                    log.onLog("[Merge " + (i + 1) + "/" + splitApks.size() + "] Merging " + sp.getName() + "...");
                    try (ZipFile spZip = new ZipFile(sp)) {
                        Enumeration<? extends ZipEntry> entries = spZip.entries();
                        while (entries.hasMoreElements()) {
                            ZipEntry entry = entries.nextElement();
                            String origName = entry.getName();
                            if (entry.isDirectory() || isSignatureMetaInf(origName)
                                    || "AndroidManifest.xml".equals(origName) || "resources.arsc".equals(origName)) {
                                continue;
                            }

                            String targetName = origName;
                            if (isRootDex(origName)) {
                                highestDexIndex = Math.max(highestDexIndex, 1) + 1;
                                targetName = "classes" + highestDexIndex + ".dex";
                                if (options.anyDexPatchEnabled()) {
                                    File rawDex = new File(workDir, targetName);
                                    File patchedDex = new File(workDir, "p_" + targetName);
                                    copyStreamToFile(spZip.getInputStream(entry), rawDex);
                                    DexAdPatcher.DexStats st = DexAdPatcher.patchDexFile(rawDex, patchedDex, options);
                                    totalStubbedAds += st.stubbedAdMethods;
                                    totalStubbedTg += st.stubbedTelegramPopups;
                                    totalNeutralizedStrings += st.neutralizedStrings;
                                    totalFlagSecure += st.flagSecureBypassed;
                                    File useDex = (st.modified && patchedDex.exists()) ? patchedDex : rawDex;
                                    writeAlignedFileEntry(zos, cos, targetName, useDex, false, 0);
                                    rawDex.delete();
                                    patchedDex.delete();
                                } else {
                                    writeAlignedZipStreamEntry(zos, cos, spZip, entry, targetName, false, 0);
                                }
                                writtenEntries.add(targetName);
                                mergedFiles++;
                                continue;
                            }

                            if (writtenEntries.contains(targetName)) continue;

                            boolean mustStore = isNativeLib(targetName) || entry.getMethod() == ZipEntry.STORED;
                            int alignment = (options.alignAndSign && mustStore) ? (isNativeLib(targetName) ? 4096 : 4) : 0;
                            writeAlignedZipStreamEntry(zos, cos, spZip, entry, targetName, mustStore, alignment);
                            writtenEntries.add(targetName);
                            mergedFiles++;
                        }
                    }
                    log.onLog("   -> Merged " + mergedFiles + " file(s) from " + sp.getName());
                }

                // 5. Inject customized SigKill PMS Hook DEX as next classesN.dex
                if (sigKillManifestHooked && origSigBase64 != null) {
                    int nextDex = highestDexIndex + 1;
                    String hookDexName = (nextDex <= 1) ? "classes.dex" : ("classes" + nextDex + ".dex");
                    File hookDexFile = new File(workDir, hookDexName);
                    SigKillInjector.buildCustomizedHookDex(
                            context, targetPkgName, origSigBase64, origAppClass, hookDexFile);
                    writeAlignedFileEntry(zos, cos, hookDexName, hookDexFile, false, 0);
                    writtenEntries.add(hookDexName);
                    hookDexFile.delete();
                    log.onLog("[SigKill] Injected PMS Signature Killer hook as " + hookDexName);
                }
            }

            if (options.anyDexPatchEnabled()) {
                log.onLog("[Summary] Ad stubs: " + totalStubbedAds
                        + " | TG popups: " + totalStubbedTg
                        + " | URLs: " + totalNeutralizedStrings
                        + (totalFlagSecure > 0 ? " | FLAG_SECURE: " + totalFlagSecure : "")
                        + (sigKillManifestHooked ? " | SigKill: ACTIVE" : ""));
            }

            if (options.alignAndSign) {
                log.onLog("[Sign] Signing Universal APK (v1 + v2 + v3) with "
                        + KeystoreManager.getActiveKeystoreLabel(context) + "...");
                signApkWithActiveKeystore(context, alignedApk, outputApk);
            } else {
                copyFile(alignedApk, outputApk);
            }

            log.onLog("[DONE] Standalone Universal APK ready: " + outputApk.getName()
                    + " (" + FileHelper.formatSize(outputApk.length()) + ")");
            return outputApk;
        } finally {
            options.unfinalClassDescriptor = null;
            deleteDir(workDir);
        }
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
            } else if (FileHelper.isBundleExtension(baseOrArchiveFile.getName())) {
                File extDir = new File(workDir, "extracted");
                extDir.mkdirs();
                inputApks.addAll(extractApksFromArchive(baseOrArchiveFile, extDir));
            } else {
                return mergeAndPatchToUniversalApk(context, baseOrArchiveFile, null, cleanDisplayName, options, "_detor_patched", log);
            }

            File signedDir = new File(workDir, "signed");
            signedDir.mkdirs();
            List<File> signedApks = new ArrayList<>();

            for (int i = 0; i < inputApks.size(); i++) {
                File part = inputApks.get(i);
                File signedPart = new File(signedDir, part.getName());
                boolean hasDex = apkContainsDex(part);
                log.onLog("[Part " + (i + 1) + "/" + inputApks.size() + "] " + part.getName());

                DexAdPatcher.PatchOptions partOpts = new DexAdPatcher.PatchOptions();
                partOpts.mergeUniversalApk = false;
                partOpts.killSignature = hasDex && options.killSignature;
                partOpts.stubAdSdks = hasDex && options.stubAdSdks;
                partOpts.neutralizeAdUrls = hasDex && options.neutralizeAdUrls;
                partOpts.removeTelegramPopups = hasDex && options.removeTelegramPopups;
                partOpts.disableManifestAds = hasDex && options.disableManifestAds;
                partOpts.bypassFlagSecure = hasDex && options.bypassFlagSecure;
                partOpts.forceAllowBackup = hasDex && options.forceAllowBackup;
                partOpts.forceDebuggable = hasDex && options.forceDebuggable;
                partOpts.alignAndSign = options.alignAndSign;

                File built = mergeAndPatchToUniversalApk(context, part, null, stripExtension(part.getName()), partOpts, "_part", log);
                copyFile(built, signedPart);
                built.delete();
                signedApks.add(signedPart);
            }

            packApksBundle(signedApks, outputApks);
            log.onLog("[DONE] Split Bundle ready: " + outputApks.getName() + " (" + FileHelper.formatSize(outputApks.length()) + ")");
            return outputApks;
        } finally {
            deleteDir(workDir);
        }
    }

    public static File quickResignOnly(Context context, File inputApk) throws Exception {
        DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
        opts.mergeUniversalApk = false;
        opts.killSignature = false;
        opts.stubAdSdks = false;
        opts.neutralizeAdUrls = false;
        opts.disableManifestAds = false;
        opts.removeTelegramPopups = false;
        opts.bypassFlagSecure = false;
        opts.alignAndSign = true;
        return mergeAndPatchToUniversalApk(context, inputApk, null, stripExtension(inputApk.getName()), opts, "_resigned", line -> {});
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

    public static void signApkWithActiveKeystore(Context context, File inputApk, File outputApk) throws Exception {
        ApkSigner.SignerConfig signerConfig = KeystoreManager.loadActiveSignerConfig(context);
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

    private static boolean apkHasPairip(File baseApk, List<File> splits) {
        List<File> all = new ArrayList<>();
        all.add(baseApk);
        if (splits != null) all.addAll(splits);
        for (File f : all) {
            try (ZipFile zf = new ZipFile(f)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    String n = en.nextElement().getName().toLowerCase(Locale.US);
                    if (n.contains("pairip")) return true;
                }
            } catch (Exception ignored) {}
        }
        return false;
    }

    private static List<File> extractApksFromArchive(File archive, File dstDir) throws IOException {
        List<File> result = new ArrayList<>();
        try (ZipFile zf = new ZipFile(archive)) {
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
                File dst = new File(dstDir, leaf);
                if (dst.exists()) dst = new File(dstDir, idx + "_" + leaf);
                copyStreamToFile(zf.getInputStream(e), dst);
                result.add(dst);
            }
        }
        return result;
    }

    private static File selectBaseApk(List<File> apks) {
        for (File f : apks) {
            if ("base.apk".equalsIgnoreCase(f.getName())) return f;
        }
        for (File f : apks) {
            String lower = f.getName().toLowerCase(Locale.US);
            if (!lower.contains("config.") && !lower.startsWith("split_") && apkContainsDex(f)) {
                return f;
            }
        }
        for (File f : apks) {
            if (apkContainsDex(f)) return f;
        }
        return apks.get(0);
    }

    private static byte[] readZipEntryBytes(File zipPath, String entryName) {
        try (ZipFile zf = new ZipFile(zipPath)) {
            ZipEntry e = zf.getEntry(entryName);
            if (e == null) return null;
            try (InputStream is = zf.getInputStream(e)) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                copyStream(is, bos);
                return bos.toByteArray();
            }
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean shouldSkipEntry(ZipEntry entry, String name, Set<String> written) {
        return entry.isDirectory() || isSignatureMetaInf(name) || written.contains(name);
    }

    private static boolean isSignatureMetaInf(String name) {
        if (!name.startsWith("META-INF/")) return false;
        String upper = name.toUpperCase(Locale.US);
        return upper.endsWith(".SF") || upper.endsWith(".RSA")
                || upper.endsWith(".DSA") || upper.endsWith(".EC")
                || upper.equals("META-INF/MANIFEST.MF");
    }

    private static boolean isRootDex(String name) {
        return name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/");
    }

    private static boolean isNativeLib(String name) {
        return name.startsWith("lib/") && name.endsWith(".so");
    }

    private static int parseDexIndex(String name) {
        if ("classes.dex".equals(name)) return 1;
        try {
            String num = name.substring("classes".length(), name.length() - ".dex".length());
            return Integer.parseInt(num);
        } catch (Exception e) {
            return 1;
        }
    }

    private static boolean apkContainsDex(File apkFile) {
        try (ZipFile zf = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                if (isRootDex(en.nextElement().getName())) return true;
            }
        } catch (Exception ignored) {}
        return false;
    }

    private static void writeAlignedBytesEntry(
            ZipOutputStream zos, CountingOutputStream cos,
            String name, byte[] data, boolean stored, int alignment
    ) throws IOException {
        ZipEntry newEntry = new ZipEntry(name);
        if (stored) {
            newEntry.setMethod(ZipEntry.STORED);
            newEntry.setSize(data.length);
            newEntry.setCompressedSize(data.length);
            CRC32 crc = new CRC32();
            crc.update(data);
            newEntry.setCrc(crc.getValue());
            applyAlignmentPadding(zos, cos, newEntry, name, alignment);
        } else {
            newEntry.setMethod(ZipEntry.DEFLATED);
        }
        zos.putNextEntry(newEntry);
        zos.write(data);
        zos.closeEntry();
    }

    private static void writeAlignedFileEntry(
            ZipOutputStream zos, CountingOutputStream cos,
            String name, File file, boolean stored, int alignment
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
            ZipOutputStream zos, CountingOutputStream cos,
            ZipFile zipFile, ZipEntry srcEntry, String targetName,
            boolean stored, int alignment
    ) throws IOException {
        ZipEntry newEntry = new ZipEntry(targetName);
        if (stored) {
            long size = srcEntry.getSize();
            long crc = srcEntry.getCrc();
            if (size < 0 || crc < 0) {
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
            applyAlignmentPadding(zos, cos, newEntry, targetName, alignment);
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
            ZipOutputStream zos, CountingOutputStream cos,
            ZipEntry entry, String name, int alignment
    ) throws IOException {
        if (alignment > 0) {
            zos.flush();
            int nameLen = name.getBytes(StandardCharsets.UTF_8).length;
            long dataStart = cos.getCount() + 30 + nameLen;
            int remainder = (int) (dataStart % alignment);
            if (remainder != 0) {
                entry.setExtra(new byte[alignment - remainder]);
            }
        }
    }

    private static long computeFileCrc32(File file) throws IOException {
        CRC32 crc = new CRC32();
        try (InputStream is = new FileInputStream(file)) {
            byte[] buf = new byte[65536];
            int len;
            while ((len = is.read(buf)) > 0) crc.update(buf, 0, len);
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
        while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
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

        @Override public void write(int b) throws IOException { out.write(b); count++; }
        @Override public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); count += len; }
        @Override public void flush() throws IOException { out.flush(); }
        @Override public void close() throws IOException { out.close(); }
    }
}
