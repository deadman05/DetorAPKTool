package com.detorlab.apktool.engine;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;

import com.android.apksig.ApkSigner;
import com.detorlab.apktool.util.FileHelper;
import com.detorlab.apktool.util.KeystoreManager;

import org.json.JSONArray;
import org.json.JSONObject;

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
import java.util.Map;
import java.util.Locale;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * v3.0 Pro Repacker & Patching Pipeline:
 *  - Universal Anti-Split Merger (base + splits -> single standalone .APK)
 *  - Binary Manifest Patcher (Anti-Split, Ad Components, Cloner, App Name, Version, Permission Remover, SSL NetSec Strip, SigKill)
 *  - DEX Patcher (40+ Ad SDKs, Telegram Popups, SSL Pinning Bypass, FLAG_SECURE, Coins/Pro Mods, Custom String Replace)
 *  - Asset JSON/XML Shop Price & 10x Reward Patcher
 *  - Custom Launcher Icon Replacement (auto density scaling mdpi -> xxxhdpi)
 *  - APK Bloat Cleaner (unused non-arm64 ABI stripper + debug/kotlin metadata cleaner)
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

        Bitmap customIconBitmap = null;
        if (options.customIconPath != null && !options.customIconPath.isEmpty()) {
            File iconFile = new File(options.customIconPath);
            if (iconFile.exists()) {
                customIconBitmap = BitmapFactory.decodeFile(iconFile.getAbsolutePath());
                if (customIconBitmap != null) {
                    log.onLog("[Icon] Loaded custom icon (" + customIconBitmap.getWidth() + "x" + customIconBitmap.getHeight() + ")");
                }
            }
        }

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
                if (extracted.isEmpty()) throw new IllegalStateException("Archive ke andar koi .apk file nahi mili!");
                baseApk = selectBaseApk(extracted);
                for (File f : extracted) if (!f.equals(baseApk)) splitApks.add(f);
                log.onLog("[Anti-Split] Base: " + baseApk.getName() + " + " + splitApks.size() + " split(s)");
            } else {
                baseApk = baseOrArchiveFile;
                log.onLog("[Single APK] Opening: " + baseApk.getName());
            }

            // Detect if arm64-v8a exists before stripping non-arm64 ABIs
            boolean canStripNonArm64 = options.stripUnusedAbis && hasArm64Libs(baseApk, splitApks);
            if (options.stripUnusedAbis) {
                log.onLog(canStripNonArm64
                        ? "[BloatCleaner] arm64-v8a detected -> stripping x86/x86_64/armeabi-v7a & debug metadata"
                        : "[BloatCleaner] No arm64-v8a found -> keeping native libs safe, stripping debug metadata only");
            }

            // Extract original signing certificate if Signature Killer is enabled
            String origSigBase64 = null;
            if (options.killSignature) {
                origSigBase64 = SignatureExtractor.extractBase64Cert(context, baseApk);
                if (origSigBase64 != null && !origSigBase64.isEmpty()) {
                    log.onLog("[SigKill] Extracted original X.509 signature (" + origSigBase64.length() + " Base64 chars)");
                }
            }

            if (apkHasPairip(baseApk, splitApks)) {
                log.onLog("[Note] Google Play Integrity (Pairip) detected. Agar repatch ke baad Play Store block aaye toh AdShield tab (Pairip-Proof VPN) use karein.");
            }

            // 2. Patch binary AndroidManifest.xml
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
                axOpts.stripNetworkSecurityConfig = options.bypassSslPinning;
                axOpts.newAppName = options.newAppName;
                axOpts.newPackageName = options.newPackageName;
                axOpts.newVersionName = options.newVersionName;
                axOpts.newVersionCode = options.newVersionCode;
                axOpts.removePermissions.addAll(options.removePermissions);

                if ((options.killSignature && origSigBase64 != null) || options.injectMemScanner || options.buildFloatingModMenu) {
                    axOpts.injectApplicationClass = SigKillInjector.PROXY_APP_CLASS;
                }

                AxmlPatcher.Result axRes = AxmlPatcher.patch(baseManifestRaw, axOpts);
                finalManifest = axRes.patchedBytes;
                targetPkgName = (options.newPackageName != null && !options.newPackageName.trim().isEmpty())
                        ? options.newPackageName.trim() : axRes.packageName;
                origAppClass = axRes.originalApplicationClass;
                sigKillManifestHooked = axRes.applicationHooked;

                if (axRes.modified) {
                    log.onLog("[Manifest] Patched -> splitFlags=" + axRes.splitFlagsRemoved
                            + ", adComps=" + axRes.adComponentsRemoved
                            + ", permsRemoved=" + axRes.permissionsRemoved
                            + ", edits=" + axRes.manifestFlagsModified
                            + (sigKillManifestHooked ? ", SigKill=ON" : ""));
                }
                if (sigKillManifestHooked) {
                    options.unfinalClassDescriptor = SigKillInjector.toDescriptorIfCustom(origAppClass);
                }
            }

            // 3. Merge resources.arsc
            byte[] finalArsc = readZipEntryBytes(baseApk, "resources.arsc");
            if (finalArsc != null && !splitApks.isEmpty()) {
                List<byte[]> splitArscs = new ArrayList<>();
                for (File sp : splitApks) {
                    byte[] spArsc = readZipEntryBytes(sp, "resources.arsc");
                    if (spArsc != null && spArsc.length > 12) splitArscs.add(spArsc);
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
            int totalSslBypass = 0;
            int totalRootBypass = 0;
            int totalUpdateBypass = 0;
            int totalCustomMethods = 0;
            int totalGuardedGodMode = 0;
            int totalCustomStrings = 0;
            int[] totalAssetEdits = new int[]{0};
            int iconsReplaced = 0;
            int bloatSkipped = 0;
            int nativePatchesApplied = 0;
            int customAssetsReplaced = 0;
            int highestDexIndex = 0;

            Set<String> writtenEntries = new HashSet<>();
            JSONArray modMenuEntries = new JSONArray();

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

                // Process Base APK + All Splits uniformly
                List<File> allSources = new ArrayList<>();
                allSources.add(baseApk);
                allSources.addAll(splitApks);

                for (int srcIdx = 0; srcIdx < allSources.size(); srcIdx++) {
                    File srcApk = allSources.get(srcIdx);
                    boolean isBase = (srcIdx == 0);
                    log.onLog(isBase
                            ? "[Base] Processing " + srcApk.getName() + "..."
                            : "[Merge " + srcIdx + "/" + splitApks.size() + "] Merging " + srcApk.getName() + "...");

                    try (ZipFile zf = new ZipFile(srcApk)) {
                        Enumeration<? extends ZipEntry> entries = zf.entries();
                        while (entries.hasMoreElements()) {
                            ZipEntry entry = entries.nextElement();
                            String origName = entry.getName();
                            if (entry.isDirectory() || isSignatureMetaInf(origName)
                                    || "AndroidManifest.xml".equals(origName) || "resources.arsc".equals(origName)) {
                                continue;
                            }

                            // Bloat Cleaner filter
                            if (options.stripUnusedAbis && shouldStripBloat(origName, canStripNonArm64)) {
                                bloatSkipped++;
                                continue;
                            }

                            // v5.0 Pro APK File Explorer Delete Queue
                            if (!options.deletedEntryPaths.isEmpty() && options.deletedEntryPaths.contains(origName)) {
                                bloatSkipped++;
                                log.onLog("   -> [FileDelete] Removed: " + origName);
                                continue;
                            }

                            String targetName = origName;
                            if (isRootDex(origName)) {
                                if (isBase) {
                                    highestDexIndex = Math.max(highestDexIndex, parseDexIndex(origName));
                                } else {
                                    highestDexIndex = Math.max(highestDexIndex, 1) + 1;
                                    targetName = "classes" + highestDexIndex + ".dex";
                                }
                                if (writtenEntries.contains(targetName)) continue;

                                if (options.anyDexPatchEnabled()) {
                                    log.onLog("   -> Patching " + targetName + "...");
                                    File rawDex = new File(workDir, targetName);
                                    File patchedDex = new File(workDir, "p_" + targetName);
                                    copyStreamToFile(zf.getInputStream(entry), rawDex);

                                    DexAdPatcher.DexStats st = DexAdPatcher.patchDexFile(rawDex, patchedDex, options);
                                    totalStubbedAds += st.stubbedAdMethods;
                                    totalStubbedTg += st.stubbedTelegramPopups;
                                    totalNeutralizedStrings += st.neutralizedStrings;
                                    totalFlagSecure += st.flagSecureBypassed;
                                    totalSslBypass += st.sslPinningBypassed;
                                    totalRootBypass += st.rootChecksBypassed;
                                    totalUpdateBypass += st.updateChecksDisabled;
                                    totalCustomMethods += st.customMethodsPatched;
                                    totalGuardedGodMode += st.guardedGodModePatched;
                                    totalCustomStrings += st.customStringsReplaced;

                                    File useDex = (st.modified && patchedDex.exists()) ? patchedDex : rawDex;
                                    if (st.modified) {
                                        log.onLog("      Patched " + targetName + ": ads=" + st.stubbedAdMethods
                                                + ", urls=" + st.neutralizedStrings
                                                + (st.customMethodsPatched > 0 ? ", mods=" + st.customMethodsPatched : "")
                                                + (st.guardedGodModePatched > 0 ? " (botSafeGuard=" + st.guardedGodModePatched + ")" : "")
                                                + (st.customStringsReplaced > 0 ? ", strRep=" + st.customStringsReplaced : "")
                                                + (st.sslPinningBypassed > 0 ? ", ssl=" + st.sslPinningBypassed : ""));
                                    }
                                    writeAlignedFileEntry(zos, cos, targetName, useDex, false, 0);
                                    rawDex.delete();
                                    patchedDex.delete();
                                } else {
                                    writeAlignedZipStreamEntry(zos, cos, zf, entry, targetName, false, 0);
                                }
                                writtenEntries.add(targetName);
                                continue;
                            }

                            if (writtenEntries.contains(targetName)) continue;

                            // v6.1 Native ARM64 .so Binary Patcher OR Live Floating Mod Menu Exporter
                            if (!options.nativePatches.isEmpty() && isNativeLib(targetName)) {
                                List<ElfArm64Patcher.NativePatchRule> matchingRules = new ArrayList<>();
                                for (ElfArm64Patcher.NativePatchRule rule : options.nativePatches) {
                                    if (targetName.equals(rule.libPath)) matchingRules.add(rule);
                                }
                                if (!matchingRules.isEmpty()) {
                                    byte[] soBytes = readStreamAll(zf.getInputStream(entry));
                                    if (options.buildFloatingModMenu) {
                                        String shortLib = targetName.contains("/")
                                                ? targetName.substring(targetName.lastIndexOf('/') + 1)
                                                : targetName;
                                        log.onLog("   -> [ModMenu] Extracting " + matchingRules.size() + " live toggle(s) from " + shortLib + " (keeping .so original)...");
                                        for (ElfArm64Patcher.NativePatchRule rule : matchingRules) {
                                            if (rule.fileOffset < 0 || rule.fileOffset + rule.patchBytes.length > soBytes.length) continue;
                                            byte[] origBytes = new byte[rule.patchBytes.length];
                                            System.arraycopy(soBytes, (int) rule.fileOffset, origBytes, 0, origBytes.length);
                                            long vaddr = ElfArm64Patcher.fileOffsetToRuntimeVaddr(soBytes, rule.fileOffset);
                                            try {
                                                JSONObject item = new JSONObject();
                                                item.put("name", rule.label != null && !rule.label.isEmpty() ? rule.label : ("Offset 0x" + Long.toHexString(rule.fileOffset).toUpperCase(Locale.US)));
                                                item.put("lib", shortLib);
                                                item.put("fileOffset", String.format(Locale.US, "0x%X", rule.fileOffset));
                                                item.put("vaddr", String.format(Locale.US, "0x%X", vaddr));
                                                item.put("patchHex", ElfArm64Patcher.bytesToHex(rule.patchBytes));
                                                item.put("origHex", ElfArm64Patcher.bytesToHex(origBytes));
                                                item.put("autoApply", rule.autoApply);
                                                modMenuEntries.put(item);
                                                nativePatchesApplied++;
                                                log.onLog(String.format(Locale.US, "      [Toggle+] %s @ 0x%X (vaddr=0x%X)",
                                                        item.getString("name"), rule.fileOffset, vaddr));
                                            } catch (Exception ignored) {}
                                        }
                                        writeAlignedBytesEntry(zos, cos, targetName, soBytes, true, options.alignAndSign ? 4096 : 0);
                                        writtenEntries.add(targetName);
                                        continue;
                                    } else {
                                        log.onLog("   -> Patching native " + targetName + " (" + matchingRules.size() + " rule(s))...");
                                        List<String> verifyLogs = new ArrayList<>();
                                        int applied = ElfArm64Patcher.applyNativePatchesWithLog(soBytes, matchingRules, verifyLogs);
                                        nativePatchesApplied += applied;
                                        for (String vLine : verifyLogs) log.onLog("      [OK] " + vLine);
                                        writeAlignedBytesEntry(zos, cos, targetName, soBytes, true, options.alignAndSign ? 4096 : 0);
                                        writtenEntries.add(targetName);
                                        continue;
                                    }
                                }
                            }

                            // v4.1 Custom Asset / Sprite / JSON File Override
                            if (!options.customAssetOverrides.isEmpty() && options.customAssetOverrides.containsKey(targetName)) {
                                byte[] customBytes = options.customAssetOverrides.get(targetName);
                                boolean mustStore = entry.getMethod() == ZipEntry.STORED;
                                writeAlignedBytesEntry(zos, cos, targetName, customBytes, mustStore, mustStore && options.alignAndSign ? 4 : 0);
                                writtenEntries.add(targetName);
                                customAssetsReplaced++;
                                log.onLog("   -> Replaced asset: " + targetName + " (" + FileHelper.formatSize(customBytes.length) + ")");
                                continue;
                            }



                            // Custom Launcher Icon Replacement
                            if (customIconBitmap != null && isLauncherIconImage(targetName)) {
                                byte[] iconBytes = encodeScaledIcon(customIconBitmap, targetName);
                                if (iconBytes != null) {
                                    writeAlignedBytesEntry(zos, cos, targetName, iconBytes, entry.getMethod() == ZipEntry.STORED, 0);
                                    writtenEntries.add(targetName);
                                    iconsReplaced++;
                                    continue;
                                }
                            }

                            // Asset JSON/XML Price & Reward Modder
                            if ((options.zeroAssetPrices || options.boostAssetRewards || options.boostPlayerAssetHealth)
                                    && AssetPricePatcher.isEligibleAsset(targetName, entry.getSize())) {
                                byte[] rawAsset = readStreamAll(zf.getInputStream(entry));
                                byte[] patchedAsset = AssetPricePatcher.patchAssetBytes(
                                        rawAsset, options.zeroAssetPrices, options.boostAssetRewards, options.boostPlayerAssetHealth, totalAssetEdits);
                                boolean mustStore = entry.getMethod() == ZipEntry.STORED;
                                writeAlignedBytesEntry(zos, cos, targetName, patchedAsset, mustStore, mustStore && options.alignAndSign ? 4 : 0);
                                writtenEntries.add(targetName);
                                continue;
                            }

                            boolean mustStore = isNativeLib(targetName) || entry.getMethod() == ZipEntry.STORED;
                            int alignment = (options.alignAndSign && mustStore) ? (isNativeLib(targetName) ? 4096 : 4) : 0;
                            writeAlignedZipStreamEntry(zos, cos, zf, entry, targetName, mustStore, alignment);
                            writtenEntries.add(targetName);
                        }
                    }
                }

                // 4b. v5.0 Pro: Inject brand-new files added via APK File Explorer / Asset Override
                if (!options.customAssetOverrides.isEmpty()) {
                    for (Map.Entry<String, byte[]> extra : options.customAssetOverrides.entrySet()) {
                        String newPath = extra.getKey();
                        byte[] newBytes = extra.getValue();
                        if (newPath == null || newBytes == null || writtenEntries.contains(newPath)
                                || options.deletedEntryPaths.contains(newPath)) {
                            continue;
                        }
                        boolean mustStore = isNativeLib(newPath);
                        int align = (options.alignAndSign && mustStore) ? 4096 : 0;
                        writeAlignedBytesEntry(zos, cos, newPath, newBytes, mustStore, align);
                        writtenEntries.add(newPath);
                        customAssetsReplaced++;
                        log.onLog("   -> [FileAdd] Added new entry: " + newPath + " (" + FileHelper.formatSize(newBytes.length) + ")");
                    }
                }

                // 4c. v6.1 Ultra: Write Floating Mod Menu Config (assets/detor_modmenu.json)
                if (options.buildFloatingModMenu) {
                    try {
                        JSONObject cfg = new JSONObject();
                        String title = (options.modMenuTitle != null && !options.modMenuTitle.trim().isEmpty())
                                ? options.modMenuTitle.trim() : "Detor Mod Menu • @DetorLab";
                        cfg.put("title", title);
                        cfg.put("author", options.modMenuAuthor != null ? options.modMenuAuthor : "@DetorLab");
                        cfg.put("accentColor", options.modMenuAccentHex != null ? options.modMenuAccentHex : "#10B981");
                        cfg.put("includeRamScanner", options.modMenuIncludeRamScanner);
                        cfg.put("mods", modMenuEntries);
                        byte[] cfgBytes = cfg.toString(2).getBytes(StandardCharsets.UTF_8);
                        String cfgPath = "assets/detor_modmenu.json";
                        if (!writtenEntries.contains(cfgPath)) {
                            writeAlignedBytesEntry(zos, cos, cfgPath, cfgBytes, false, 0);
                            writtenEntries.add(cfgPath);
                            log.onLog("[ModMenu] Bundled " + modMenuEntries.length() + " live ON/OFF toggle(s) -> " + cfgPath);
                        }
                    } catch (Exception me) {
                        log.onLog("[ModMenu WARN] Could not write detor_modmenu.json: " + me.getMessage());
                    }
                }

                // 4d. v6.1 Ultra: Inject No-Root In-Game Floating Mod Menu & RAM Scanner (lib/arm64-v8a/libdetormem.so)
                if (options.injectMemScanner || options.buildFloatingModMenu) {
                    try (InputStream mis = context.getAssets().open("libdetormem_arm64.so")) {
                        byte[] memSo = readStreamAll(mis);
                        String memEntry = "lib/arm64-v8a/libdetormem.so";
                        if (!writtenEntries.contains(memEntry)) {
                            writeAlignedBytesEntry(zos, cos, memEntry, memSo, true, options.alignAndSign ? 4096 : 0);
                            writtenEntries.add(memEntry);
                            log.onLog("[MemScanner] Injected No-Root Floating RAM Scanner -> " + memEntry
                                    + " (" + FileHelper.formatSize(memSo.length) + ")");
                        }
                    } catch (Exception me) {
                        log.onLog("[MemScanner WARN] Could not inject libdetormem_arm64.so: " + me.getMessage());
                    }
                }

                // 5. Inject customized SigKill PMS Hook & One-Shot IAP Runtime DEX
                boolean needsOneShotRuntime = options.needsRuntimeHelperDex();
                if ((sigKillManifestHooked && origSigBase64 != null) || needsOneShotRuntime) {
                    int nextDex = highestDexIndex + 1;
                    String hookDexName = (nextDex <= 1) ? "classes.dex" : ("classes" + nextDex + ".dex");
                    File hookDexFile = new File(workDir, hookDexName);
                    SigKillInjector.buildCustomizedHookDex(
                            context,
                            targetPkgName,
                            (sigKillManifestHooked && origSigBase64 != null) ? origSigBase64 : "",
                            sigKillManifestHooked ? origAppClass : null,
                            options.customToastMsg,
                            options.injectMemScanner || options.buildFloatingModMenu,
                            hookDexFile);
                    writeAlignedFileEntry(zos, cos, hookDexName, hookDexFile, false, 0);
                    writtenEntries.add(hookDexName);
                    hookDexFile.delete();
                    log.onLog("[Runtime] Injected SigKill + One-Shot IAP DEX as " + hookDexName
                            + (needsOneShotRuntime ? " (One-Shot Anti-Popup Active)" : ""));
                }
            }

            log.onLog("[Summary] Ads=" + totalStubbedAds
                    + " | URLs=" + totalNeutralizedStrings
                    + " | GameMods=" + totalCustomMethods
                    + (totalGuardedGodMode > 0 ? " (BotSafeGod=" + totalGuardedGodMode + ")" : "")
                    + " | AssetEdits=" + totalAssetEdits[0]
                    + " | StrRep=" + totalCustomStrings
                    + (totalSslBypass > 0 ? " | SSL=" + totalSslBypass : "")
                    + (totalRootBypass > 0 ? " | AntiRoot=" + totalRootBypass : "")
                    + (totalUpdateBypass > 0 ? " | NoUpdate=" + totalUpdateBypass : "")
                    + (totalFlagSecure > 0 ? " | FLAG_SECURE=" + totalFlagSecure : "")
                    + (iconsReplaced > 0 ? " | Icons=" + iconsReplaced : "")
                    + (nativePatchesApplied > 0 ? " | NativeSO=" + nativePatchesApplied : "")
                    + (customAssetsReplaced > 0 ? " | CustomAssets=" + customAssetsReplaced : "")
                    + (bloatSkipped > 0 ? " | BloatRemoved=" + bloatSkipped : ""));

            if (options.alignAndSign) {
                log.onLog("[Sign] Signing Universal APK (v1 + v2 + v3) with "
                        + KeystoreManager.getActiveKeystoreLabel(context) + "...");
                signApkWithActiveKeystore(context, alignedApk, outputApk);
            } else {
                copyFile(alignedApk, outputApk);
            }

            log.onLog("[DONE] Universal APK ready: " + outputApk.getName()
                    + " (" + FileHelper.formatSize(outputApk.length()) + ")");
            return outputApk;
        } finally {
            options.unfinalClassDescriptor = null;
            if (customIconBitmap != null) customIconBitmap.recycle();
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
                partOpts.bypassSslPinning = hasDex && options.bypassSslPinning;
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
        opts.bypassSslPinning = false;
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

    private static boolean hasArm64Libs(File baseApk, List<File> splits) {
        List<File> all = new ArrayList<>();
        all.add(baseApk);
        if (splits != null) all.addAll(splits);
        for (File f : all) {
            try (ZipFile zf = new ZipFile(f)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    if (en.nextElement().getName().startsWith("lib/arm64-v8a/")) return true;
                }
            } catch (Exception ignored) {}
        }
        return false;
    }

    private static boolean shouldStripBloat(String name, boolean stripNonArm64) {
        if (stripNonArm64 && name.startsWith("lib/")) {
            if (name.startsWith("lib/x86/") || name.startsWith("lib/x86_64/")
                    || name.startsWith("lib/armeabi-v7a/") || name.startsWith("lib/armeabi/")
                    || name.startsWith("lib/mips/")) {
                return true;
            }
        }
        return name.equals("DebugProbesKt.bin")
                || name.equals("kotlin-tooling-metadata.json")
                || (name.startsWith("META-INF/") && (name.endsWith(".kotlin_module")
                || name.endsWith(".version") || name.startsWith("META-INF/proguard/")));
    }

    private static boolean isLauncherIconImage(String path) {
        String lower = path.toLowerCase(Locale.US);
        if (!(lower.startsWith("res/mipmap") || lower.startsWith("res/drawable"))) return false;
        if (!(lower.endsWith(".png") || lower.endsWith(".webp"))) return false;
        String leaf = lower.substring(lower.lastIndexOf('/') + 1);
        return leaf.startsWith("ic_launcher") || leaf.startsWith("app_icon");
    }

    private static byte[] encodeScaledIcon(Bitmap src, String entryPath) {
        try {
            int size = 144;
            String lower = entryPath.toLowerCase(Locale.US);
            if (lower.contains("xxxhdpi")) size = 192;
            else if (lower.contains("xxhdpi")) size = 144;
            else if (lower.contains("xhdpi")) size = 96;
            else if (lower.contains("hdpi")) size = 72;
            else if (lower.contains("mdpi")) size = 48;

            Bitmap scaled = Bitmap.createScaledBitmap(src, size, size, true);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            scaled.compress(Bitmap.CompressFormat.PNG, 100, bos);
            if (scaled != src) scaled.recycle();
            return bos.toByteArray();
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean apkHasPairip(File baseApk, List<File> splits) {
        List<File> all = new ArrayList<>();
        all.add(baseApk);
        if (splits != null) all.addAll(splits);
        for (File f : all) {
            try (ZipFile zf = new ZipFile(f)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    if (en.nextElement().getName().toLowerCase(Locale.US).contains("pairip")) return true;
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
                if (e.isDirectory() || n.startsWith("__MACOSX/") || !n.toLowerCase(Locale.US).endsWith(".apk")) continue;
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
        for (File f : apks) if ("base.apk".equalsIgnoreCase(f.getName())) return f;
        for (File f : apks) {
            String lower = f.getName().toLowerCase(Locale.US);
            if (!lower.contains("config.") && !lower.startsWith("split_") && apkContainsDex(f)) return f;
        }
        for (File f : apks) if (apkContainsDex(f)) return f;
        return apks.get(0);
    }

    private static byte[] readZipEntryBytes(File zipPath, String entryName) {
        try (ZipFile zf = new ZipFile(zipPath)) {
            ZipEntry e = zf.getEntry(entryName);
            if (e == null) return null;
            return readStreamAll(zf.getInputStream(e));
        } catch (Exception ignored) {
            return null;
        }
    }

    private static byte[] readStreamAll(InputStream is) throws IOException {
        try (InputStream in = is) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            copyStream(in, bos);
            return bos.toByteArray();
        }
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
            return Integer.parseInt(name.substring("classes".length(), name.length() - ".dex".length()));
        } catch (Exception e) {
            return 1;
        }
    }

    private static boolean apkContainsDex(File apkFile) {
        try (ZipFile zf = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) if (isRootDex(en.nextElement().getName())) return true;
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
        try (InputStream is = new FileInputStream(file)) { copyStream(is, zos); }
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
                    while ((len = is.read(buf)) > 0) { calc.update(buf, 0, len); total += len; }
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
        try (InputStream is = zipFile.getInputStream(srcEntry)) { copyStream(is, zos); }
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
            if (remainder != 0) entry.setExtra(new byte[alignment - remainder]);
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
        try (InputStream in = is; OutputStream os = new FileOutputStream(out)) { copyStream(in, os); }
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

        CountingOutputStream(OutputStream out) { this.out = out; }
        long getCount() { return count; }

        @Override public void write(int b) throws IOException { out.write(b); count++; }
        @Override public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); count += len; }
        @Override public void flush() throws IOException { out.flush(); }
        @Override public void close() throws IOException { out.close(); }
    }
}
