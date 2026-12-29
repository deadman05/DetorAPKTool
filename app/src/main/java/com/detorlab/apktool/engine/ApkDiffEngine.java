package com.detorlab.apktool.engine;

import android.content.Context;

import com.detorlab.apktool.model.ApkEntryInfo;
import com.detorlab.apktool.model.ScanReport;
import com.detorlab.apktool.util.FileHelper;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Detor APK Tool v8.4 Ultra — Deep Mod APK Reverse-Engineering Diff Engine:
 *  - Compares Original APK (A) vs Modded APK (B): Signature, Permissions, Telegram/Ads, Entry Files
 *  - Streaming Byte-Level .so Patch Diff (detects exact hex offsets patched even when .so size is identical!)
 *  - Added Mod .so Inspection: extracts Admin Panel URLs, API paths, ImGui/Dobby/SSL/AES/XOR indicators
 */
public class ApkDiffEngine {

    private static final Pattern URL_PAT = Pattern.compile("https?://[A-Za-z0-9._:/?=&%\\-~+#]{5,140}");

    public static String compare(Context context, File apkA, File apkB) throws Exception {
        ScanReport rA = ApkScanner.scan(context, apkA);
        ScanReport rB = ApkScanner.scan(context, apkB);

        StringBuilder sb = new StringBuilder();
        sb.append("=== DETOR v8.4 DEEP APK & MOD DIFF REPORT ===\n");
        sb.append("APK A (Orig): ").append(rA.displayName).append(" (v").append(rA.versionName).append(", ").append(FileHelper.formatSize(rA.fileSizeBytes)).append(")\n");
        sb.append("APK B (Mod) : ").append(rB.displayName).append(" (v").append(rB.versionName).append(", ").append(FileHelper.formatSize(rB.fileSizeBytes)).append(")\n");
        sb.append("Package     : ").append(rA.packageName.equals(rB.packageName) ? rA.packageName : (rA.packageName + " -> " + rB.packageName)).append("\n\n");

        // 1. Signature Verification
        boolean sameCert = rA.certSha256 != null && rA.certSha256.equals(rB.certSha256);
        sb.append("[1] SIGNATURE CHECK:\n");
        sb.append(sameCert
                ? "  MATCH: Same developer certificate (Official / Untampered)\n\n"
                : "  MISMATCH: APK B is RE-SIGNED with a different certificate!\n"
                  + "    Cert A: " + rA.certSubject + "\n"
                  + "    Cert B: " + rB.certSubject + "\n\n");

        // 2. Permissions Diff
        Set<String> permsA = new HashSet<>(rA.allPermissions);
        Set<String> permsB = new HashSet<>(rB.allPermissions);
        List<String> addedPerms = new ArrayList<>();
        List<String> removedPerms = new ArrayList<>();
        for (String p : permsB) if (!permsA.contains(p)) addedPerms.add(p);
        for (String p : permsA) if (!permsB.contains(p)) removedPerms.add(p);

        sb.append("[2] PERMISSIONS DIFF:\n");
        if (addedPerms.isEmpty() && removedPerms.isEmpty()) {
            sb.append("  No permission changes.\n\n");
        } else {
            for (String p : addedPerms) sb.append("  + ADDED  : ").append(p).append("\n");
            for (String p : removedPerms) sb.append("  - REMOVED: ").append(p).append("\n");
            sb.append("\n");
        }

        // 3. Injected Telegram Links & New Ad SDKs
        List<String> newTg = new ArrayList<>();
        for (String t : rB.telegramLinks) if (!rA.telegramLinks.contains(t)) newTg.add(t);
        List<String> newAds = new ArrayList<>();
        for (String a : rB.detectedAdSdks) if (!rA.detectedAdSdks.contains(a)) newAds.add(a);

        sb.append("[3] INJECTED TELEGRAM LINKS & ADS IN APK B:\n");
        if (newTg.isEmpty() && newAds.isEmpty()) {
            sb.append("  No new Telegram popups or Ad SDKs injected.\n\n");
        } else {
            for (String t : newTg) sb.append("  + NEW TG LINK: ").append(t).append("\n");
            for (String a : newAds) sb.append("  + NEW AD SDK : ").append(a).append("\n");
            sb.append("\n");
        }

        // 4. ZIP File Structure Changes (DEX / SO / Assets)
        Map<String, Long> mapA = new HashMap<>();
        for (ApkEntryInfo e : rA.zipEntries) mapA.put(e.path, e.uncompressedSize);
        Map<String, Long> mapB = new HashMap<>();
        for (ApkEntryInfo e : rB.zipEntries) mapB.put(e.path, e.uncompressedSize);

        List<String> addedFiles = new ArrayList<>();
        List<String> addedSoPaths = new ArrayList<>();
        List<String> addedDexPaths = new ArrayList<>();
        List<String> removedFiles = new ArrayList<>();
        List<String> modifiedKeyFiles = new ArrayList<>();

        for (Map.Entry<String, Long> e : mapB.entrySet()) {
            String path = e.getKey();
            if (path.startsWith("META-INF/")) continue;
            if (!mapA.containsKey(path)) {
                addedFiles.add(path + " (" + FileHelper.formatSize(e.getValue()) + ")");
                if (path.endsWith(".so")) addedSoPaths.add(path);
                else if (path.endsWith(".dex")) addedDexPaths.add(path);
            } else if (!e.getValue().equals(mapA.get(path))) {
                if (path.endsWith(".dex") || path.endsWith(".so") || path.equals("AndroidManifest.xml") || path.equals("resources.arsc")) {
                    modifiedKeyFiles.add(path + " (" + FileHelper.formatSize(mapA.get(path)) + " -> " + FileHelper.formatSize(e.getValue()) + ")");
                }
            }
        }
        for (String path : mapA.keySet()) {
            if (!path.startsWith("META-INF/") && !mapB.containsKey(path)) {
                removedFiles.add(path);
            }
        }

        sb.append("[4] FILE STRUCTURE DIFF:\n");
        sb.append("  Added files: ").append(addedFiles.size())
                .append(" | Removed: ").append(removedFiles.size())
                .append(" | Size-changed core files: ").append(modifiedKeyFiles.size()).append("\n");

        int limit = Math.min(addedFiles.size(), 30);
        for (int i = 0; i < limit; i++) sb.append("  + ").append(addedFiles.get(i)).append("\n");
        if (addedFiles.size() > limit) sb.append("  ... +").append(addedFiles.size() - limit).append(" more added files\n");

        for (String mf : modifiedKeyFiles) sb.append("  ~ ").append(mf).append("\n");

        int remLim = Math.min(removedFiles.size(), 15);
        for (int i = 0; i < remLim; i++) sb.append("  - ").append(removedFiles.get(i)).append("\n");
        if (removedFiles.size() > remLim) sb.append("  ... -").append(removedFiles.size() - remLim).append(" more removed\n");
        sb.append("\n");

        // 5. Streaming Byte-Level .so Patch Diff (catches same-size hex patches in libanogs.so / libUE4.so!)
        sb.append("[5] BYTE-LEVEL NATIVE (.SO) PATCH DIFF:\n");
        int patchedSoCount = 0;
        try (ZipFile zfA = new ZipFile(apkA); ZipFile zfB = new ZipFile(apkB)) {
            Enumeration<? extends ZipEntry> en = zfB.entries();
            while (en.hasMoreElements()) {
                ZipEntry eb = en.nextElement();
                String path = eb.getName();
                if (!path.endsWith(".so")) continue;
                ZipEntry ea = zfA.getEntry(path);
                if (ea == null) continue;
                if (ea.getCrc() == eb.getCrc() && ea.getSize() == eb.getSize()) continue; // identical!

                patchedSoCount++;
                sb.append("  * MODIFIED .SO: ").append(path)
                        .append(" (CRC ").append(Long.toHexString(ea.getCrc()))
                        .append(" -> ").append(Long.toHexString(eb.getCrc())).append(")\n");

                List<String> hunks = diffZipEntryBytesStreaming(zfA, ea, zfB, eb, 24);
                if (hunks.isEmpty()) {
                    sb.append("    (Size changed without early byte diffs)\n");
                } else {
                    for (String h : hunks) sb.append("    ").append(h).append("\n");
                }
            }
            if (patchedSoCount == 0) {
                sb.append("  No existing .so libraries were byte-patched.\n");
            }
            sb.append("\n");

            // 6. Injected Mod .so & Admin Panel / Auth Audit
            sb.append("[6] INJECTED MOD .SO & ADMIN PANEL AUDIT:\n");
            if (addedSoPaths.isEmpty() && addedDexPaths.isEmpty()) {
                sb.append("  No new mod .so or extra .dex files injected in APK B.\n");
            } else {
                for (String sp : addedSoPaths) {
                    ZipEntry eb = zfB.getEntry(sp);
                    if (eb == null) continue;
                    sb.append("  + INJECTED LIB: ").append(sp).append(" (").append(FileHelper.formatSize(eb.getSize())).append(")\n");
                    inspectInjectedBinaryForPanel(zfB, eb, sb);
                }
                for (String dp : addedDexPaths) {
                    ZipEntry eb = zfB.getEntry(dp);
                    if (eb == null) continue;
                    sb.append("  + INJECTED DEX: ").append(dp).append(" (").append(FileHelper.formatSize(eb.getSize())).append(")\n");
                    inspectInjectedBinaryForPanel(zfB, eb, sb);
                }
            }
        } catch (Throwable e) {
            sb.append("  (Binary diff note: ").append(e.getMessage()).append(")\n");
        }

        return sb.toString();
    }

    /**
     * Streams two ZipEntries in 64KB chunks so even 109MB libUE4.so diffs cleanly with <256KB RAM!
     */
    private static List<String> diffZipEntryBytesStreaming(
            ZipFile zfA, ZipEntry ea, ZipFile zfB, ZipEntry eb, int maxHunks) throws Exception {

        List<String> hunks = new ArrayList<>();
        byte[] bufA = new byte[65536];
        byte[] bufB = new byte[65536];
        long offset = 0L;
        int totalDiffBytes = 0;

        try (InputStream isA = zfA.getInputStream(ea); InputStream isB = zfB.getInputStream(eb)) {
            while (hunks.size() < maxHunks) {
                int rA = readFullChunk(isA, bufA);
                int rB = readFullChunk(isB, bufB);
                int common = Math.min(rA, rB);
                if (common <= 0) break;

                int i = 0;
                while (i < common && hunks.size() < maxHunks) {
                    if (bufA[i] != bufB[i]) {
                        int start = i;
                        int end = i + 1;
                        while (end < common && end - start < 12 && (bufA[end] != bufB[end]
                                || (end + 1 < common && bufA[end + 1] != bufB[end + 1]))) {
                            end++;
                        }
                        int len = end - start;
                        totalDiffBytes += len;
                        StringBuilder h = new StringBuilder();
                        h.append(String.format(Locale.US, "0x%X (%dB): ", offset + start, len));
                        for (int k = start; k < end; k++) h.append(String.format(Locale.US, "%02X ", bufA[k] & 0xFF));
                        h.append("-> ");
                        for (int k = start; k < end; k++) h.append(String.format(Locale.US, "%02X ", bufB[k] & 0xFF));
                        hunks.add(h.toString().trim());
                        i = end;
                    } else {
                        i++;
                    }
                }
                offset += common;
                if (rA < bufA.length || rB < bufB.length) break;
            }
        }
        if (hunks.size() >= maxHunks) {
            hunks.add("... (more byte diffs omitted; " + totalDiffBytes + "+ bytes patched)");
        }
        return hunks;
    }

    private static int readFullChunk(InputStream is, byte[] buf) throws Exception {
        int off = 0;
        while (off < buf.length) {
            int n = is.read(buf, off, buf.length - off);
            if (n <= 0) break;
            off += n;
        }
        return off;
    }

    private static void inspectInjectedBinaryForPanel(ZipFile zf, ZipEntry entry, StringBuilder sb) {
        try {
            long sz = entry.getSize();
            int cap = (int) Math.min(sz > 0 ? sz : 8 * 1024 * 1024, 10 * 1024 * 1024);
            ByteArrayOutputStream baos = new ByteArrayOutputStream(Math.min(cap, 256 * 1024));
            byte[] buf = new byte[32768];
            int total = 0;
            try (InputStream is = zf.getInputStream(entry)) {
                int n;
                while ((n = is.read(buf)) > 0 && total < cap) {
                    int take = Math.min(n, cap - total);
                    baos.write(buf, 0, take);
                    total += take;
                }
            }
            String raw = new String(baos.toByteArray(), StandardCharsets.ISO_8859_1);

            Set<String> urls = new LinkedHashSet<>();
            Matcher m = URL_PAT.matcher(raw);
            while (m.find() && urls.size() < 12) {
                String u = m.group();
                if (!u.contains("schemas.android.com") && !u.contains("www.w3.org") && !u.contains("apache.org")) {
                    urls.add(u);
                }
            }

            List<String> flags = new ArrayList<>();
            if (raw.contains("ImGui") || raw.contains("imgui")) flags.add("ImGui Menu");
            if (raw.contains("DobbyHook") || raw.contains("MSHookFunction") || raw.contains("And64InlineHook")) flags.add("Inline Hooking");
            if (raw.contains("libanogs.so") || raw.contains("libUE4.so")) flags.add("Targets UE4/ACE");
            if (raw.contains("libcurl") || raw.contains("CURLOPT_URL")) flags.add("Native HTTP/Curl");
            if (raw.contains("AES") || raw.contains("EVP_Decrypt") || raw.contains("RSA_public")) flags.add("Encrypted/Signed Auth");
            if (raw.contains("/connect") || raw.contains("/login") || raw.contains("user_key") || raw.contains("serial")) flags.add("Key Panel API");
            if (raw.contains("t.me/") || raw.contains("telegram")) flags.add("Telegram Promo/Bot");

            if (!flags.isEmpty()) {
                sb.append("    Traits: ").append(String.join(", ", flags)).append("\n");
            }
            if (urls.isEmpty()) {
                sb.append("    Plaintext URLs: None (likely XOR/AES encrypted or offline mod)\n");
            } else {
                for (String u : urls) {
                    sb.append("    URL: ").append(u).append("\n");
                }
            }
        } catch (Throwable ignored) {}
    }
}
