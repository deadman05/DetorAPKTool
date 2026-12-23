package com.detorlab.apktool.engine;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;

import com.detorlab.apktool.model.ApkEntryInfo;
import com.detorlab.apktool.model.ScanReport;
import com.detorlab.apktool.util.FileHelper;

import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.MethodImplementation;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.Reference;
import org.jf.dexlib2.iface.reference.StringReference;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class ApkScanner {

    private static final Map<String, String> AD_SDK_SIGNATURES = new LinkedHashMap<>();
    private static final Map<String, String> TRACKER_SIGNATURES = new LinkedHashMap<>();
    private static final Map<String, String> HIGH_RISK_PERMISSIONS = new LinkedHashMap<>();

    private static final Pattern BOT_TOKEN_PATTERN = Pattern.compile("bot[0-9]{8,11}:[A-Za-z0-9_-]{30,}");

    static {
        AD_SDK_SIGNATURES.put("Lcom/google/android/gms/ads/", "Google AdMob / Play Ads");
        AD_SDK_SIGNATURES.put("Lcom/google/unity/ads/", "Google Unity AdMob Bridge");
        AD_SDK_SIGNATURES.put("Lcom/google/ads/", "Google Legacy Ads");
        AD_SDK_SIGNATURES.put("Lcom/unity3d/services/", "Unity Ads / Services");
        AD_SDK_SIGNATURES.put("Lcom/unity3d/ads/", "Unity Ads SDK");
        AD_SDK_SIGNATURES.put("Lcom/unity3d/mediation/", "Unity LevelPlay Mediation");
        AD_SDK_SIGNATURES.put("Lcom/applovin/", "AppLovin / MAX Ads");
        AD_SDK_SIGNATURES.put("Lcom/facebook/ads/", "Meta Audience Network");
        AD_SDK_SIGNATURES.put("Lcom/ironsource/", "IronSource / LevelPlay Ads");
        AD_SDK_SIGNATURES.put("Lcom/startapp/sdk/ads/", "StartApp / Start.io Ads");
        AD_SDK_SIGNATURES.put("Lcom/bytedance/sdk/openadsdk/", "Pangle (ByteDance) Ads");
        AD_SDK_SIGNATURES.put("Lcom/vungle/", "Vungle / Liftoff Ads");
        AD_SDK_SIGNATURES.put("Lcom/chartboost/", "Chartboost Ads");
        AD_SDK_SIGNATURES.put("Lcom/inmobi/", "InMobi Ads");
        AD_SDK_SIGNATURES.put("Lcom/mbridge/msdk/", "Mintegral (Mbridge) Ads");
        AD_SDK_SIGNATURES.put("Lcom/tapjoy/", "Tapjoy Ads");
        AD_SDK_SIGNATURES.put("Lcom/yandex/mobile/ads/", "Yandex Mobile Ads");
        AD_SDK_SIGNATURES.put("Lcom/adcolony/", "AdColony Ads");
        AD_SDK_SIGNATURES.put("Lcom/huawei/hms/ads/", "Huawei Ads Kit");
        AD_SDK_SIGNATURES.put("Lcom/cleversolutions/", "CAS.AI Ad Mediation");
        AD_SDK_SIGNATURES.put("Lcom/appodeal/", "Appodeal Ads");
        AD_SDK_SIGNATURES.put("Lsg/bigo/ads/", "Bigo Ads");
        AD_SDK_SIGNATURES.put("Lcom/fyber/", "Fyber / Digital Turbine Ads");
        AD_SDK_SIGNATURES.put("Lio/bidmachine/", "BidMachine Ads");
        AD_SDK_SIGNATURES.put("Lcom/moloco/sdk/", "Moloco Ads");
        AD_SDK_SIGNATURES.put("Lcom/anythink/", "TopOn / AnyThink Ads");
        AD_SDK_SIGNATURES.put("Lcom/tradplus/", "TradPlus Ads");
        AD_SDK_SIGNATURES.put("Lcom/amazon/aps/ads/", "Amazon APS Ads");
        AD_SDK_SIGNATURES.put("Lcom/smaato/sdk/", "Smaato Ads");
        AD_SDK_SIGNATURES.put("Lcom/ogury/", "Ogury Ads");

        TRACKER_SIGNATURES.put("Lcom/google/firebase/analytics/", "Firebase Analytics");
        TRACKER_SIGNATURES.put("Lcom/appsflyer/", "AppsFlyer Attribution");
        TRACKER_SIGNATURES.put("Lcom/adjust/sdk/", "Adjust Tracker");
        TRACKER_SIGNATURES.put("Lio/branch/", "Branch.io DeepLink Tracker");
        TRACKER_SIGNATURES.put("Lcom/onesignal/", "OneSignal Push/Tracker");
        TRACKER_SIGNATURES.put("Lcom/flurry/", "Flurry Analytics");
        TRACKER_SIGNATURES.put("Lcom/mixpanel/", "Mixpanel Analytics");
        TRACKER_SIGNATURES.put("Lcom/amplitude/", "Amplitude Analytics");
        TRACKER_SIGNATURES.put("Lcom/clevertap/", "CleverTap Tracker");
        TRACKER_SIGNATURES.put("Lcom/facebook/appevents/", "Facebook AppEvents Tracker");
        TRACKER_SIGNATURES.put("Lcom/tenjin/", "Tenjin Attribution Tracker");

        HIGH_RISK_PERMISSIONS.put("android.permission.READ_SMS", "SMS messages padh sakta hai (OTP theft risk)");
        HIGH_RISK_PERMISSIONS.put("android.permission.SEND_SMS", "Background mein paid/spam SMS bhej sakta hai");
        HIGH_RISK_PERMISSIONS.put("android.permission.RECEIVE_SMS", "Incoming OTP / SMS intercept kar sakta hai");
        HIGH_RISK_PERMISSIONS.put("android.permission.BIND_ACCESSIBILITY_SERVICE", "Screen read aur auto-click control (High spyware risk)");
        HIGH_RISK_PERMISSIONS.put("android.permission.BIND_DEVICE_ADMIN", "Uninstall block ya phone lock kar sakta hai");
        HIGH_RISK_PERMISSIONS.put("android.permission.SYSTEM_ALERT_WINDOW", "Doosre apps ke upar overlay / popup dikha sakta hai");
        HIGH_RISK_PERMISSIONS.put("android.permission.REQUEST_INSTALL_PACKAGES", "Extra hidden APKs install prompt kar sakta hai");
        HIGH_RISK_PERMISSIONS.put("android.permission.READ_CALL_LOG", "Call history read kar sakta hai");
        HIGH_RISK_PERMISSIONS.put("android.permission.READ_CONTACTS", "Phonebook contacts access kar sakta hai");
        HIGH_RISK_PERMISSIONS.put("android.permission.RECORD_AUDIO", "Microphone audio record kar sakta hai");
        HIGH_RISK_PERMISSIONS.put("android.permission.ACCESS_BACKGROUND_LOCATION", "Background mein live location track kar sakta hai");
        HIGH_RISK_PERMISSIONS.put("android.permission.RECEIVE_BOOT_COMPLETED", "Phone restart par automatically background mein start hota hai");
    }

    public static ScanReport scan(Context context, File inputFile) throws Exception {
        File apkToScan = inputFile;
        File tempBase = null;

        if (FileHelper.isBundleExtension(inputFile.getName())) {
            tempBase = extractBaseApkFromBundle(context, inputFile);
            if (tempBase != null) apkToScan = tempBase;
        }

        try {
            ScanReport report = scanSingleApk(context, apkToScan);
            report.apkFile = inputFile;
            if (tempBase != null) {
                report.fileSizeBytes = inputFile.length();
                if (report.displayName.equals(tempBase.getName())) {
                    report.displayName = inputFile.getName();
                }
            }
            return report;
        } finally {
            if (tempBase != null && tempBase.exists()) tempBase.delete();
        }
    }

    private static File extractBaseApkFromBundle(Context context, File bundleFile) throws Exception {
        try (ZipFile zf = new ZipFile(bundleFile)) {
            ZipEntry best = null;
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String n = e.getName().toLowerCase(Locale.US);
                if (e.isDirectory() || n.startsWith("__macosx/") || !n.endsWith(".apk")) continue;
                if (n.equals("base.apk") || n.endsWith("/base.apk")) {
                    best = e;
                    break;
                }
                if (best == null || (!n.contains("config.") && !n.contains("split_"))) {
                    best = e;
                }
            }
            if (best == null) return null;
            File out = new File(context.getCacheDir(), "scan_base_" + System.currentTimeMillis() + ".apk");
            try (InputStream is = zf.getInputStream(best);
                 OutputStream os = new FileOutputStream(out)) {
                byte[] buf = new byte[65536];
                int len;
                while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
            }
            return out;
        }
    }

    private static ScanReport scanSingleApk(Context context, File apkFile) throws Exception {
        ScanReport report = new ScanReport();
        report.apkFile = apkFile;
        report.displayName = apkFile.getName();
        report.fileSizeBytes = apkFile.length();

        computeHashes(apkFile, report);
        inspectPackageInfo(context, apkFile, report);

        try (ZipFile zipFile = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                report.zipEntries.add(new ApkEntryInfo(
                        name,
                        entry.getCompressedSize(),
                        entry.getSize(),
                        entry.getMethod() == ZipEntry.STORED
                ));

                if (name.equals("AndroidManifest.xml")) {
                    byte[] rawManifest = readAllBytes(zipFile.getInputStream(entry));
                    AxmlParser.Result axml = AxmlParser.parse(rawManifest);
                    report.decodedManifest = axml.formattedXml;
                    if (!axml.packageName.isEmpty()) report.packageName = axml.packageName;
                    if (!axml.versionName.isEmpty()) report.versionName = axml.versionName;
                    if (!axml.versionCode.isEmpty()) report.versionCode = axml.versionCode;
                    if (!axml.minSdk.isEmpty()) report.minSdk = axml.minSdk;
                    if (!axml.targetSdk.isEmpty()) report.targetSdk = axml.targetSdk;
                    for (String perm : axml.permissions) {
                        if (!report.allPermissions.contains(perm)) report.allPermissions.add(perm);
                    }
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    String[] parts = name.split("/");
                    if (parts.length >= 2) report.nativeAbis.add(parts[1]);
                    if (name.toLowerCase(Locale.US).contains("pairipcore")) {
                        String w = "PROTECTION: Google Play Integrity (libpairipcore.so) detected — Java Signature Killer bypasses standard checks, lekin Play Integrity server lock aa sakta hai.";
                        if (!report.suspiciousFindings.contains(w)) report.suspiciousFindings.add(w);
                    }
                } else if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                    report.dexCount++;
                    scanDexStream(zipFile.getInputStream(entry), report);
                }
            }
        }

        Collections.sort(report.zipEntries, (a, b) -> Long.compare(b.uncompressedSize, a.uncompressedSize));

        int score = 100;
        for (String perm : report.allPermissions) {
            if (HIGH_RISK_PERMISSIONS.containsKey(perm)) {
                report.highRiskPermissions.add(perm + " -> " + HIGH_RISK_PERMISSIONS.get(perm));
                if (perm.contains("SMS") || perm.contains("ACCESSIBILITY") || perm.contains("DEVICE_ADMIN")) {
                    score -= 18;
                } else {
                    score -= 5;
                }
            }
        }

        if (report.isDebugSigned) {
            report.suspiciousFindings.add("Signed with generic Debug/Test certificate (Unofficial / Re-signed APK)");
            score -= 10;
        }
        if (!report.telegramLinks.isEmpty()) {
            score -= Math.min(12, report.telegramLinks.size() * 4);
        }
        if (!report.detectedAdSdks.isEmpty()) {
            score -= Math.min(15, report.detectedAdSdks.size() * 3);
        }
        for (String finding : report.suspiciousFindings) {
            if (finding.contains("CRITICAL")) score -= 30;
            else if (finding.contains("WARNING")) score -= 12;
        }

        report.safetyScore = Math.max(0, Math.min(100, score));
        if (report.safetyScore >= 75) report.riskLevel = "SAFE";
        else if (report.safetyScore >= 45) report.riskLevel = "CAUTION";
        else report.riskLevel = "HIGH RISK";

        return report;
    }

    private static void scanDexStream(InputStream is, ScanReport report) {
        try {
            DexBackedDexFile dexFile = DexBackedDexFile.fromInputStream(
                    Opcodes.forApi(30), new BufferedInputStream(is));

            boolean foundBotApi = false;
            boolean foundDiscordWebhook = false;
            boolean foundDexLoader = false;

            boolean foundPairip = false;
            boolean foundPacker = false;
            for (ClassDef classDef : dexFile.getClasses()) {
                String type = classDef.getType();
                if (!foundPairip && type.startsWith("Lcom/pairip/")) {
                    foundPairip = true;
                    String w = "PROTECTION: Google Play Integrity (com.pairip) detected in DEX.";
                    if (!report.suspiciousFindings.contains(w)) report.suspiciousFindings.add(w);
                }
                if (!foundPacker && (type.startsWith("Lcom/secneo/") || type.startsWith("Lcom/qihoo/")
                        || type.startsWith("Lcom/tencent/StubShell/") || type.startsWith("Lcom/bangcle/"))) {
                    foundPacker = true;
                    String w = "PROTECTION: Commercial APK Packer/Shell detected (" + type + ").";
                    if (!report.suspiciousFindings.contains(w)) report.suspiciousFindings.add(w);
                }
                if (report.dexClassNames.size() < 4000) {
                    String readable = type.startsWith("L") && type.endsWith(";")
                            ? type.substring(1, type.length() - 1).replace('/', '.')
                            : type;
                    report.dexClassNames.add(readable);
                }

                for (Map.Entry<String, String> ad : AD_SDK_SIGNATURES.entrySet()) {
                    if (type.startsWith(ad.getKey())) report.detectedAdSdks.add(ad.getValue());
                }
                for (Map.Entry<String, String> tr : TRACKER_SIGNATURES.entrySet()) {
                    if (type.startsWith(tr.getKey())) report.detectedTrackers.add(tr.getValue());
                }

                if (!type.startsWith("Landroidx/") && !type.startsWith("Landroid/") && !type.startsWith("Lkotlin/")) {
                    for (Method method : classDef.getMethods()) {
                        MethodImplementation impl = method.getImplementation();
                        if (impl == null) continue;
                        for (Instruction inst : impl.getInstructions()) {
                            if (inst instanceof ReferenceInstruction) {
                                Reference ref = ((ReferenceInstruction) inst).getReference();
                                if (ref instanceof StringReference) {
                                    String s = ((StringReference) ref).getString();
                                    if (s == null || s.length() < 6 || s.length() > 300) continue;
                                    String lower = s.toLowerCase(Locale.US);

                                    if (lower.contains("t.me/") || lower.contains("telegram.me/")
                                            || lower.contains("telegram.dog/") || lower.startsWith("tg://")) {
                                        report.telegramLinks.add(s);
                                        report.telegramClasses.add(type + " -> " + method.getName() + "()");
                                    }
                                    if (!foundBotApi && (lower.contains("api.telegram.org/bot") || BOT_TOKEN_PATTERN.matcher(s).find())) {
                                        foundBotApi = true;
                                        report.suspiciousFindings.add("CRITICAL: Hardcoded Telegram Bot API / Token found in " + type);
                                    }
                                    if (!foundDiscordWebhook && lower.contains("discord.com/api/webhooks")) {
                                        foundDiscordWebhook = true;
                                        report.suspiciousFindings.add("CRITICAL: Hardcoded Discord Webhook URL detected");
                                    }
                                    if (!foundDexLoader && s.contains("dalvik.system.DexClassLoader")) {
                                        foundDexLoader = true;
                                        report.suspiciousFindings.add("WARNING: Dynamic DEX code loader (DexClassLoader) detected");
                                    }
                                    if ((lower.startsWith("http://") || lower.startsWith("https://"))
                                            && report.extractedUrls.size() < 250) {
                                        report.extractedUrls.add(s);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    @SuppressWarnings("deprecation")
    private static void inspectPackageInfo(Context context, File apkFile, ScanReport report) {
        try {
            PackageManager pm = context.getPackageManager();
            int flags = PackageManager.GET_PERMISSIONS | PackageManager.GET_SIGNATURES;
            PackageInfo info = pm.getPackageArchiveInfo(apkFile.getAbsolutePath(), flags);
            if (info != null) {
                if (info.applicationInfo != null) {
                    info.applicationInfo.sourceDir = apkFile.getAbsolutePath();
                    info.applicationInfo.publicSourceDir = apkFile.getAbsolutePath();
                    CharSequence label = info.applicationInfo.loadLabel(pm);
                    if (label != null && label.length() > 0) report.displayName = label.toString();
                }
                if (info.packageName != null) report.packageName = info.packageName;
                if (info.versionName != null) report.versionName = info.versionName;
                if (info.requestedPermissions != null) {
                    for (String p : info.requestedPermissions) {
                        if (!report.allPermissions.contains(p)) report.allPermissions.add(p);
                    }
                }
                if (info.signatures != null && info.signatures.length > 0) {
                    Signature sig = info.signatures[0];
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    X509Certificate cert = (X509Certificate) cf.generateCertificate(
                            new ByteArrayInputStream(sig.toByteArray()));
                    report.certSubject = cert.getSubjectDN().getName();
                    report.certIssuer = cert.getIssuerDN().getName();
                    report.certSha256 = toHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
                    String subLower = report.certSubject.toLowerCase(Locale.US);
                    if (subLower.contains("android debug") || subLower.contains("testkey")) {
                        report.isDebugSigned = true;
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private static void computeHashes(File file, ScanReport report) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        try (InputStream is = new FileInputStream(file)) {
            byte[] buf = new byte[32768];
            int len;
            while ((len = is.read(buf)) > 0) {
                sha256.update(buf, 0, len);
                md5.update(buf, 0, len);
            }
        }
        report.sha256 = toHex(sha256.digest());
        report.md5 = toHex(md5.digest());
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        return sb.toString();
    }

    private static byte[] readAllBytes(InputStream is) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int len;
        while ((len = is.read(buf)) > 0) bos.write(buf, 0, len);
        return bos.toByteArray();
    }
}
