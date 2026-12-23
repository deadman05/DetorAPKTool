package com.detorlab.apktool.engine;

import android.content.Context;

import com.detorlab.apktool.util.FileHelper;

import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Method;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 3-Layer Game & App Mod Target Scanner:
 *  Layer 1: Java/Kotlin DEX Currency Getters, Free-Shop Spenders, and Pro/VIP Boolean Unlocks
 *  Layer 2: Offline Asset JSON/XML Shop & Reward Config Files
 *  Layer 3: Unity IL2CPP global-metadata.dat Currency & Unlock Symbol Finder
 */
public class SmartModScanner {

    public static class ModCandidate {
        public final String methodKey;
        public final String shortLabel;
        public final String modAction;
        public final String category;
        public boolean selected;

        public ModCandidate(String methodKey, String shortLabel, String modAction, String category, boolean selected) {
            this.methodKey = methodKey;
            this.shortLabel = shortLabel;
            this.modAction = modAction;
            this.category = category;
            this.selected = selected;
        }
    }

    public static class ScanResult {
        public final List<ModCandidate> dexCandidates = new ArrayList<>();
        public final List<String> assetConfigFiles = new ArrayList<>();
        public boolean isUnityIl2cpp = false;
        public final Set<String> il2cppSymbols = new LinkedHashSet<>();
    }

    private static final String[] SKIP_CLASS_PREFIXES = {
        "Landroidx/", "Landroid/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Ljavax/",
        "Lcom/google/", "Lcom/facebook/", "Lcom/applovin/", "Lcom/unity3d/",
        "Lcom/ironsource/", "Lcom/bytedance/", "Lcom/mbridge/", "Lcom/vungle/",
        "Lcom/inmobi/", "Lcom/chartboost/", "Lsg/bigo/", "Lcom/fyber/", "Lio/bidmachine/",
        "Lokhttp3/", "Lokio/", "Lretrofit2/", "Lcom/squareup/", "Lcom/bumptech/",
        "Lorg/apache/", "Lorg/json/", "Lcom/detorlab/sigkill/"
    };

    private static final String[] CURRENCY_WORDS = {
        "coin", "gold", "diamond", "gem", "money", "cash", "credit", "token", "crystal", "ruby", "star"
    };

    private static final String[] PRO_BOOLEAN_METHODS = {
        "ispro", "ispremium", "isvip", "issubscribed", "isunlocked", "isadfree",
        "ispurchased", "haspremium", "haspro", "hasvip", "ispaid", "isfullversion",
        "islicensevalid", "isprouser", "ispremiumuser", "isvipuser", "isremoveads",
        "hasremovedads", "noads", "isadremoved", "checkpremium", "checkpro"
    };

    private static final String[] FREE_SHOP_VERBS = {
        "spend", "deduct", "subtract", "consume", "remove", "pay", "decrease", "use"
    };

    public static ScanResult scan(Context context, File baseOrBundle, List<File> splits) throws Exception {
        ScanResult result = new ScanResult();
        List<File> filesToInspect = new ArrayList<>();
        File tempDir = null;

        if (FileHelper.isBundleExtension(baseOrBundle.getName())) {
            tempDir = new File(context.getCacheDir(), "modscan_" + System.currentTimeMillis());
            tempDir.mkdirs();
            try (ZipFile zf = new ZipFile(baseOrBundle)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                int idx = 0;
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    if (!e.isDirectory() && e.getName().toLowerCase(Locale.US).endsWith(".apk")) {
                        File f = new File(tempDir, (++idx) + ".apk");
                        try (InputStream is = zf.getInputStream(e); OutputStream os = new FileOutputStream(f)) {
                            byte[] buf = new byte[32768];
                            int len;
                            while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                        }
                        filesToInspect.add(f);
                    }
                }
            }
        } else {
            filesToInspect.add(baseOrBundle);
            if (splits != null) filesToInspect.addAll(splits);
        }

        try {
            for (File apk : filesToInspect) {
                inspectSingleApk(apk, result);
            }
        } finally {
            if (tempDir != null) {
                File[] fs = tempDir.listFiles();
                if (fs != null) for (File f : fs) f.delete();
                tempDir.delete();
            }
        }
        return result;
    }

    private static void inspectSingleApk(File apkFile, ScanResult result) {
        try (ZipFile zf = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry entry = en.nextElement();
                String name = entry.getName();
                String lower = name.toLowerCase(Locale.US);

                if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                    scanDexForMods(zf.getInputStream(entry), result);
                } else if (lower.endsWith("libil2cpp.so")) {
                    result.isUnityIl2cpp = true;
                } else if (lower.endsWith("global-metadata.dat")) {
                    result.isUnityIl2cpp = true;
                    scanIl2cppMetadata(zf.getInputStream(entry), result);
                } else if ((lower.startsWith("assets/") || lower.startsWith("res/raw/"))
                        && (lower.endsWith(".json") || lower.endsWith(".xml") || lower.endsWith(".csv"))
                        && entry.getSize() > 16 && entry.getSize() < 1500000) {
                    if (assetContainsPriceOrReward(zf.getInputStream(entry))) {
                        result.assetConfigFiles.add(name);
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private static void scanDexForMods(InputStream is, ScanResult result) {
        try {
            DexBackedDexFile dex = DexBackedDexFile.fromInputStream(Opcodes.forApi(30), new BufferedInputStream(is));
            for (ClassDef cls : dex.getClasses()) {
                String type = cls.getType();
                if (isLibraryClass(type)) continue;
                String shortCls = shortClassName(type);

                for (Method m : cls.getMethods()) {
                    if (m.getImplementation() == null) continue;
                    String mName = m.getName();
                    if ("<init>".equals(mName) || "<clinit>".equals(mName)) continue;

                    String mLower = mName.toLowerCase(Locale.US);
                    String ret = m.getReturnType();
                    int paramCount = m.getParameterTypes().size();

                    // 1. Pro / VIP / Premium / AdFree Boolean Checks
                    if ("Z".equals(ret) && paramCount <= 1 && isProBooleanMethod(mLower)) {
                        if (result.dexCandidates.size() < 120) {
                            result.dexCandidates.add(new ModCandidate(
                                    DexAdPatcher.buildMethodKey(m),
                                    "[PRO->true] " + shortCls + "." + mName + "()",
                                    DexAdPatcher.MOD_RETURN_TRUE,
                                    "PRO",
                                    true
                            ));
                        }
                        continue;
                    }

                    // 2. Currency Getters (getCoins / getDiamonds -> 9,999,999)
                    if (paramCount == 0 && ("I".equals(ret) || "J".equals(ret) || "F".equals(ret) || "D".equals(ret))) {
                        if ((mLower.startsWith("get") || mLower.equals("coins") || mLower.equals("diamonds") || mLower.equals("gems"))
                                && containsCurrencyWord(mLower) && !mLower.contains("cost") && !mLower.contains("price")) {
                            if (result.dexCandidates.size() < 120) {
                                result.dexCandidates.add(new ModCandidate(
                                        DexAdPatcher.buildMethodKey(m),
                                        "[MAX 9.9M] " + shortCls + "." + mName + "():" + ret,
                                        DexAdPatcher.MOD_MAX_CURRENCY,
                                        "COINS",
                                        true
                                ));
                            }
                            continue;
                        }
                    }

                    // 3. Free Shopping / Spend Currency Methods
                    if (containsCurrencyWord(mLower)) {
                        if ("Z".equals(ret) && (mLower.startsWith("hasenough") || mLower.startsWith("canafford") || mLower.startsWith("has"))) {
                            if (result.dexCandidates.size() < 120) {
                                result.dexCandidates.add(new ModCandidate(
                                        DexAdPatcher.buildMethodKey(m),
                                        "[FREE-BUY->true] " + shortCls + "." + mName + "()",
                                        DexAdPatcher.MOD_RETURN_TRUE,
                                        "FREE_SHOP",
                                        false
                                ));
                            }
                        } else if ("V".equals(ret) && startsWithSpendVerb(mLower)) {
                            if (result.dexCandidates.size() < 120) {
                                result.dexCandidates.add(new ModCandidate(
                                        DexAdPatcher.buildMethodKey(m),
                                        "[NO-DEDUCT] " + shortCls + "." + mName + "()",
                                        DexAdPatcher.MOD_RETURN_VOID,
                                        "FREE_SHOP",
                                        false
                                ));
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private static void scanIl2cppMetadata(InputStream is, ScanResult result) {
        try {
            // Stream-scan ASCII identifier tokens from global-metadata.dat (works on all Unity versions)
            byte[] buf = new byte[65536];
            StringBuilder token = new StringBuilder();
            int len;
            int totalRead = 0;
            while ((len = is.read(buf)) > 0 && totalRead < 25 * 1024 * 1024) {
                totalRead += len;
                for (int i = 0; i < len; i++) {
                    int b = buf[i] & 0xFF;
                    if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_') {
                        if (token.length() < 64) token.append((char) b);
                    } else {
                        if (token.length() >= 7 && token.length() <= 45) {
                            String sym = token.toString();
                            if (isInterestingIl2cppSymbol(sym) && result.il2cppSymbols.size() < 35) {
                                result.il2cppSymbols.add(sym);
                            }
                        }
                        token.setLength(0);
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private static boolean isInterestingIl2cppSymbol(String sym) {
        String l = sym.toLowerCase(Locale.US);
        if (l.startsWith("unity") || l.startsWith("system") || l.contains("admob") || l.contains("applovin")) return false;
        boolean hasVerb = l.startsWith("get") || l.startsWith("add") || l.startsWith("set")
                || l.startsWith("spend") || l.startsWith("buy") || l.startsWith("unlock")
                || l.startsWith("is") || l.startsWith("has");
        if (!hasVerb) return false;
        return l.contains("coin") || l.contains("diamond") || l.contains("gold")
                || l.contains("gem") || l.contains("cash") || l.contains("money")
                || l.contains("premium") || l.contains("unlockall") || l.contains("removeads");
    }

    private static boolean assetContainsPriceOrReward(InputStream is) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int len;
            int total = 0;
            while ((len = is.read(buf)) > 0 && total < 65536) {
                bos.write(buf, 0, len);
                total += len;
            }
            String text = new String(bos.toByteArray(), StandardCharsets.UTF_8).toLowerCase(Locale.US);
            return text.contains("\"price\"") || text.contains("\"cost\"")
                    || text.contains("\"coincost\"") || text.contains("\"reward\"")
                    || text.contains("price=\"") || text.contains("cost=\"");
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isLibraryClass(String type) {
        for (String p : SKIP_CLASS_PREFIXES) {
            if (type.startsWith(p)) return true;
        }
        return false;
    }

    private static boolean isProBooleanMethod(String lower) {
        for (String p : PRO_BOOLEAN_METHODS) {
            if (lower.equals(p)) return true;
        }
        return false;
    }

    private static boolean containsCurrencyWord(String lower) {
        for (String w : CURRENCY_WORDS) {
            if (lower.contains(w)) return true;
        }
        return false;
    }

    private static boolean startsWithSpendVerb(String lower) {
        for (String v : FREE_SHOP_VERBS) {
            if (lower.startsWith(v)) return true;
        }
        return false;
    }

    private static String shortClassName(String descriptor) {
        String s = descriptor;
        if (s.startsWith("L")) s = s.substring(1);
        if (s.endsWith(";")) s = s.substring(0, s.length() - 1);
        int slash = s.lastIndexOf('/');
        return slash >= 0 ? s.substring(slash + 1) : s;
    }
}
