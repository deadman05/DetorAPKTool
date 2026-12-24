package com.detorlab.apktool.engine;

import android.content.Context;

import com.detorlab.apktool.util.FileHelper;

import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.MethodImplementation;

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
 * v4.0 Ultra Smart Mod Scanner:
 *  - Strict Billing / IAP / Purchase Loop Shield (tracks blocked traps!)
 *  - Player-Only God Mode + Bot-Safe Runtime Guard Detection
 *  - Unlimited Coins / Gems / Free-Shop Scanner
 *  - Unlimited Ammo / Fuel / Nitro / Energy Scanner (Player-Only / Bot-Safe)
 *  - Pro / VIP / Ad-Free Boolean Unlock Scanner
 *  - Unity IL2CPP global-metadata.dat Symbol Extractor
 */
public class SmartModScanner {

    public static final String CAT_GOD_PLAYER = "GOD_PLAYER";
    public static final String CAT_GOD_GUARDED = "GOD_GUARDED";
    public static final String CAT_AMMO_FUEL = "AMMO_FUEL";
    public static final String CAT_COINS = "COINS";
    public static final String CAT_FREE_SHOP = "FREE_SHOP";
    public static final String CAT_PRO = "PRO";
    public static final String CAT_IAP_ONESHOT = "IAP_ONESHOT";

    public static class ModCandidate {
        public final String methodKey;
        public final String shortLabel;
        public final String modAction;
        public final String guardSpec;
        public final String category;
        public boolean selected;

        public ModCandidate(String methodKey, String shortLabel, String modAction, String guardSpec, String category, boolean selected) {
            this.methodKey = methodKey;
            this.shortLabel = shortLabel;
            this.modAction = modAction;
            this.guardSpec = guardSpec;
            this.category = category;
            this.selected = selected;
        }
    }

    public static class ScanResult {
        public final List<ModCandidate> dexCandidates = new ArrayList<>();
        public final List<ModCandidate> iapCandidates = new ArrayList<>();
        public final List<String> assetConfigFiles = new ArrayList<>();
        public boolean isUnityIl2cpp = false;
        public final Set<String> il2cppSymbols = new LinkedHashSet<>();
        public int billingTrapsBlocked = 0;

        public String formatIl2cppReport(String appName) {
            StringBuilder sb = new StringBuilder();
            sb.append("=== DETOR APK TOOL v4.0 — UNITY IL2CPP SYMBOL REPORT ===\n");
            sb.append("App: ").append(appName).append("\n");
            sb.append("Detected Symbols: ").append(il2cppSymbols.size()).append("\n");
            sb.append("--------------------------------------------------------\n");
            for (String s : il2cppSymbols) {
                sb.append("• ").append(s).append("\n");
            }
            return sb.toString();
        }
    }

    private static final String[] SKIP_CLASS_PREFIXES = {
        "Landroidx/", "Landroid/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Ljavax/",
        "Lcom/google/", "Lcom/android/billingclient/", "Lcom/android/vending/",
        "Lgatewayprotocol/", "Lcom/facebook/", "Lcom/applovin/", "Lcom/unity3d/",
        "Lcom/ironsource/", "Lcom/bytedance/", "Lcom/mbridge/", "Lcom/vungle/",
        "Lcom/inmobi/", "Lcom/chartboost/", "Lsg/bigo/", "Lcom/fyber/", "Lio/bidmachine/",
        "Lcom/amazon/", "Lcom/huawei/", "Lcom/appsflyer/", "Lcom/adjust/",
        "Lcom/onesignal/", "Lcom/singular/", "Lcom/braze/", "Lio/sentry/",
        "Lokhttp3/", "Lokio/", "Lretrofit2/", "Lcom/squareup/", "Lcom/bumptech/",
        "Lorg/apache/", "Lorg/json/", "Lcom/detorlab/sigkill/"
    };

    // STRICT Billing/Purchase Shield — blocks infinite "Purchase complete" popup loops!
    private static final String[] BILLING_CLASS_KEYWORDS = {
        "billing", "purchase", "iab", "iap", "inapp", "vending", "receipt",
        "transaction", "sku", "storekit", "playstore", "checkout", "order",
        "offer", "bundle", "paywall", "payment", "market", "amazoniap", "huaweiiap",
        "inventory", "shopdialog", "product", "subscription", "billingclient"
    };

    private static final String[] BILLING_METHOD_KEYWORDS = {
        "purchase", "billing", "consume", "pending", "receipt", "acknowledge",
        "restore", "order", "sku", "transaction", "rewarded", "iap", "iab",
        "offer", "claim", "grant", "deliver", "verify", "dialog", "popup",
        "alert", "toast", "notify", "complete", "callback", "listener",
        "pack", "bundle", "payment", "paywall", "checkout", "product"
    };

    private static final String[] ENEMY_BOT_CLASS_KEYWORDS = {
        "enemy", "enemies", "bot", "bots", "npc", "mob", "mobs", "boss", "zombie",
        "monster", "opponent", "rival", "computer", "cpu", "aiplayer", "aichar",
        "aicontroller", "aicar", "aivehicle", "alien", "villain", "creep", "minion",
        "turret", "obstacle", "hazard", "trap", "bullet", "projectile", "missile"
    };

    private static final String[] PLAYER_EXCLUSIVE_CLASS_KEYWORDS = {
        "player", "hero", "protagonist", "localplayer", "myplayer", "userplayer",
        "mainchar", "mainplayer", "driver", "avatar", "survivor", "selfplayer"
    };

    private static final String[] POS_GUARD_METHODS = {
        "isplayer", "islocalplayer", "ishuman", "ishero", "ismainplayer",
        "isuser", "isplayercontrolled", "iscontrolledbyplayer", "ismyplayer", "isself"
    };
    private static final String[] NEG_GUARD_METHODS = {
        "isbot", "isenemy", "isai", "iscpu", "isnpc", "iscomputer", "ismob", "isopponent", "isboss"
    };
    private static final String[] POS_GUARD_FIELDS = {
        "isplayer", "misplayer", "islocalplayer", "ishuman", "ishero",
        "isuser", "playercontrolled", "iscontrolledbyplayer", "mplayer"
    };
    private static final String[] NEG_GUARD_FIELDS = {
        "isbot", "misbot", "isenemy", "misenemy", "isai", "misai",
        "iscpu", "isnpc", "iscomputer", "menemy", "mbot"
    };

    private static final String[] DAMAGE_DEATH_VOID_METHODS = {
        "takedamage", "applydamage", "receivedamage", "ondamage", "dodamage",
        "hurt", "hit", "onhit", "damage", "damageplayer", "hurtplayer",
        "reducehealth", "decreasehealth", "losehealth", "subhealth", "deducthealth",
        "loselife", "loselives", "die", "ondeath", "ondead", "kill", "killplayer",
        "destroyplayer", "playerdie", "playerdeath", "crash", "oncrash", "explode"
    };

    private static final String[] HEALTH_GETTER_METHODS = {
        "gethealth", "gethp", "getcurrenthealth", "getcurrenthp", "getmaxhealth",
        "getmaxhp", "getplayerhealth", "getplayerhp", "getlife", "getlives",
        "getarmor", "getshield"
    };

    private static final String[] AMMO_FUEL_GETTER_METHODS = {
        "getammo", "getbullets", "getmagazine", "getclip", "getfuel", "getnitro",
        "getboost", "getenergy", "getstamina", "getmana", "getmaxfuel", "getmaxammo"
    };

    private static final String[] AMMO_FUEL_DRAIN_METHODS = {
        "consumeammo", "useammo", "spendammo", "decreaseammo", "reduceammo",
        "consumefuel", "usefuel", "drainfuel", "decreasefuel", "reducefuel",
        "usenitro", "drainnitro", "consumeenergy", "useenergy", "spendenergy",
        "consumestamina", "usestamina", "drainstamina", "usemana"
    };

    private static final String[] DEAD_BOOL_METHODS = {
        "isdead", "iskilled", "isdying", "hasdied", "isdestroyed", "isgameover", "isoutofhealth", "isoutoffuel"
    };

    private static final String[] ALIVE_GOD_BOOL_METHODS = {
        "isalive", "isinvincible", "isinvulnerable", "isgodmode", "isimmortal", "isprotected"
    };

    private static final String[] CURRENCY_WORDS = {
        "coin", "gold", "diamond", "gem", "money", "cash", "credit", "token", "crystal", "ruby", "star"
    };

    private static final String[] PRO_BOOLEAN_METHODS = {
        "ispro", "ispremium", "isvip", "issubscribed", "isunlocked", "isadfree",
        "haspremium", "haspro", "hasvip", "ispaid", "isfullversion",
        "islicensevalid", "isprouser", "ispremiumuser", "isvipuser", "isremoveads",
        "hasremovedads", "noads", "isadremoved", "checkpremium", "checkpro"
    };

    private static final String[] FREE_SHOP_VERBS = {
        "spend", "deduct", "subtract", "remove", "pay", "decrease", "use"
    };

    private static class GuardInfo {
        final String spec;
        final String label;
        final boolean isField;

        GuardInfo(String spec, String label, boolean isField) {
            this.spec = spec;
            this.label = label;
            this.isField = isField;
        }
    }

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
                        && entry.getSize() > 16 && entry.getSize() < 15 * 1024 * 1024) {
                    if (assetContainsModdableKeys(zf.getInputStream(entry))) {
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
                String clsLower = shortCls.toLowerCase(Locale.US);
                String fullClsLower = type.toLowerCase(Locale.US);

                if (containsAny(fullClsLower, BILLING_CLASS_KEYWORDS)) {
                    result.billingTrapsBlocked++;
                    for (Method bm : cls.getMethods()) {
                        if (bm.getImplementation() != null) collectBillingCandidate(cls, shortCls, bm, result);
                    }
                    continue;
                }

                boolean isEnemyOrBotClass = containsAny(clsLower, ENEMY_BOT_CLASS_KEYWORDS);
                boolean isPlayerOnlyClass = !isEnemyOrBotClass && containsAny(clsLower, PLAYER_EXCLUSIVE_CLASS_KEYWORDS);

                GuardInfo guard = null;
                if (!isPlayerOnlyClass && !isEnemyOrBotClass) {
                    guard = detectPlayerGuard(cls);
                }

                for (Method m : cls.getMethods()) {
                    MethodImplementation impl = m.getImplementation();
                    if (impl == null) continue;
                    String mName = m.getName();
                    if ("<init>".equals(mName) || "<clinit>".equals(mName)) continue;

                    String mLower = mName.toLowerCase(Locale.US);
                    if (containsAny(mLower, BILLING_METHOD_KEYWORDS)) {
                        result.billingTrapsBlocked++;
                        collectBillingCandidate(cls, shortCls, m, result);
                        continue;
                    }

                    String ret = m.getReturnType();
                    int paramCount = m.getParameterTypes().size();

                    // A. PLAYER-ONLY GOD MODE + AMMO / FUEL (Bot-Safe!)
                    if (!isEnemyOrBotClass) {
                        boolean canDirect = isPlayerOnlyClass;
                        boolean canGuarded = !isPlayerOnlyClass && (guard != null)
                                && canApplyGuardSafely(m, impl, guard.isField);

                        if (canDirect || canGuarded) {
                            String gSpec = canGuarded ? guard.spec : null;
                            String godCat = canGuarded ? CAT_GOD_GUARDED : CAT_GOD_PLAYER;
                            String tagPrefix = canGuarded ? ("[BOTSAFE " + guard.label + "] ") : "[PLAYER] ";

                            if ("V".equals(ret) && paramCount <= 3 && matchesExactOrSuffix(mLower, DAMAGE_DEATH_VOID_METHODS)) {
                                addCandidate(result, new ModCandidate(
                                        DexAdPatcher.buildMethodKey(m),
                                        tagPrefix + shortCls + "." + mName + "() -> NoDmg/NoDeath",
                                        DexAdPatcher.MOD_RETURN_VOID, gSpec, godCat, false));
                                continue;
                            }
                            if (paramCount == 0 && ("I".equals(ret) || "J".equals(ret) || "F".equals(ret) || "D".equals(ret))
                                    && matchesExactOrSuffix(mLower, HEALTH_GETTER_METHODS)) {
                                addCandidate(result, new ModCandidate(
                                        DexAdPatcher.buildMethodKey(m),
                                        tagPrefix + shortCls + "." + mName + "() -> MaxHP",
                                        DexAdPatcher.MOD_MAX_HEALTH, gSpec, godCat, false));
                                continue;
                            }
                            if ("Z".equals(ret) && paramCount == 0 && matchesExactOrSuffix(mLower, DEAD_BOOL_METHODS)) {
                                addCandidate(result, new ModCandidate(
                                        DexAdPatcher.buildMethodKey(m),
                                        tagPrefix + shortCls + "." + mName + "() -> false",
                                        DexAdPatcher.MOD_RETURN_FALSE, gSpec, godCat, false));
                                continue;
                            }
                            if ("Z".equals(ret) && paramCount == 0 && matchesExactOrSuffix(mLower, ALIVE_GOD_BOOL_METHODS)) {
                                addCandidate(result, new ModCandidate(
                                        DexAdPatcher.buildMethodKey(m),
                                        tagPrefix + shortCls + "." + mName + "() -> true",
                                        DexAdPatcher.MOD_RETURN_TRUE, gSpec, godCat, false));
                                continue;
                            }

                            // Unlimited Ammo / Fuel / Nitro / Energy
                            if (paramCount == 0 && ("I".equals(ret) || "J".equals(ret) || "F".equals(ret) || "D".equals(ret))
                                    && matchesExactOrSuffix(mLower, AMMO_FUEL_GETTER_METHODS)) {
                                addCandidate(result, new ModCandidate(
                                        DexAdPatcher.buildMethodKey(m),
                                        "[AMMO/FUEL] " + shortCls + "." + mName + "() -> Max",
                                        DexAdPatcher.MOD_MAX_HEALTH, gSpec, CAT_AMMO_FUEL, false));
                                continue;
                            }
                            if ("V".equals(ret) && paramCount <= 2 && matchesExactOrSuffix(mLower, AMMO_FUEL_DRAIN_METHODS)) {
                                addCandidate(result, new ModCandidate(
                                        DexAdPatcher.buildMethodKey(m),
                                        "[NO-DRAIN] " + shortCls + "." + mName + "()",
                                        DexAdPatcher.MOD_RETURN_VOID, gSpec, CAT_AMMO_FUEL, false));
                                continue;
                            }
                        }
                    }

                    // B. PRO / VIP / AD-FREE BOOLEAN UNLOCKS (Billing-Safe)
                    if ("Z".equals(ret) && paramCount <= 1 && isExactMatch(mLower, PRO_BOOLEAN_METHODS)) {
                        addCandidate(result, new ModCandidate(
                                DexAdPatcher.buildMethodKey(m),
                                "[PRO->true] " + shortCls + "." + mName + "()",
                                DexAdPatcher.MOD_RETURN_TRUE, null, CAT_PRO, false));
                        continue;
                    }

                    // C. UNLIMITED COINS / GEMS & FREE SHOPPING (Billing-Safe)
                    if (paramCount == 0 && ("I".equals(ret) || "J".equals(ret) || "F".equals(ret) || "D".equals(ret))) {
                        if ((mLower.startsWith("get") || mLower.equals("coins") || mLower.equals("diamonds") || mLower.equals("gems"))
                                && containsAny(mLower, CURRENCY_WORDS)
                                && !mLower.contains("cost") && !mLower.contains("price") && !mLower.contains("reward")) {
                            addCandidate(result, new ModCandidate(
                                    DexAdPatcher.buildMethodKey(m),
                                    "[COINS] " + shortCls + "." + mName + "():" + ret,
                                    DexAdPatcher.MOD_MAX_CURRENCY, null, CAT_COINS, false));
                            continue;
                        }
                    }

                    if (containsAny(mLower, CURRENCY_WORDS)) {
                        if ("Z".equals(ret) && (mLower.startsWith("hasenough") || mLower.startsWith("canafford"))) {
                            addCandidate(result, new ModCandidate(
                                    DexAdPatcher.buildMethodKey(m),
                                    "[FREE-BUY] " + shortCls + "." + mName + "() -> true",
                                    DexAdPatcher.MOD_RETURN_TRUE, null, CAT_FREE_SHOP, false));
                        } else if ("V".equals(ret) && startsWithAny(mLower, FREE_SHOP_VERBS)) {
                            addCandidate(result, new ModCandidate(
                                    DexAdPatcher.buildMethodKey(m),
                                    "[NO-DEDUCT] " + shortCls + "." + mName + "()",
                                    DexAdPatcher.MOD_RETURN_VOID, null, CAT_FREE_SHOP, false));
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private static GuardInfo detectPlayerGuard(ClassDef cls) {
        String type = cls.getType();
        for (Method m : cls.getMethods()) {
            if (AccessFlags.STATIC.isSet(m.getAccessFlags()) || AccessFlags.PRIVATE.isSet(m.getAccessFlags())) continue;
            if (!"Z".equals(m.getReturnType()) || !m.getParameterTypes().isEmpty()) continue;
            String ml = m.getName().toLowerCase(Locale.US);
            if (isExactMatch(ml, POS_GUARD_METHODS)) return new GuardInfo("METHOD_POS|" + type + "|" + m.getName(), m.getName() + "()", false);
            if (isExactMatch(ml, NEG_GUARD_METHODS)) return new GuardInfo("METHOD_NEG|" + type + "|" + m.getName(), "!" + m.getName() + "()", false);
        }
        for (Field f : cls.getInstanceFields()) {
            if (!"Z".equals(f.getType())) continue;
            String fl = f.getName().toLowerCase(Locale.US);
            if (isExactMatch(fl, POS_GUARD_FIELDS)) return new GuardInfo("FIELD_POS|" + type + "|" + f.getName(), f.getName(), true);
            if (isExactMatch(fl, NEG_GUARD_FIELDS)) return new GuardInfo("FIELD_NEG|" + type + "|" + f.getName(), "!" + f.getName(), true);
        }
        return null;
    }

    private static boolean canApplyGuardSafely(Method method, MethodImplementation impl, boolean isFieldGuard) {
        if (AccessFlags.STATIC.isSet(method.getAccessFlags())) return false;
        int paramRegs = 1;
        for (CharSequence p : method.getParameterTypes()) {
            char c = p.charAt(0);
            paramRegs += (c == 'J' || c == 'D') ? 2 : 1;
        }
        int localRegs = impl.getRegisterCount() - paramRegs;
        String ret = method.getReturnType();
        int neededLocals = ("J".equals(ret) || "D".equals(ret)) ? 2 : 1;
        if (localRegs < neededLocals) return false;
        int p0 = impl.getRegisterCount() - paramRegs;
        if (isFieldGuard && p0 > 15) return false;
        return impl.getInstructions().iterator().hasNext();
    }

    private static void addCandidate(ScanResult result, ModCandidate c) {
        if (result.dexCandidates.size() < 200) result.dexCandidates.add(c);
    }

    private static void addIapCandidate(ScanResult result, ModCandidate c) {
        if (result.iapCandidates.size() >= 150) return;
        for (ModCandidate existing : result.iapCandidates) {
            if (existing.methodKey.equals(c.methodKey)) return;
        }
        result.iapCandidates.add(c);
    }

    private static final String[] IAP_JUNK_CLASS_HINTS = {
        "outerclass", "staticdeviceinfo", "nativeconfiguration", "transactionevent",
        "productdetails", "skudetails", "purchasehistory", "pricingphase",
        "installmentplan", "onetimepurchase", "protobuf", "billingclient"
    };

    private static final String[] IAP_JUNK_METHOD_HINTS = {
        "micros", "billingcycle", "packagescount", "datacount", "buildproduct",
        "stillgoingon", "promotionproduction", "maximumquantity", "remainingquantity",
        "paymentscount", "discountamount", "price", "cost", "hashcode", "serializedsize"
    };

    private static void collectBillingCandidate(ClassDef cls, String shortCls, Method m, ScanResult result) {
        String mName = m.getName();
        if ("<init>".equals(mName) || "<clinit>".equals(mName)) return;
        String clsL = shortCls.toLowerCase(Locale.US);
        if (containsAny(clsL, IAP_JUNK_CLASS_HINTS)) return;

        String ml = mName.toLowerCase(Locale.US);
        if (containsAny(ml, IAP_JUNK_METHOD_HINTS)) return;

        String ret = m.getReturnType();
        int params = m.getParameterTypes().size();

        // Direct Free Shop Purchase Hook: StartPurchase(String sku) -> credits coins/gems for FREE!
        if ("V".equals(ret) && params == 1
                && "Ljava/lang/String;".contentEquals(m.getParameterTypes().get(0))
                && ("startpurchase".equals(ml) || "launchpurchase".equals(ml) || "purchaseproduct".equals(ml) || "buyproduct".equals(ml))) {
            addIapCandidate(result, new ModCandidate(
                    DexAdPatcher.buildMethodKey(m),
                    "[FREE-SHOP] " + shortCls + "." + mName + "(sku) -> Free Buy",
                    DexAdPatcher.MOD_FREE_SHOP_PURCHASE, null, CAT_IAP_ONESHOT, false));
            return;
        }

        if (params == 0 && ("I".equals(ret) || "J".equals(ret) || "F".equals(ret) || "D".equals(ret))) {
            if (containsAny(ml, CURRENCY_WORDS)) {
                // Clean game IAP currency bridge (e.g. getIAPCoins / getIAPGems) -> SAFE ONE-SHOT GRANT!
                addIapCandidate(result, new ModCandidate(
                        DexAdPatcher.buildMethodKey(m),
                        "[1-SHOT] " + shortCls + "." + mName + "():" + ret,
                        DexAdPatcher.MOD_ONESHOT_CURRENCY, null, CAT_IAP_ONESHOT, false));
            } else if (ml.contains("amount") || ml.contains("balance")) {
                addIapCandidate(result, new ModCandidate(
                        DexAdPatcher.buildMethodKey(m),
                        "[1-SHOT] " + shortCls + "." + mName + "():" + ret,
                        DexAdPatcher.MOD_ONESHOT_CURRENCY, null, CAT_COINS, false));
            }
        } else if ("Z".equals(ret) && params <= 1
                && (ml.contains("owned") || ml.contains("unlock")
                || ml.contains("pro") || ml.contains("vip") || ml.contains("adfree")
                || ml.contains("noads") || ml.contains("premium") || ml.contains("paid") || ml.contains("bought"))) {
            addIapCandidate(result, new ModCandidate(
                    DexAdPatcher.buildMethodKey(m),
                    "[IAP-TRUE] " + shortCls + "." + mName + "() -> true",
                    DexAdPatcher.MOD_RETURN_TRUE, null, CAT_PRO, false));
        }
    }

    private static void scanIl2cppMetadata(InputStream is, ScanResult result) {
        try {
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
                            if (isInterestingIl2cppSymbol(sym) && result.il2cppSymbols.size() < 80) {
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
        if (l.contains("enemy") || l.contains("bot") || l.contains("npc")) return false;
        boolean hasVerb = l.startsWith("get") || l.startsWith("add") || l.startsWith("set")
                || l.startsWith("take") || l.startsWith("player") || l.startsWith("spend")
                || l.startsWith("unlock") || l.startsWith("is") || l.startsWith("has");
        if (!hasVerb) return false;
        return l.contains("health") || l.contains("damage") || l.contains("invincible")
                || l.contains("godmode") || l.contains("playerdie") || l.contains("fuel")
                || l.contains("ammo") || l.contains("speed") || l.contains("coin")
                || l.contains("diamond") || l.contains("gold") || l.contains("gem")
                || l.contains("premium") || l.contains("unlockall");
    }

    private static boolean assetContainsModdableKeys(InputStream is) {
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
                    || text.contains("\"playerhealth\"") || text.contains("\"playerhp\"")
                    || text.contains("\"herohealth\"") || text.contains("price=\"");
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isLibraryClass(String type) {
        for (String p : SKIP_CLASS_PREFIXES) if (type.startsWith(p)) return true;
        return false;
    }

    private static boolean isExactMatch(String val, String[] list) {
        for (String s : list) if (val.equals(s)) return true;
        return false;
    }

    private static boolean matchesExactOrSuffix(String val, String[] list) {
        for (String s : list) if (val.equals(s) || val.endsWith(s)) return true;
        return false;
    }

    private static boolean containsAny(String val, String[] list) {
        for (String s : list) if (val.contains(s)) return true;
        return false;
    }

    private static boolean startsWithAny(String val, String[] list) {
        for (String s : list) if (val.startsWith(s)) return true;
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
