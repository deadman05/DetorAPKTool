package com.detorlab.apktool.engine;

import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.DexFileFactory;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.builder.Label;
import org.jf.dexlib2.builder.MutableMethodImplementation;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31i;
import org.jf.dexlib2.builder.instruction.BuilderInstruction3rc;
import org.jf.dexlib2.builder.instruction.BuilderInstruction51l;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.MethodImplementation;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.formats.Instruction21c;
import org.jf.dexlib2.iface.instruction.formats.Instruction21s;
import org.jf.dexlib2.iface.instruction.formats.Instruction31c;
import org.jf.dexlib2.iface.instruction.formats.Instruction31i;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.Reference;
import org.jf.dexlib2.iface.reference.StringReference;
import org.jf.dexlib2.iface.value.EncodedValue;
import org.jf.dexlib2.iface.value.StringEncodedValue;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.immutable.ImmutableMethod;
import org.jf.dexlib2.immutable.ImmutableMethodImplementation;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction10x;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction11n;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction11x;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction21c;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction21s;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction22x;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction31c;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction31i;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction3rc;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction51l;
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference;
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference;
import org.jf.dexlib2.immutable.reference.ImmutableStringReference;
import org.jf.dexlib2.immutable.value.ImmutableStringEncodedValue;
import org.jf.dexlib2.rewriter.ClassDefRewriter;
import org.jf.dexlib2.rewriter.DexRewriter;
import org.jf.dexlib2.rewriter.EncodedValueRewriter;
import org.jf.dexlib2.rewriter.InstructionRewriter;
import org.jf.dexlib2.rewriter.MethodRewriter;
import org.jf.dexlib2.rewriter.Rewriter;
import org.jf.dexlib2.rewriter.RewriterModule;
import org.jf.dexlib2.rewriter.Rewriters;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public class DexAdPatcher {

    public static final String MOD_MAX_CURRENCY = "MAX_CURRENCY";
    public static final String MOD_ONESHOT_CURRENCY = "ONESHOT_CURRENCY";
    public static final String MOD_FREE_SHOP_PURCHASE = "FREE_SHOP_PURCHASE";
    public static final String MOD_MAX_HEALTH = "MAX_HEALTH";
    public static final String MOD_RETURN_TRUE = "RETURN_TRUE";
    public static final String MOD_RETURN_FALSE = "RETURN_FALSE";
    public static final String MOD_RETURN_VOID = "RETURN_VOID";
    public static final String MOD_CUSTOM_NUMBER = "CUSTOM_NUMBER";

    public static class PatchOptions {
        public boolean mergeUniversalApk = true;
        public boolean killSignature = true;
        public boolean stubAdSdks = true;
        public boolean neutralizeAdUrls = true;
        public boolean disableManifestAds = true;
        public boolean removeTelegramPopups = true;
        public boolean bypassSslPinning = false;
        public boolean bypassRootCheck = false;
        public boolean disableForceUpdate = false;
        public boolean stripUnusedAbis = false;
        public boolean bypassFlagSecure = false;
        public boolean forceAllowBackup = false;
        public boolean forceDebuggable = false;
        public boolean alignAndSign = true;

        // v4.0 Ultra Custom Values & Brand Toast
        public int customCoinValue = 9999999;
        public int customHealthValue = 999999;
        public String customToastMsg = null;

        // Smart Modder & Quick Editor fields
        public boolean zeroAssetPrices = false;
        public boolean boostAssetRewards = false;
        public boolean boostPlayerAssetHealth = false;
        public boolean injectMemScanner = false;
        public boolean buildFloatingModMenu = false;
        public String modMenuTitle = "Detor Mod Menu • @DetorLab";
        public String modMenuAuthor = "@DetorLab";
        public String modMenuAccentHex = "#10B981";
        public boolean modMenuIncludeRamScanner = true;
        public boolean bypassAntiDebug = false;
        public String newAppName = null;
        public String newPackageName = null;
        public String newVersionName = null;
        public int newVersionCode = -1;
        public String customIconPath = null;
        public final Set<String> removePermissions = new HashSet<>();
        public final Map<String, String> customStringReplacements = new LinkedHashMap<>();
        public final Map<String, String> customMethodMods = new HashMap<>();
        public final Map<String, String> customMethodGuards = new HashMap<>();
        public final List<ElfArm64Patcher.NativePatchRule> nativePatches = new ArrayList<>();
        public final Map<String, byte[]> customAssetOverrides = new LinkedHashMap<>();
        public final Set<String> deletedEntryPaths = new HashSet<>();
        public final Map<String, String> customMethodReturnValues = new HashMap<>();
        public final Set<String> excludedAdSdkPrefixes = new HashSet<>();
        public final Set<String> customBlockedAdHosts = new HashSet<>();

        // Internal
        public String unfinalClassDescriptor = null;

        public boolean needsRuntimeHelperDex() {
            if (injectMemScanner || buildFloatingModMenu) return true;
            for (String act : customMethodMods.values()) {
                if (MOD_ONESHOT_CURRENCY.equals(act) || MOD_FREE_SHOP_PURCHASE.equals(act)) return true;
            }
            return false;
        }

        public boolean anyDexPatchEnabled() {
            return stubAdSdks || neutralizeAdUrls || removeTelegramPopups
                    || bypassSslPinning || bypassRootCheck || disableForceUpdate
                    || bypassFlagSecure
                    || bypassAntiDebug
                    || !customStringReplacements.isEmpty()
                    || !customBlockedAdHosts.isEmpty()
                    || !customMethodMods.isEmpty()
                    || (unfinalClassDescriptor != null);
        }
    }

    public static class DexStats {
        public int stubbedAdMethods = 0;
        public int stubbedTelegramPopups = 0;
        public int neutralizedStrings = 0;
        public int flagSecureBypassed = 0;
        public int sslPinningBypassed = 0;
        public int rootChecksBypassed = 0;
        public int updateChecksDisabled = 0;
        public int customMethodsPatched = 0;
        public int guardedGodModePatched = 0;
        public int customStringsReplaced = 0;
        public boolean unfinaledAppClass = false;
        public boolean modified = false;
    }

    private static final Pattern ADMOB_UNIT_PATTERN =
            Pattern.compile("ca-app-pub-\\d{10,20}/\\d{6,15}");

    public static final String[][] AD_SDK_GROUPS = {
        {"Google AdMob / GMS Ads", "Lcom/google/android/gms/ads/,Lcom/google/unity/ads/,Lcom/google/ads/"},
        {"Unity Ads & Mediation", "Lcom/unity3d/services/,Lcom/unity3d/ads/,Lcom/unity3d/mediation/"},
        {"AppLovin MAX", "Lcom/applovin/"},
        {"Meta / Facebook Audience", "Lcom/facebook/ads/"},
        {"IronSource / LevelPlay", "Lcom/ironsource/"},
        {"StartApp / Start.io", "Lcom/startapp/sdk/ads/"},
        {"Pangle / ByteDance", "Lcom/bytedance/sdk/openadsdk/,Lcom/pgl/ssdk/"},
        {"Vungle / Liftoff", "Lcom/vungle/"},
        {"InMobi Ads", "Lcom/inmobi/"},
        {"Mintegral / MBridge", "Lcom/mbridge/msdk/"},
        {"Chartboost", "Lcom/chartboost/"},
        {"Bigo Ads", "Lsg/bigo/ads/"},
        {"Moloco SDK", "Lcom/moloco/sdk/"},
        {"Tapjoy / AdColony / Fyber", "Lcom/tapjoy/,Lcom/adcolony/,Lcom/fyber/,Lcom/digitalturbine/"},
        {"Yandex / Appodeal / BidMachine", "Lcom/yandex/mobile/ads/,Lcom/appodeal/,Lio/bidmachine/,Lcom/cleversolutions/,Lcom/cas/"},
        {"Other Ad Networks (Huawei/Amazon/Smaato/Ogury/Criteo)", "Lcom/huawei/hms/ads/,Lcom/anythink/,Lcom/tradplus/,Lcom/amazon/device/ads/,Lcom/amazon/aps/ads/,Lcom/smaato/sdk/,Lcom/ogury/,Lcom/my/target/,Lcom/criteo/publisher/,Lnet/pubnative/,Lcom/wortise/ads/,Lcom/kidoz/,Lcom/pollfish/"}
    };

    private static final String[] AD_CLASS_PREFIXES = {
        "Lcom/google/android/gms/ads/", "Lcom/google/unity/ads/", "Lcom/google/ads/",
        "Lcom/unity3d/services/", "Lcom/unity3d/ads/", "Lcom/unity3d/mediation/",
        "Lcom/applovin/", "Lcom/facebook/ads/", "Lcom/ironsource/", "Lcom/startapp/sdk/ads/",
        "Lcom/bytedance/sdk/openadsdk/", "Lcom/pgl/ssdk/", "Lcom/vungle/", "Lcom/chartboost/",
        "Lcom/inmobi/", "Lcom/mbridge/msdk/", "Lcom/tapjoy/", "Lcom/yandex/mobile/ads/",
        "Lcom/adcolony/", "Lcom/huawei/hms/ads/", "Lcom/cleversolutions/", "Lcom/cas/",
        "Lcom/appodeal/", "Lsg/bigo/ads/", "Lcom/fyber/", "Lcom/digitalturbine/",
        "Lio/bidmachine/", "Lcom/moloco/sdk/", "Lcom/anythink/", "Lcom/tradplus/",
        "Lcom/amazon/device/ads/", "Lcom/amazon/aps/ads/", "Lcom/smaato/sdk/",
        "Lcom/ogury/", "Lcom/my/target/", "Lcom/criteo/publisher/", "Lnet/pubnative/",
        "Lcom/wortise/ads/", "Lcom/kidoz/", "Lcom/pollfish/"
    };

    private static final Set<String> EXACT_AD_METHODS = new HashSet<>(Arrays.asList(
        "loadAd", "loadAds", "load", "show", "showAd", "showAds",
        "showInterstitial", "showInterstitialAd", "showRewarded", "showRewardedAd",
        "showBanner", "showBannerAd", "loadInterstitial", "loadInterstitialAd",
        "loadRewarded", "loadRewardedAd", "loadBanner", "loadBannerAd",
        "loadNativeAd", "loadAppOpenAd", "showAppOpenAd", "requestAd", "fetchAd",
        "preload", "preloadAd", "startAutoRefresh", "display", "displayAd",
        "initialize", "init", "initSdk", "initializeSdk",
        "isLoaded", "isReady", "isAdReady", "hasAd", "canShow",
        "isInterstitialReady", "isRewardedVideoAvailable"
    ));

    private static final String[] AD_METHOD_SUBSTRINGS = {
        "loadad", "showad", "interstitial", "rewarded", "appopen",
        "nativead", "banner", "requestad", "fetchad", "preloadad", "adrequest"
    };

    private static final Set<String> SAFE_SKIP_METHODS = new HashSet<>(Arrays.asList(
        "<init>", "<clinit>", "destroy", "onDestroy", "dispose", "close",
        "pause", "onPause", "resume", "onResume", "equals", "hashCode", "toString"
    ));

    private static final Set<String> ANTI_DEBUG_TAMPER_FALSE = new HashSet<>(Arrays.asList(
        "isdebuggerconnected", "waitingfordebugger", "istampered", "isappmodified",
        "isfridarunning", "checktracerpid", "ishooked", "isapkmodified",
        "issignatureinvalid", "isdebuggable"
    ));

    private static final Set<String> ANTI_TAMPER_TRUE = new HashSet<>(Arrays.asList(
        "verifyinstaller", "isinstalledfromplaystore", "isvalidsignature", "checkintegrity"
    ));

    private static final Set<String> ROOT_EMU_BOOL_METHODS = new HashSet<>(Arrays.asList(
        "isrooted", "isdevicerooted", "checkroot", "isrootavailable", "checksuexists",
        "issuavailable", "isemulator", "isrunningonemulator", "isfridadetected",
        "isxposedpresent", "isxposedinstalled", "ismagiskpresent", "isjailbroken",
        "isrootedwithoutbusyboxcheck", "isrootedwithbusyboxcheck", "detectrootmanagementapps",
        "detectpotentiallydangerousapps", "detecttestkeys", "checkforbinary",
        "checkforbusyboxbinary", "checkforsubinary", "checkrootmethod1", "checkrootmethod2", "checkrootmethod3"
    ));

    private static final Set<String> FORCE_UPDATE_BOOL_METHODS = new HashSet<>(Arrays.asList(
        "isupdaterequired", "isforceupdate", "isforcedupdate", "needsupdate",
        "hasmandatoryupdate", "shouldforceupdate", "isappoutdated", "ismandatoryupdate"
    ));

    private static final Set<String> FORCE_UPDATE_VOID_METHODS = new HashSet<>(Arrays.asList(
        "showforceupdatedialog", "showupdatedialog", "promptupdate", "forceupdate"
    ));

    private static final String[] AD_HOST_KEYWORDS = {
        "doubleclick.net", "googlesyndication.com", "adservice.google", "googleadservices.com",
        "admob.com", "unityads.unity3d.com", "config.unityads", "auction.unityads",
        "applovin.com", "applvn.com", "ironsrc.com", "supersonicads.com", "startappservice.com",
        "vungle.com", "liftoff.io", "inmobi.com", "chartboost.com", "adcolony.com",
        "pangolin-sdk", "pangle.io", "byteoversea.com", "rayjump.com", "mbridge.com",
        "bigossp.com", "bigo.sg", "fyber.com", "inner-active.mobi", "bidmachine.io",
        "moloco.com", "appodeal.com", "cleversolutions.com", "anythinktech.com",
        "tradplusad.com", "smaato.net", "ogury.io", "an.facebook.com",
        "graph.facebook.com/network_ads", "ads.mopub.com", "ads.yandex.ru",
        "ad.mail.ru", "app-measurement.com", "flurry.com", "appsflyer.com", "adjust.com"
    };

    public static String buildMethodKey(Method method) {
        StringBuilder sb = new StringBuilder();
        sb.append(method.getDefiningClass()).append("->").append(method.getName()).append("(");
        for (CharSequence p : method.getParameterTypes()) sb.append(p);
        sb.append(")").append(method.getReturnType());
        return sb.toString();
    }

    public static DexStats patchDexFile(File inputDex, File outputDex, PatchOptions options) throws Exception {
        DexStats stats = new DexStats();
        DexBackedDexFile dexFile;
        try (InputStream is = new BufferedInputStream(new FileInputStream(inputDex))) {
            dexFile = DexBackedDexFile.fromInputStream(Opcodes.forApi(30), is);
        }

        DexRewriter rewriter = new DexRewriter(new RewriterModule() {
            @Override
            public Rewriter<ClassDef> getClassDefRewriter(Rewriters rewriters) {
                return new ClassDefRewriter(rewriters) {
                    @Override
                    public ClassDef rewrite(ClassDef classDef) {
                        if (options.unfinalClassDescriptor != null
                                && options.unfinalClassDescriptor.equals(classDef.getType())) {
                            int origFlags = classDef.getAccessFlags();
                            int newFlags = (origFlags & ~AccessFlags.FINAL.getValue()
                                    & ~AccessFlags.PRIVATE.getValue()
                                    & ~AccessFlags.PROTECTED.getValue())
                                    | AccessFlags.PUBLIC.getValue();
                            if (newFlags != origFlags) {
                                stats.unfinaledAppClass = true;
                                stats.modified = true;
                                final int finalFlags = newFlags;
                                return new RewrittenClassDef(classDef) {
                                    @Override public int getAccessFlags() { return finalFlags; }
                                };
                            }
                        }
                        return super.rewrite(classDef);
                    }
                };
            }

            @Override
            public Rewriter<Method> getMethodRewriter(Rewriters rewriters) {
                return new MethodRewriter(rewriters) {
                    @Override
                    public Method rewrite(Method method) {
                        MethodImplementation origImpl = method.getImplementation();
                        if (origImpl == null) return super.rewrite(method);

                        // 1. Un-final target Application for SigKillApp
                        if (options.unfinalClassDescriptor != null
                                && options.unfinalClassDescriptor.equals(method.getDefiningClass())) {
                            String mn = method.getName();
                            if ("<init>".equals(mn) || "attachBaseContext".equals(mn) || "onCreate".equals(mn)) {
                                int origF = method.getAccessFlags();
                                int newF = (origF & ~AccessFlags.FINAL.getValue() & ~AccessFlags.PRIVATE.getValue());
                                if ("<init>".equals(mn) || "onCreate".equals(mn)) {
                                    newF = (newF & ~AccessFlags.PROTECTED.getValue()) | AccessFlags.PUBLIC.getValue();
                                } else if (!AccessFlags.PUBLIC.isSet(newF)) {
                                    newF |= AccessFlags.PROTECTED.getValue();
                                }
                                if (newF != origF) {
                                    stats.modified = true;
                                    Method base = super.rewrite(method);
                                    return cloneWithImplAndFlags(base, newF, base.getImplementation());
                                }
                            }
                        }

                        // 2. User/1-Click Selected God Mode, Ammo/Fuel, Coins & Pro Mods
                        if (!options.customMethodMods.isEmpty()) {
                            String key = buildMethodKey(method);
                            String action = options.customMethodMods.get(key);
                            if (action != null) {
                                String guardSpec = options.customMethodGuards.get(key);
                                MethodImplementation modImpl;
                                if (guardSpec != null && !guardSpec.isEmpty()) {
                                    Method base = super.rewrite(method);
                                    modImpl = buildGuardedModImplementation(base, base.getImplementation(), action, guardSpec, options);
                                    if (modImpl != null) {
                                        stats.guardedGodModePatched++;
                                        stats.customMethodsPatched++;
                                        stats.modified = true;
                                        return cloneWithImpl(base, modImpl);
                                    }
                                } else {
                                    modImpl = buildCustomModStub(method, action, options);
                                    if (modImpl != null) {
                                        stats.customMethodsPatched++;
                                        stats.modified = true;
                                        return cloneWithImpl(method, modImpl);
                                    }
                                }
                            }
                        }

                        // 3. Anti-Root / Anti-Emulator / Anti-Frida Bypass
                        if (options.bypassRootCheck && shouldBypassRootCheck(method)) {
                            MethodImplementation stub = buildCustomModStub(method, MOD_RETURN_FALSE, options);
                            if (stub != null) {
                                stats.rootChecksBypassed++;
                                stats.modified = true;
                                return cloneWithImpl(method, stub);
                            }
                        }

                        // 3b. v7.0 Light Anti-Debug / Anti-Tamper / Installer Check Bypass
                        if (options.bypassAntiDebug && "Z".equals(method.getReturnType())) {
                            String cls = method.getDefiningClass();
                            if (!cls.startsWith("Landroid/") && !cls.startsWith("Landroidx/")) {
                                String ml = method.getName().toLowerCase(Locale.US);
                                if (ANTI_DEBUG_TAMPER_FALSE.contains(ml)) {
                                    MethodImplementation stub = buildCustomModStub(method, MOD_RETURN_FALSE, options);
                                    if (stub != null) {
                                        stats.rootChecksBypassed++;
                                        stats.modified = true;
                                        return cloneWithImpl(method, stub);
                                    }
                                } else if (ANTI_TAMPER_TRUE.contains(ml)) {
                                    MethodImplementation stub = buildCustomModStub(method, MOD_RETURN_TRUE, options);
                                    if (stub != null) {
                                        stats.rootChecksBypassed++;
                                        stats.modified = true;
                                        return cloneWithImpl(method, stub);
                                    }
                                }
                            }
                        }

                        // 4. Disable Force Update / Version Lock
                        if (options.disableForceUpdate) {
                            MethodImplementation updStub = maybeBuildUpdateBypassStub(method, options);
                            if (updStub != null) {
                                stats.updateChecksDisabled++;
                                stats.modified = true;
                                return cloneWithImpl(method, updStub);
                            }
                        }

                        // 5. SSL Pinning Bypass
                        if (options.bypassSslPinning) {
                            MethodImplementation sslStub = maybeBuildSslBypassStub(method, options);
                            if (sslStub != null) {
                                stats.sslPinningBypassed++;
                                stats.modified = true;
                                return cloneWithImpl(method, sslStub);
                            }
                        }

                        String mName = method.getName();
                        if (!SAFE_SKIP_METHODS.contains(mName)) {
                            if (options.stubAdSdks && shouldStubAdMethod(method, options)) {
                                MethodImplementation stub = buildSafeStub(method);
                                if (stub != null) {
                                    stats.stubbedAdMethods++;
                                    stats.modified = true;
                                    return cloneWithImpl(method, stub);
                                }
                            }

                            if (options.removeTelegramPopups && isTelegramPopupMethod(method, origImpl)) {
                                MethodImplementation stub = buildSafeStub(method);
                                if (stub != null) {
                                    stats.stubbedTelegramPopups++;
                                    stats.modified = true;
                                    return cloneWithImpl(method, stub);
                                }
                            }
                        }

                        Method rewritten = super.rewrite(method);

                        if (options.bypassFlagSecure && rewritten.getImplementation() != null) {
                            MethodImplementation patchedSecure = maybeStripFlagSecure(rewritten.getImplementation(), stats);
                            if (patchedSecure != null) {
                                stats.modified = true;
                                return cloneWithImpl(rewritten, patchedSecure);
                            }
                        }

                        return rewritten;
                    }
                };
            }

            @Override
            public Rewriter<Instruction> getInstructionRewriter(Rewriters rewriters) {
                return new InstructionRewriter(rewriters) {
                    @Override
                    public Instruction rewrite(Instruction instruction) {
                        if (instruction instanceof ReferenceInstruction) {
                            Reference ref = ((ReferenceInstruction) instruction).getReference();
                            if (ref instanceof StringReference) {
                                String orig = ((StringReference) ref).getString();
                                String replaced = maybeTransformString(orig, options, stats);
                                if (replaced != null && !replaced.equals(orig)) {
                                    stats.modified = true;
                                    if (instruction instanceof Instruction21c) {
                                        Instruction21c i21 = (Instruction21c) instruction;
                                        return new ImmutableInstruction21c(
                                                i21.getOpcode(), i21.getRegisterA(),
                                                new ImmutableStringReference(replaced));
                                    } else if (instruction instanceof Instruction31c) {
                                        Instruction31c i31 = (Instruction31c) instruction;
                                        return new ImmutableInstruction31c(
                                                i31.getOpcode(), i31.getRegisterA(),
                                                new ImmutableStringReference(replaced));
                                    }
                                }
                            }
                        }
                        return super.rewrite(instruction);
                    }
                };
            }

            @Override
            public Rewriter<EncodedValue> getEncodedValueRewriter(Rewriters rewriters) {
                return new EncodedValueRewriter(rewriters) {
                    @Override
                    public EncodedValue rewrite(EncodedValue value) {
                        if (value instanceof StringEncodedValue) {
                            String orig = ((StringEncodedValue) value).getValue();
                            String replaced = maybeTransformString(orig, options, stats);
                            if (replaced != null && !replaced.equals(orig)) {
                                stats.modified = true;
                                return new ImmutableStringEncodedValue(replaced);
                            }
                        }
                        return super.rewrite(value);
                    }
                };
            }
        });

        DexFile lazyRewritten = rewriter.getDexFileRewriter().rewrite(dexFile);
        ImmutableDexFile materialized = ImmutableDexFile.of(lazyRewritten);

        if (stats.modified) {
            DexFileFactory.writeDexFile(outputDex.getAbsolutePath(), materialized);
        }
        return stats;
    }

    private static boolean shouldBypassRootCheck(Method method) {
        if (!"Z".equals(method.getReturnType())) return false;
        String cls = method.getDefiningClass();
        if (cls.startsWith("Landroid/") || cls.startsWith("Landroidx/")) return false;
        String mLower = method.getName().toLowerCase(Locale.US);
        if (cls.startsWith("Lcom/scottyab/rootbeer/")) return ROOT_EMU_BOOL_METHODS.contains(mLower);
        return ROOT_EMU_BOOL_METHODS.contains(mLower);
    }

    private static MethodImplementation maybeBuildUpdateBypassStub(Method method, PatchOptions options) {
        String cls = method.getDefiningClass();
        if (cls.startsWith("Landroid/") || cls.startsWith("Landroidx/")) return null;
        String mLower = method.getName().toLowerCase(Locale.US);
        if ("Z".equals(method.getReturnType()) && FORCE_UPDATE_BOOL_METHODS.contains(mLower)) {
            return buildCustomModStub(method, MOD_RETURN_FALSE, options);
        }
        if ("V".equals(method.getReturnType()) && FORCE_UPDATE_VOID_METHODS.contains(mLower)) {
            return buildCustomModStub(method, MOD_RETURN_VOID, options);
        }
        return null;
    }

    private static MethodImplementation buildGuardedModImplementation(
            Method method, MethodImplementation origImpl, String action, String guardSpec, PatchOptions options
    ) {
        if (origImpl == null || AccessFlags.STATIC.isSet(method.getAccessFlags())) return null;
        String[] parts = guardSpec.split("\\|");
        if (parts.length != 3) return null;

        String kind = parts[0];
        String guardCls = parts[1];
        String guardName = parts[2];

        int paramRegs = 1;
        for (CharSequence p : method.getParameterTypes()) {
            char c = p.charAt(0);
            paramRegs += (c == 'J' || c == 'D') ? 2 : 1;
        }
        int regCount = origImpl.getRegisterCount();
        int localRegs = regCount - paramRegs;
        int p0 = regCount - paramRegs;
        String ret = method.getReturnType();
        int neededLocals = ("J".equals(ret) || "D".equals(ret)) ? 2 : 1;
        if (localRegs < neededLocals) return null;

        boolean isField = kind.startsWith("FIELD_");
        boolean isPositive = kind.endsWith("_POS");
        if (isField && p0 > 15) return null;

        int hpVal = Math.max(1000, options.customHealthValue);

        try {
            MutableMethodImplementation mutable = new MutableMethodImplementation(origImpl);
            Label continueLabel = mutable.newLabelForIndex(0);
            List<BuilderInstruction> prefix = new ArrayList<>();

            if (isField) {
                prefix.add(new BuilderInstruction22c(
                        Opcode.IGET_BOOLEAN, 0, p0,
                        new ImmutableFieldReference(guardCls, guardName, "Z")));
            } else {
                prefix.add(new BuilderInstruction3rc(
                        Opcode.INVOKE_VIRTUAL_RANGE, p0, 1,
                        new ImmutableMethodReference(guardCls, guardName, Collections.emptyList(), "Z")));
                prefix.add(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
            }

            prefix.add(new BuilderInstruction21t(
                    isPositive ? Opcode.IF_EQZ : Opcode.IF_NEZ, 0, continueLabel));

            if (MOD_RETURN_VOID.equals(action) && "V".equals(ret)) {
                prefix.add(new BuilderInstruction10x(Opcode.RETURN_VOID));
            } else if (MOD_RETURN_FALSE.equals(action) && "Z".equals(ret)) {
                prefix.add(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
                prefix.add(new BuilderInstruction11x(Opcode.RETURN, 0));
            } else if (MOD_RETURN_TRUE.equals(action) && "Z".equals(ret)) {
                prefix.add(new BuilderInstruction11n(Opcode.CONST_4, 0, 1));
                prefix.add(new BuilderInstruction11x(Opcode.RETURN, 0));
            } else if (MOD_MAX_HEALTH.equals(action)) {
                if ("I".equals(ret)) {
                    prefix.add(new BuilderInstruction31i(Opcode.CONST, 0, hpVal));
                    prefix.add(new BuilderInstruction11x(Opcode.RETURN, 0));
                } else if ("F".equals(ret)) {
                    prefix.add(new BuilderInstruction31i(Opcode.CONST, 0, Float.floatToIntBits((float) hpVal)));
                    prefix.add(new BuilderInstruction11x(Opcode.RETURN, 0));
                } else if ("J".equals(ret)) {
                    prefix.add(new BuilderInstruction31i(Opcode.CONST_WIDE_32, 0, hpVal));
                    prefix.add(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
                } else if ("D".equals(ret)) {
                    prefix.add(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, Double.doubleToLongBits((double) hpVal)));
                    prefix.add(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
                } else {
                    return null;
                }
            } else {
                return null;
            }

            for (int i = 0; i < prefix.size(); i++) mutable.addInstruction(i, prefix.get(i));
            return ImmutableMethodImplementation.of(mutable);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Method cloneWithImpl(Method m, MethodImplementation impl) {
        return cloneWithImplAndFlags(m, m.getAccessFlags(), impl);
    }

    private static Method cloneWithImplAndFlags(Method m, int flags, MethodImplementation impl) {
        return new ImmutableMethod(
                m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(),
                flags, m.getAnnotations(), m.getHiddenApiRestrictions(), impl);
    }

    private static MethodImplementation maybeBuildSslBypassStub(Method method, PatchOptions options) {
        String cls = method.getDefiningClass();
        String name = method.getName();
        String ret = method.getReturnType();

        if (cls.contains("CertificatePinner") && (name.equals("check") || name.startsWith("check$")) && "V".equals(ret)) {
            return buildCustomModStub(method, MOD_RETURN_VOID, options);
        }
        if (("checkServerTrusted".equals(name) || "checkClientTrusted".equals(name))
                && "V".equals(ret) && !cls.startsWith("Landroid/")) {
            return buildCustomModStub(method, MOD_RETURN_VOID, options);
        }
        if ("verify".equals(name) && "Z".equals(ret) && method.getParameterTypes().size() == 2) {
            CharSequence p0 = method.getParameterTypes().get(0);
            CharSequence p1 = method.getParameterTypes().get(1);
            if ("Ljava/lang/String;".contentEquals(p0) && p1.toString().contains("SSLSession")) {
                return buildCustomModStub(method, MOD_RETURN_TRUE, options);
            }
        }
        return null;
    }

    private static MethodImplementation buildCustomModStub(Method method, String action, PatchOptions options) {
        int paramRegs = AccessFlags.STATIC.isSet(method.getAccessFlags()) ? 0 : 1;
        for (CharSequence p : method.getParameterTypes()) {
            char c = p.charAt(0);
            paramRegs += (c == 'J' || c == 'D') ? 2 : 1;
        }
        int regCount = paramRegs + 3;
        String ret = method.getReturnType();
        List<Instruction> insns = new ArrayList<>();

        if (MOD_RETURN_VOID.equals(action) && "V".equals(ret)) {
            insns.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        } else if (MOD_RETURN_TRUE.equals(action) && "Z".equals(ret)) {
            insns.add(new ImmutableInstruction11n(Opcode.CONST_4, 0, 1));
            insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
        } else if (MOD_RETURN_FALSE.equals(action) && "Z".equals(ret)) {
            insns.add(new ImmutableInstruction11n(Opcode.CONST_4, 0, 0));
            insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
        } else if (MOD_FREE_SHOP_PURCHASE.equals(action) && "V".equals(ret)
                && method.getParameterTypes().size() == 1
                && "Ljava/lang/String;".contentEquals(method.getParameterTypes().get(0))) {
            int skuReg = regCount - 1;
            int val = Math.max(500000, options.customCoinValue);
            insns.add(new ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 0, skuReg));
            insns.add(new ImmutableInstruction31i(Opcode.CONST, 1, val));
            insns.add(new ImmutableInstruction3rc(
                    Opcode.INVOKE_STATIC_RANGE, 0, 2,
                    new ImmutableMethodReference("Lcom/detorlab/sigkill/SigKillHook;", "handleFreeShopPurchase",
                            Arrays.asList("Ljava/lang/String;", "I"), "V")));
            insns.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        } else if (MOD_ONESHOT_CURRENCY.equals(action)) {
            int val = Math.max(1000, options.customCoinValue);
            String grantKey = buildMethodKey(method);
            insns.add(new ImmutableInstruction31c(Opcode.CONST_STRING_JUMBO, 0, new ImmutableStringReference(grantKey)));
            if ("I".equals(ret)) {
                insns.add(new ImmutableInstruction31i(Opcode.CONST, 1, val));
                insns.add(new ImmutableInstruction3rc(
                        Opcode.INVOKE_STATIC_RANGE, 0, 2,
                        new ImmutableMethodReference("Lcom/detorlab/sigkill/SigKillHook;", "grantOnceInt",
                                Arrays.asList("Ljava/lang/String;", "I"), "I")));
                insns.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT, 0));
                insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
            } else if ("J".equals(ret)) {
                insns.add(new ImmutableInstruction31i(Opcode.CONST_WIDE_32, 1, val));
                insns.add(new ImmutableInstruction3rc(
                        Opcode.INVOKE_STATIC_RANGE, 0, 3,
                        new ImmutableMethodReference("Lcom/detorlab/sigkill/SigKillHook;", "grantOnceLong",
                                Arrays.asList("Ljava/lang/String;", "J"), "J")));
                insns.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
                insns.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
            } else if ("F".equals(ret)) {
                insns.add(new ImmutableInstruction31i(Opcode.CONST, 1, Float.floatToIntBits((float) val)));
                insns.add(new ImmutableInstruction3rc(
                        Opcode.INVOKE_STATIC_RANGE, 0, 2,
                        new ImmutableMethodReference("Lcom/detorlab/sigkill/SigKillHook;", "grantOnceFloat",
                                Arrays.asList("Ljava/lang/String;", "F"), "F")));
                insns.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT, 0));
                insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
            } else if ("D".equals(ret)) {
                insns.add(new ImmutableInstruction51l(Opcode.CONST_WIDE, 1, Double.doubleToLongBits((double) val)));
                insns.add(new ImmutableInstruction3rc(
                        Opcode.INVOKE_STATIC_RANGE, 0, 3,
                        new ImmutableMethodReference("Lcom/detorlab/sigkill/SigKillHook;", "grantOnceDouble",
                                Arrays.asList("Ljava/lang/String;", "D"), "D")));
                insns.add(new ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
                insns.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
            } else {
                return null;
            }
        } else if (MOD_CUSTOM_NUMBER.equals(action)) {
            String key = buildMethodKey(method);
            String rawVal = options.customMethodReturnValues.get(key);
            if (rawVal == null || rawVal.trim().isEmpty()) rawVal = String.valueOf(options.customCoinValue);
            rawVal = rawVal.trim();
            try {
                if ("I".equals(ret)) {
                    int v = (int) Double.parseDouble(rawVal);
                    insns.add(new ImmutableInstruction31i(Opcode.CONST, 0, v));
                    insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
                } else if ("J".equals(ret)) {
                    long v = (long) Double.parseDouble(rawVal);
                    insns.add(new ImmutableInstruction51l(Opcode.CONST_WIDE, 0, v));
                    insns.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
                } else if ("F".equals(ret)) {
                    float v = Float.parseFloat(rawVal);
                    insns.add(new ImmutableInstruction31i(Opcode.CONST, 0, Float.floatToIntBits(v)));
                    insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
                } else if ("D".equals(ret)) {
                    double v = Double.parseDouble(rawVal);
                    insns.add(new ImmutableInstruction51l(Opcode.CONST_WIDE, 0, Double.doubleToLongBits(v)));
                    insns.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
                } else {
                    return null;
                }
            } catch (Exception ignored) {
                return null;
            }
        } else if (MOD_MAX_CURRENCY.equals(action) || MOD_MAX_HEALTH.equals(action)) {
            int val = MOD_MAX_HEALTH.equals(action)
                    ? Math.max(1000, options.customHealthValue)
                    : Math.max(1000, options.customCoinValue);
            if ("I".equals(ret)) {
                insns.add(new ImmutableInstruction31i(Opcode.CONST, 0, val));
                insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
            } else if ("J".equals(ret)) {
                insns.add(new ImmutableInstruction31i(Opcode.CONST_WIDE_32, 0, val));
                insns.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
            } else if ("F".equals(ret)) {
                insns.add(new ImmutableInstruction31i(Opcode.CONST, 0, Float.floatToIntBits((float) val)));
                insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
            } else if ("D".equals(ret)) {
                insns.add(new ImmutableInstruction51l(Opcode.CONST_WIDE, 0, Double.doubleToLongBits((double) val)));
                insns.add(new ImmutableInstruction11x(Opcode.RETURN_WIDE, 0));
            } else {
                return null;
            }
        } else {
            return null;
        }
        return new ImmutableMethodImplementation(regCount, insns, Collections.emptyList(), Collections.emptyList());
    }

    private static MethodImplementation maybeStripFlagSecure(MethodImplementation impl, DexStats stats) {
        boolean invokesWindowFlags = false;
        for (Instruction inst : impl.getInstructions()) {
            if (inst instanceof ReferenceInstruction) {
                Reference ref = ((ReferenceInstruction) inst).getReference();
                if (ref instanceof MethodReference) {
                    MethodReference mr = (MethodReference) ref;
                    if ("Landroid/view/Window;".equals(mr.getDefiningClass())
                            && ("setFlags".equals(mr.getName()) || "addFlags".equals(mr.getName()))) {
                        invokesWindowFlags = true;
                        break;
                    }
                }
            }
        }
        if (!invokesWindowFlags) return null;

        boolean changed = false;
        List<Instruction> updated = new ArrayList<>();
        for (Instruction inst : impl.getInstructions()) {
            if (inst.getOpcode() == Opcode.CONST_16 && inst instanceof Instruction21s) {
                Instruction21s i21 = (Instruction21s) inst;
                int lit = i21.getNarrowLiteral();
                if ((lit & 0x2000) != 0) {
                    updated.add(new ImmutableInstruction21s(Opcode.CONST_16, i21.getRegisterA(), lit & ~0x2000));
                    changed = true;
                    stats.flagSecureBypassed++;
                    continue;
                }
            } else if (inst.getOpcode() == Opcode.CONST && inst instanceof Instruction31i) {
                Instruction31i i31 = (Instruction31i) inst;
                int lit = i31.getNarrowLiteral();
                if ((lit & 0x2000) != 0) {
                    updated.add(new ImmutableInstruction31i(Opcode.CONST, i31.getRegisterA(), lit & ~0x2000));
                    changed = true;
                    stats.flagSecureBypassed++;
                    continue;
                }
            }
            updated.add(inst);
        }

        if (!changed) return null;
        return new ImmutableMethodImplementation(
                impl.getRegisterCount(), updated, impl.getTryBlocks(), impl.getDebugItems());
    }

    private static boolean shouldStubAdMethod(Method method, PatchOptions options) {
        String ret = method.getReturnType();
        if (!"V".equals(ret) && !"Z".equals(ret)) return false;
        String cls = method.getDefiningClass();
        if (options != null && !options.excludedAdSdkPrefixes.isEmpty()) {
            for (String ex : options.excludedAdSdkPrefixes) {
                if (cls.startsWith(ex)) return false;
            }
        }
        boolean isAdClass = false;
        for (String prefix : AD_CLASS_PREFIXES) {
            if (cls.startsWith(prefix)) { isAdClass = true; break; }
        }
        if (!isAdClass) return false;
        String name = method.getName();
        if (EXACT_AD_METHODS.contains(name)) return true;
        String lower = name.toLowerCase(Locale.US);
        for (String kw : AD_METHOD_SUBSTRINGS) if (lower.contains(kw)) return true;
        return false;
    }

    private static boolean isTelegramPopupMethod(Method method, MethodImplementation impl) {
        String cls = method.getDefiningClass();
        if (cls.startsWith("Landroidx/") || cls.startsWith("Landroid/")
                || cls.startsWith("Lorg/telegram/") || cls.startsWith("Lkotlin/")) return false;
        if (!"V".equals(method.getReturnType())) return false;

        boolean hasTelegramLink = false;
        boolean hasDialogOrIntent = false;
        int instructionCount = 0;

        for (Instruction inst : impl.getInstructions()) {
            instructionCount++;
            if (inst instanceof ReferenceInstruction) {
                Reference ref = ((ReferenceInstruction) inst).getReference();
                if (ref instanceof StringReference) {
                    String s = ((StringReference) ref).getString().toLowerCase(Locale.US);
                    if (s.contains("t.me/") || s.contains("telegram.me/")
                            || s.contains("telegram.dog/") || s.startsWith("tg://")) hasTelegramLink = true;
                } else if (ref instanceof MethodReference) {
                    String defCls = ((MethodReference) ref).getDefiningClass();
                    String mName = ((MethodReference) ref).getName();
                    if (defCls.contains("AlertDialog") || defCls.contains("Dialog")
                            || defCls.contains("Toast") || "startActivity".equals(mName)) hasDialogOrIntent = true;
                }
            }
        }
        return hasTelegramLink && hasDialogOrIntent && instructionCount < 180;
    }

    private static String maybeTransformString(String s, PatchOptions options, DexStats stats) {
        if (s == null || s.isEmpty()) return null;
        String current = s;
        boolean customChanged = false;

        if (!options.customStringReplacements.isEmpty()) {
            for (Map.Entry<String, String> rule : options.customStringReplacements.entrySet()) {
                String find = rule.getKey();
                String rep = rule.getValue() != null ? rule.getValue() : "";
                if (find != null && !find.isEmpty() && current.contains(find)) {
                    current = current.replace(find, rep);
                    customChanged = true;
                }
            }
            if (customChanged) {
                stats.customStringsReplaced++;
                return current;
            }
        }

        if (current.length() < 6 || current.length() > 400) return null;
        String lower = current.toLowerCase(Locale.US);

        if (options.removeTelegramPopups) {
            if (lower.contains("t.me/") || lower.contains("telegram.me/")
                    || lower.contains("telegram.dog/") || lower.startsWith("tg://")) {
                stats.neutralizedStrings++;
                return "https://127.0.0.1";
            }
        }

        if (options.neutralizeAdUrls) {
            if (current.contains("ca-app-pub-") && ADMOB_UNIT_PATTERN.matcher(current).find()) {
                stats.neutralizedStrings++;
                return ADMOB_UNIT_PATTERN.matcher(current).replaceAll("ca-app-pub-0000000000000000/0000000000");
            }
            if (!current.contains(" ")) {
                for (String host : AD_HOST_KEYWORDS) {
                    if (lower.contains(host)) {
                        stats.neutralizedStrings++;
                        if (lower.startsWith("http://") || lower.startsWith("https://")) return "https://127.0.0.1";
                        return "127.0.0.1";
                    }
                }
            }
        }
        if (!options.customBlockedAdHosts.isEmpty() && !current.contains(" ")) {
            for (String customHost : options.customBlockedAdHosts) {
                String ch = customHost != null ? customHost.trim().toLowerCase(Locale.US) : "";
                if (!ch.isEmpty() && lower.contains(ch)) {
                    stats.neutralizedStrings++;
                    if (lower.startsWith("http://") || lower.startsWith("https://")) return "https://127.0.0.1";
                    return "127.0.0.1";
                }
            }
        }
        return null;
    }

    private static MethodImplementation buildSafeStub(Method method) {
        int paramRegs = AccessFlags.STATIC.isSet(method.getAccessFlags()) ? 0 : 1;
        for (CharSequence p : method.getParameterTypes()) {
            char c = p.charAt(0);
            paramRegs += (c == 'J' || c == 'D') ? 2 : 1;
        }
        int regCount = paramRegs + 2;
        String ret = method.getReturnType();
        List<Instruction> insns = new ArrayList<>();
        if ("V".equals(ret)) {
            insns.add(new ImmutableInstruction10x(Opcode.RETURN_VOID));
        } else if ("Z".equals(ret)) {
            insns.add(new ImmutableInstruction11n(Opcode.CONST_4, 0, 0));
            insns.add(new ImmutableInstruction11x(Opcode.RETURN, 0));
        } else {
            return null;
        }
        return new ImmutableMethodImplementation(regCount, insns, Collections.emptyList(), Collections.emptyList());
    }
}
