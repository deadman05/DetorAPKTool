package com.detorlab.apktool.engine;

import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.DexFileFactory;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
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
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction31c;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction31i;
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
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

public class DexAdPatcher {

    public static class PatchOptions {
        public boolean mergeUniversalApk = true;
        public boolean killSignature = true;
        public boolean stubAdSdks = true;
        public boolean neutralizeAdUrls = true;
        public boolean disableManifestAds = true;
        public boolean removeTelegramPopups = true;
        public boolean bypassFlagSecure = false;
        public boolean forceAllowBackup = false;
        public boolean forceDebuggable = false;
        public boolean alignAndSign = true;

        // Internal: original Application descriptor to un-final when SigKillApp subclasses it
        public String unfinalClassDescriptor = null;

        public boolean anyDexPatchEnabled() {
            return stubAdSdks || neutralizeAdUrls || removeTelegramPopups
                    || bypassFlagSecure || (unfinalClassDescriptor != null);
        }
    }

    public static class DexStats {
        public int stubbedAdMethods = 0;
        public int stubbedTelegramPopups = 0;
        public int neutralizedStrings = 0;
        public int flagSecureBypassed = 0;
        public boolean unfinaledAppClass = false;
        public boolean modified = false;
    }

    private static final Pattern ADMOB_UNIT_PATTERN =
            Pattern.compile("ca-app-pub-\\d{10,20}/\\d{6,15}");

    private static final String[] AD_CLASS_PREFIXES = {
        "Lcom/google/android/gms/ads/",
        "Lcom/google/unity/ads/",
        "Lcom/google/ads/",
        "Lcom/unity3d/services/",
        "Lcom/unity3d/ads/",
        "Lcom/unity3d/mediation/",
        "Lcom/applovin/",
        "Lcom/facebook/ads/",
        "Lcom/ironsource/",
        "Lcom/startapp/sdk/ads/",
        "Lcom/bytedance/sdk/openadsdk/",
        "Lcom/pgl/ssdk/",
        "Lcom/vungle/",
        "Lcom/chartboost/",
        "Lcom/inmobi/",
        "Lcom/mbridge/msdk/",
        "Lcom/tapjoy/",
        "Lcom/yandex/mobile/ads/",
        "Lcom/adcolony/",
        "Lcom/huawei/hms/ads/",
        "Lcom/cleversolutions/",
        "Lcom/cas/",
        "Lcom/appodeal/",
        "Lsg/bigo/ads/",
        "Lcom/fyber/",
        "Lcom/digitalturbine/",
        "Lio/bidmachine/",
        "Lcom/moloco/sdk/",
        "Lcom/anythink/",
        "Lcom/tradplus/",
        "Lcom/amazon/device/ads/",
        "Lcom/amazon/aps/ads/",
        "Lcom/smaato/sdk/",
        "Lcom/ogury/",
        "Lcom/my/target/",
        "Lcom/criteo/publisher/",
        "Lnet/pubnative/",
        "Lcom/wortise/ads/",
        "Lcom/kidoz/",
        "Lcom/pollfish/"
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

    private static final String[] AD_HOST_KEYWORDS = {
        "doubleclick.net",
        "googlesyndication.com",
        "adservice.google",
        "googleadservices.com",
        "admob.com",
        "unityads.unity3d.com",
        "config.unityads",
        "auction.unityads",
        "applovin.com",
        "applvn.com",
        "ironsrc.com",
        "supersonicads.com",
        "startappservice.com",
        "vungle.com",
        "liftoff.io",
        "inmobi.com",
        "chartboost.com",
        "adcolony.com",
        "pangolin-sdk",
        "pangle.io",
        "byteoversea.com",
        "rayjump.com",
        "mbridge.com",
        "bigossp.com",
        "bigo.sg",
        "fyber.com",
        "inner-active.mobi",
        "bidmachine.io",
        "moloco.com",
        "appodeal.com",
        "cleversolutions.com",
        "anythinktech.com",
        "tradplusad.com",
        "smaato.net",
        "ogury.io",
        "an.facebook.com",
        "graph.facebook.com/network_ads",
        "ads.mopub.com",
        "ads.yandex.ru",
        "ad.mail.ru",
        "app-measurement.com",
        "flurry.com",
        "appsflyer.com",
        "adjust.com"
    };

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
                                    @Override
                                    public int getAccessFlags() {
                                        return finalFlags;
                                    }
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

                        // Ensure target original Application's <init>()V & attachBaseContext/onCreate are accessible/non-final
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
                                    return new ImmutableMethod(
                                            base.getDefiningClass(),
                                            base.getName(),
                                            base.getParameters(),
                                            base.getReturnType(),
                                            newF,
                                            base.getAnnotations(),
                                            base.getHiddenApiRestrictions(),
                                            base.getImplementation()
                                    );
                                }
                            }
                        }

                        String mName = method.getName();
                        if (!SAFE_SKIP_METHODS.contains(mName)) {
                            if (options.stubAdSdks && shouldStubAdMethod(method)) {
                                MethodImplementation stub = buildSafeStub(method);
                                if (stub != null) {
                                    stats.stubbedAdMethods++;
                                    stats.modified = true;
                                    return new ImmutableMethod(
                                            method.getDefiningClass(),
                                            method.getName(),
                                            method.getParameters(),
                                            method.getReturnType(),
                                            method.getAccessFlags(),
                                            method.getAnnotations(),
                                            method.getHiddenApiRestrictions(),
                                            stub
                                    );
                                }
                            }

                            if (options.removeTelegramPopups && isTelegramPopupMethod(method, origImpl)) {
                                MethodImplementation stub = buildSafeStub(method);
                                if (stub != null) {
                                    stats.stubbedTelegramPopups++;
                                    stats.modified = true;
                                    return new ImmutableMethod(
                                            method.getDefiningClass(),
                                            method.getName(),
                                            method.getParameters(),
                                            method.getReturnType(),
                                            method.getAccessFlags(),
                                            method.getAnnotations(),
                                            method.getHiddenApiRestrictions(),
                                            stub
                                    );
                                }
                            }
                        }

                        Method rewritten = super.rewrite(method);

                        if (options.bypassFlagSecure && rewritten.getImplementation() != null) {
                            MethodImplementation patchedSecure = maybeStripFlagSecure(rewritten.getImplementation(), stats);
                            if (patchedSecure != null) {
                                stats.modified = true;
                                return new ImmutableMethod(
                                        rewritten.getDefiningClass(),
                                        rewritten.getName(),
                                        rewritten.getParameters(),
                                        rewritten.getReturnType(),
                                        rewritten.getAccessFlags(),
                                        rewritten.getAnnotations(),
                                        rewritten.getHiddenApiRestrictions(),
                                        patchedSecure
                                );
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
                                String replaced = maybeNeutralizeString(orig, options);
                                if (replaced != null && !replaced.equals(orig)) {
                                    stats.neutralizedStrings++;
                                    stats.modified = true;
                                    if (instruction instanceof Instruction21c) {
                                        Instruction21c i21 = (Instruction21c) instruction;
                                        return new ImmutableInstruction21c(
                                                i21.getOpcode(),
                                                i21.getRegisterA(),
                                                new ImmutableStringReference(replaced));
                                    } else if (instruction instanceof Instruction31c) {
                                        Instruction31c i31 = (Instruction31c) instruction;
                                        return new ImmutableInstruction31c(
                                                i31.getOpcode(),
                                                i31.getRegisterA(),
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
                            String replaced = maybeNeutralizeString(orig, options);
                            if (replaced != null && !replaced.equals(orig)) {
                                stats.neutralizedStrings++;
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
                impl.getRegisterCount(),
                updated,
                impl.getTryBlocks(),
                impl.getDebugItems()
        );
    }

    private static boolean shouldStubAdMethod(Method method) {
        String ret = method.getReturnType();
        if (!"V".equals(ret) && !"Z".equals(ret)) return false;

        String cls = method.getDefiningClass();
        boolean isAdClass = false;
        for (String prefix : AD_CLASS_PREFIXES) {
            if (cls.startsWith(prefix)) {
                isAdClass = true;
                break;
            }
        }
        if (!isAdClass) return false;

        String name = method.getName();
        if (EXACT_AD_METHODS.contains(name)) return true;

        String lower = name.toLowerCase(Locale.US);
        for (String kw : AD_METHOD_SUBSTRINGS) {
            if (lower.contains(kw)) return true;
        }
        return false;
    }

    private static boolean isTelegramPopupMethod(Method method, MethodImplementation impl) {
        String cls = method.getDefiningClass();
        if (cls.startsWith("Landroidx/") || cls.startsWith("Landroid/")
                || cls.startsWith("Lorg/telegram/") || cls.startsWith("Lkotlin/")) {
            return false;
        }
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
                            || s.contains("telegram.dog/") || s.startsWith("tg://")) {
                        hasTelegramLink = true;
                    }
                } else if (ref instanceof MethodReference) {
                    String defCls = ((MethodReference) ref).getDefiningClass();
                    String mName = ((MethodReference) ref).getName();
                    if (defCls.contains("AlertDialog") || defCls.contains("Dialog")
                            || defCls.contains("Toast") || "startActivity".equals(mName)) {
                        hasDialogOrIntent = true;
                    }
                }
            }
        }
        return hasTelegramLink && hasDialogOrIntent && instructionCount < 180;
    }

    private static String maybeNeutralizeString(String s, PatchOptions options) {
        if (s == null || s.length() < 6 || s.length() > 400) return null;
        String lower = s.toLowerCase(Locale.US);

        if (options.removeTelegramPopups) {
            if (lower.contains("t.me/") || lower.contains("telegram.me/")
                    || lower.contains("telegram.dog/") || lower.startsWith("tg://")) {
                return "https://127.0.0.1";
            }
        }

        if (options.neutralizeAdUrls) {
            if (s.contains("ca-app-pub-") && ADMOB_UNIT_PATTERN.matcher(s).find()) {
                return ADMOB_UNIT_PATTERN.matcher(s).replaceAll("ca-app-pub-0000000000000000/0000000000");
            }
            if (!s.contains(" ")) {
                for (String host : AD_HOST_KEYWORDS) {
                    if (lower.contains(host)) {
                        if (lower.startsWith("http://") || lower.startsWith("https://")) {
                            return "https://127.0.0.1";
                        }
                        return "127.0.0.1";
                    }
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
        return new ImmutableMethodImplementation(
                regCount, insns, Collections.emptyList(), Collections.emptyList());
    }
}
