package com.detorlab.sigkill;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.widget.Toast;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.HashSet;

public final class SigKillHook {

    private static volatile boolean sStaticHooked = false;
    private static volatile boolean sToastShown = false;
    private static volatile Object sProxyPm = null;
    private static volatile Context sAppContext = null;

    private static final String ONESHOT_PREFS = "detor_oneshot_grants_v1";
    private static final HashSet<String> sGrantedKeys = new HashSet<String>();

    private SigKillHook() {}

    public static void installStatic(String targetPkg, String origSigBase64) {
        if (sStaticHooked) return;
        if (origSigBase64 == null || origSigBase64.isEmpty() || origSigBase64.startsWith("__DETOR_")) {
            return;
        }
        try {
            byte[] certBytes = Base64.decode(origSigBase64, Base64.DEFAULT);
            Signature fakeSig = new Signature(certBytes);

            Class<?> activityThreadClass = Class.forName("android.app.ActivityThread");
            Method currentAtMethod = activityThreadClass.getDeclaredMethod("currentActivityThread");
            currentAtMethod.setAccessible(true);
            Object currentAt = currentAtMethod.invoke(null);

            Field sPmField = activityThreadClass.getDeclaredField("sPackageManager");
            sPmField.setAccessible(true);
            Object origPm = sPmField.get(currentAt);
            if (origPm == null) {
                Method getPmMethod = activityThreadClass.getDeclaredMethod("getPackageManager");
                getPmMethod.setAccessible(true);
                origPm = getPmMethod.invoke(null);
            }
            if (origPm == null) return;

            Class<?> iPmInterface = Class.forName("android.content.pm.IPackageManager");
            Object proxy = Proxy.newProxyInstance(
                    iPmInterface.getClassLoader(),
                    new Class<?>[]{iPmInterface},
                    new PmInvocationHandler(origPm, targetPkg, fakeSig)
            );
            sPmField.set(currentAt, proxy);
            sProxyPm = proxy;
            sStaticHooked = true;
        } catch (Throwable ignored) {}
    }

    public static void install(Context context, String targetPkg, String origSigBase64) {
        if (context != null) {
            Context appCtx = context.getApplicationContext();
            sAppContext = (appCtx != null) ? appCtx : context;
        }
        installStatic(targetPkg, origSigBase64);
        if (context == null || sProxyPm == null) return;
        try {
            PackageManager pm = context.getPackageManager();
            if (pm != null) {
                Field mPmField = findField(pm.getClass(), "mPM");
                if (mPmField != null) {
                    mPmField.setAccessible(true);
                    mPmField.set(pm, sProxyPm);
                }
            }
        } catch (Throwable ignored) {}
    }

    private static Context resolveAppContext() {
        Context ctx = sAppContext;
        if (ctx != null) return ctx;
        try {
            Class<?> atCls = Class.forName("android.app.ActivityThread");
            Method curApp = atCls.getDeclaredMethod("currentApplication");
            curApp.setAccessible(true);
            Object app = curApp.invoke(null);
            if (app instanceof Context) {
                sAppContext = (Context) app;
                return sAppContext;
            }
        } catch (Throwable ignored) {}
        return null;
    }

    /**
     * One-Shot IAP Grant gate:
     * Returns true ONLY on the very first call for a given method key (persisted in SharedPreferences
     * + fast in-memory HashSet), preventing infinite "Purchase Complete" popup loops!
     */
    private static synchronized boolean claimOnce(String key) {
        String k = (key == null || key.isEmpty()) ? "default" : key;
        if (sGrantedKeys.contains(k)) return false;
        try {
            Context ctx = resolveAppContext();
            if (ctx != null) {
                SharedPreferences sp = ctx.getSharedPreferences(ONESHOT_PREFS, Context.MODE_PRIVATE);
                if (sp.getBoolean(k, false)) {
                    sGrantedKeys.add(k);
                    return false;
                }
                sp.edit().putBoolean(k, true).apply();
            }
        } catch (Throwable ignored) {}
        sGrantedKeys.add(k);
        return true;
    }

    public static int grantOnceInt(String key, int value) {
        return claimOnce(key) ? value : 0;
    }

    public static long grantOnceLong(String key, long value) {
        return claimOnce(key) ? value : 0L;
    }

    public static float grantOnceFloat(String key, float value) {
        return claimOnce(key) ? value : 0.0f;
    }

    public static double grantOnceDouble(String key, double value) {
        return claimOnce(key) ? value : 0.0d;
    }

    public static void showOptionalToast(final Context context, final String message) {
        if (sToastShown || context == null || message == null) return;
        if (message.trim().isEmpty() || message.startsWith("__DETOR_")) return;
        sToastShown = true;
        try {
            final Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
                @Override
                public void run() {
                    try {
                        Toast.makeText(appCtx, message, Toast.LENGTH_LONG).show();
                    } catch (Throwable ignored) {}
                }
            }, 900L);
        } catch (Throwable ignored) {}
    }

    private static Field findField(Class<?> cls, String name) {
        Class<?> cur = cls;
        while (cur != null && cur != Object.class) {
            try {
                return cur.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
                cur = cur.getSuperclass();
            }
        }
        return null;
    }

    private static final class PmInvocationHandler implements InvocationHandler {
        private final Object basePm;
        private final String targetPkg;
        private final Signature fakeSig;

        PmInvocationHandler(Object basePm, String targetPkg, Signature fakeSig) {
            this.basePm = basePm;
            this.targetPkg = targetPkg;
            this.fakeSig = fakeSig;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();

            if ("getInstallerPackageName".equals(name)
                    && args != null && args.length > 0
                    && targetPkg != null && targetPkg.equals(args[0])) {
                return "com.android.vending";
            }

            if ("checkSignatures".equals(name)
                    && args != null && args.length >= 2
                    && targetPkg != null
                    && (targetPkg.equals(args[0]) || targetPkg.equals(args[1]))) {
                return PackageManager.SIGNATURE_MATCH;
            }

            Object result = method.invoke(basePm, args);

            if (result instanceof PackageInfo && name.startsWith("getPackageInfo")) {
                PackageInfo pi = (PackageInfo) result;
                if (targetPkg == null || targetPkg.isEmpty() || targetPkg.equals(pi.packageName)) {
                    patchPackageInfo(pi, fakeSig);
                }
            }
            return result;
        }
    }

    @SuppressWarnings("deprecation")
    private static void patchPackageInfo(PackageInfo pi, Signature fakeSig) {
        try {
            if (pi.signatures != null && pi.signatures.length > 0) {
                pi.signatures = new Signature[]{fakeSig};
            }
        } catch (Throwable ignored) {}

        if (Build.VERSION.SDK_INT >= 28) {
            try {
                if (pi.signingInfo != null) {
                    Field detailsField = findField(pi.signingInfo.getClass(), "mSigningDetails");
                    if (detailsField != null) {
                        detailsField.setAccessible(true);
                        Object details = detailsField.get(pi.signingInfo);
                        if (details != null) {
                            setSigArrayField(details, "signatures", fakeSig);
                            setSigArrayField(details, "mSignatures", fakeSig);
                            setSigArrayField(details, "pastSigningCertificates", fakeSig);
                            setSigArrayField(details, "mPastSigningCertificates", fakeSig);
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }
    }

    private static void setSigArrayField(Object target, String fieldName, Signature fakeSig) {
        try {
            Field f = findField(target.getClass(), fieldName);
            if (f != null) {
                f.setAccessible(true);
                Object cur = f.get(target);
                if (cur instanceof Signature[] && ((Signature[]) cur).length > 0) {
                    f.set(target, new Signature[]{fakeSig});
                }
            }
        } catch (Throwable ignored) {}
    }
}
