package com.detorlab.sigkill;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Base64;
import android.view.MotionEvent;
import android.view.View;
import android.widget.Toast;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.HashSet;
import java.util.Locale;

public final class SigKillHook {

    private static volatile boolean sStaticHooked = false;
    private static volatile boolean sToastShown = false;
    private static volatile boolean sGyroInstalled = false;
    private static volatile Object sProxyPm = null;
    private static volatile Context sAppContext = null;

    private static final String ONESHOT_PREFS = "detor_oneshot_grants_v1";
    private static final HashSet<String> sGrantedKeys = new HashSet<String>();
    private static int sPendingShopCoins = 0;
    private static int sPendingShopGems = 0;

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

    private static synchronized int consumePendingForKey(String key) {
        String kl = (key != null) ? key.toLowerCase(Locale.US) : "";
        if (kl.contains("coin") && sPendingShopCoins > 0) {
            int out = sPendingShopCoins;
            sPendingShopCoins = 0;
            return out;
        }
        if ((kl.contains("gem") || kl.contains("diamond")) && sPendingShopGems > 0) {
            int out = sPendingShopGems;
            sPendingShopGems = 0;
            return out;
        }
        return 0;
    }

    public static int grantOnceInt(String key, int value) {
        int pending = consumePendingForKey(key);
        if (pending > 0) return pending;
        return claimOnce(key) ? value : 0;
    }

    public static long grantOnceLong(String key, long value) {
        int pending = consumePendingForKey(key);
        if (pending > 0) return (long) pending;
        return claimOnce(key) ? value : 0L;
    }

    public static float grantOnceFloat(String key, float value) {
        int pending = consumePendingForKey(key);
        if (pending > 0) return (float) pending;
        return claimOnce(key) ? value : 0.0f;
    }

    public static double grantOnceDouble(String key, double value) {
        int pending = consumePendingForKey(key);
        if (pending > 0) return (double) pending;
        return claimOnce(key) ? value : 0.0d;
    }

    /**
     * Free Shop Purchase Handler (Detor APK Tool v4.4):
     * Intercepts StartPurchase(String sku) so tapping ANY Coin/Gem pack in the Shop
     * instantly credits Coins/Gems for FREE without opening Google Play Billing!
     */
    public static void handleFreeShopPurchase(String sku, int coinGrant) {
        final Context ctx = resolveAppContext();
        final String s = (sku != null) ? sku.toLowerCase(Locale.US) : "";
        final int coinsToGive = Math.max(500000, coinGrant);
        final int gemsToGive = Math.max(50000, coinGrant / 10);

        boolean wantsGems = s.contains("gem") || s.contains("diamond");
        boolean wantsBundle = s.contains("bundle") || s.contains("pack") || s.contains("starter")
                || s.contains("mega") || s.contains("super") || s.contains("offer") || s.contains("deal");
        boolean wantsCoins = !wantsGems || wantsBundle || s.contains("coin");

        // Queue into SigKillHook pending bridge so hooked getIAPCoins()/getIAPGems() immediately delivers it to C++!
        synchronized (SigKillHook.class) {
            if (wantsCoins) {
                sPendingShopCoins = coinsToGive;
            }
            if (wantsGems || wantsBundle) {
                sPendingShopGems = gemsToGive;
            }
        }
        boolean credited = true;
        if (ctx != null) {
            try {
                Class<?> storeCls = Class.forName("com.fingersoft.game.InAppPurchaseStore");
                if (wantsCoins) {
                    invokeStoreGrant(storeCls, "addCoins", ctx, coinsToGive);
                }
                if (wantsGems || wantsBundle) {
                    invokeStoreGrant(storeCls, "addGems", ctx, gemsToGive);
                }
            } catch (Throwable ignored) {}
        }

        if (ctx != null) {
            final String msg;
            if (wantsCoins && (wantsGems || wantsBundle)) {
                msg = "Free Shop: +" + coinsToGive + " Coins & +" + gemsToGive + " Gems!";
            } else if (wantsGems) {
                msg = "Free Shop: +" + gemsToGive + " Gems!";
            } else {
                msg = credited
                        ? ("Free Shop: +" + coinsToGive + " Coins Added!")
                        : "Free Shop Triggered (" + (sku != null ? sku : "item") + ")";
            }
            new Handler(Looper.getMainLooper()).post(new Runnable() {
                @Override
                public void run() {
                    try {
                        Toast.makeText(ctx, msg, Toast.LENGTH_SHORT).show();
                    } catch (Throwable ignored) {}
                }
            });
        }
    }

    private static boolean invokeStoreGrant(Class<?> storeCls, String methodName, Context ctx, int amount) {
        try {
            Method m = storeCls.getDeclaredMethod(methodName, Context.class, int.class);
            m.setAccessible(true);
            Object receiver = Modifier.isStatic(m.getModifiers()) ? null : storeCls.newInstance();
            m.invoke(receiver, ctx, Integer.valueOf(amount));
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static void installOptionalGyro(Application app) {
        if (sGyroInstalled || app == null) return;
        sGyroInstalled = true;
        try {
            app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
                private SensorManager sm;
                private SensorEventListener listener;
                private int activeSide = 0;
                private long downTime = 0L;

                private void releaseTouch(final Activity act) {
                    if (activeSide == 0 || act == null) return;
                    final int side = activeSide;
                    activeSide = 0;
                    dispatchPedal(act, side, MotionEvent.ACTION_UP);
                }

                private void dispatchPedal(final Activity act, final int side, final int action) {
                    try {
                        View root = act.getWindow() != null ? act.getWindow().getDecorView() : null;
                        if (root == null) return;
                        int w = root.getWidth();
                        int h = root.getHeight();
                        if (w <= 0 || h <= 0) return;
                        float tx = (side > 0) ? (w * 0.89f) : (w * 0.11f);
                        float ty = h * 0.84f;
                        long now = SystemClock.uptimeMillis();
                        if (action == MotionEvent.ACTION_DOWN) downTime = now;
                        MotionEvent ev = MotionEvent.obtain(downTime, now, action, tx, ty, 0);
                        act.dispatchTouchEvent(ev);
                        ev.recycle();
                    } catch (Throwable ignored) {}
                }

                @Override
                public void onActivityResumed(final Activity activity) {
                    try {
                        if (sm == null) {
                            sm = (SensorManager) activity.getSystemService(Context.SENSOR_SERVICE);
                        }
                        if (sm == null) return;
                        Sensor accel = sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
                        if (accel == null) return;
                        if (listener != null) sm.unregisterListener(listener);
                        listener = new SensorEventListener() {
                            @Override
                            public void onSensorChanged(SensorEvent event) {
                                if (event == null || event.values == null || event.values.length < 2) return;
                                float tilt = event.values[1];
                                int want = 0;
                                if (tilt > 2.8f) want = 1;
                                else if (tilt < -2.8f) want = -1;
                                if (want != activeSide) {
                                    if (activeSide != 0) dispatchPedal(activity, activeSide, MotionEvent.ACTION_UP);
                                    activeSide = want;
                                    if (activeSide != 0) dispatchPedal(activity, activeSide, MotionEvent.ACTION_DOWN);
                                }
                            }
                            @Override public void onAccuracyChanged(Sensor sensor, int accuracy) {}
                        };
                        sm.registerListener(listener, accel, SensorManager.SENSOR_DELAY_GAME);
                    } catch (Throwable ignored) {}
                }

                @Override
                public void onActivityPaused(Activity activity) {
                    try {
                        releaseTouch(activity);
                        if (sm != null && listener != null) sm.unregisterListener(listener);
                    } catch (Throwable ignored) {}
                }

                @Override public void onActivityCreated(Activity a, Bundle b) {}
                @Override public void onActivityStarted(Activity a) {}
                @Override public void onActivityStopped(Activity a) {}
                @Override public void onActivitySaveInstanceState(Activity a, Bundle b) {}
                @Override public void onActivityDestroyed(Activity a) {}
            });
        } catch (Throwable ignored) {}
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
