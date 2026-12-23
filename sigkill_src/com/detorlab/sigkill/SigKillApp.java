package com.detorlab.sigkill;

import android.app.Application;
import android.content.Context;

/**
 * Injected Application Proxy (MT Manager PMS Hook style).
 * At patch time, dexlib2 rewrites this class's superclass from android.app.Application
 * to the target app's original Application class, and embeds the original cert + package name.
 */
public class SigKillApp extends Application {

    private static final String ORIG_PKG = "__DETOR_PKG_NAME__";
    private static final String ORIG_SIG_B64 = "__DETOR_ORIG_SIG_B64__";

    static {
        SigKillHook.installStatic(ORIG_PKG, ORIG_SIG_B64);
    }

    public SigKillApp() {
        super();
    }

    @Override
    protected void attachBaseContext(Context base) {
        SigKillHook.install(base, ORIG_PKG, ORIG_SIG_B64);
        super.attachBaseContext(base);
    }

    @Override
    public void onCreate() {
        SigKillHook.install(this, ORIG_PKG, ORIG_SIG_B64);
        super.onCreate();
    }
}
