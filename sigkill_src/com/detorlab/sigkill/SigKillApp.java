package com.detorlab.sigkill;

import android.app.Application;
import android.content.Context;

public class SigKillApp extends Application {

    private static final String ORIG_PKG = "__DETOR_PKG_NAME__";
    private static final String ORIG_SIG_B64 = "__DETOR_ORIG_SIG_B64__";
    private static final String TOAST_MSG = "__DETOR_TOAST_MSG__";
    private static final String GYRO_MODE = "__DETOR_GYRO_MODE__";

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
        SigKillHook.showOptionalToast(this, TOAST_MSG);
        if ("ON".equals(GYRO_MODE)) {
            SigKillHook.installOptionalGyro(this);
        }
        super.onCreate();
    }
}
