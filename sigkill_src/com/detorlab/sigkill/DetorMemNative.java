package com.detorlab.sigkill;

public final class DetorMemNative {

    private static volatile boolean sLoaded = false;

    private DetorMemNative() {}

    public static synchronized boolean ensureLoaded() {
        if (sLoaded) return true;
        try {
            System.loadLibrary("detormem");
            sLoaded = true;
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static native int nativeScanExact(int type, String valueStr);
    public static native int nativeScanUnknownInit(int type);
    public static native int nativeRefine(int mode, String valueStr);
    public static native String[] nativeGetResults(int maxCount);
    public static native boolean nativeWriteValue(long addr, int type, String valueStr);
    public static native int nativeSetFreeze(long addr, int type, String valueStr, boolean freeze);
    public static native String nativeHexDump(long addr, int length);
    public static native String[] nativeGetLoadedLibs();
    public static native void nativeReset();
    public static native void nativeClearFreezes();
}
