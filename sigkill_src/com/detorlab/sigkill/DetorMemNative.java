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

    // Live Mod Menu mprotect byte-swap engine (v6.1)
    public static native boolean nativeIsLibLoaded(String libName);
    public static native String nativeReadBytesHex(String libName, long vaddrOffset, int len);
    public static native String nativeTogglePatch(String libName, long vaddrOffset, String patchHex, String origHex, boolean enable);

    // Live RAM Scanner engine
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

    // Non-Root In-Game Decrypted .so & Unity Metadata Dumper (v8.2)
    public static native String nativeDumpLoadedSo(String libName, String outPath);
    public static native String nativeDumpUnityMetadata(String outPath);
}
