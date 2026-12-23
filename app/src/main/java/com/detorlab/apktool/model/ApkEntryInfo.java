package com.detorlab.apktool.model;

public class ApkEntryInfo {
    public final String path;
    public final long compressedSize;
    public final long uncompressedSize;
    public final boolean stored;

    public ApkEntryInfo(String path, long compressedSize, long uncompressedSize, boolean stored) {
        this.path = path;
        this.compressedSize = compressedSize;
        this.uncompressedSize = uncompressedSize;
        this.stored = stored;
    }
}
