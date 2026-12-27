package com.detorlab.apktool;

interface IShizukuShellService {
    void destroy() = 16777114;
    int getUid() = 1;
    String exec(String command) = 2;
    String listDir(String dirPath) = 3;
    boolean copyFile(String srcPath, String dstPath) = 4;
    boolean deletePath(String path) = 5;
    byte[] readFileBytes(String path, int maxBytes) = 6;
    boolean pathExists(String path) = 7;
}
