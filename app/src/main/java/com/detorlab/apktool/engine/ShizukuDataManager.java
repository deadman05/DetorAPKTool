package com.detorlab.apktool.engine;

import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.os.Environment;
import android.os.IBinder;

import com.detorlab.apktool.IShizukuShellService;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import rikka.shizuku.Shizuku;

/**
 * Unified Privileged Data & /Android/data/Paks Manager (v8.0 Ultra):
 *  - Mode 1: Official Shizuku UserService (UID 2000 ADB Shell or UID 0 Root — works on Non-Root Android 11-16!)
 *  - Mode 2: Root (su) shell fallback
 *  - Mode 3: Standard Java File I/O fallback
 */
public class ShizukuDataManager {

    public static final int SHIZUKU_REQ_CODE = 8081;

    public static class DirItem {
        public final String name;
        public final String fullPath;
        public final boolean isDir;
        public final long sizeBytes;

        public DirItem(String name, String fullPath, boolean isDir, long sizeBytes) {
            this.name = name;
            this.fullPath = fullPath;
            this.isDir = isDir;
            this.sizeBytes = sizeBytes;
        }
    }

    private static volatile IShizukuShellService sService = null;
    private static volatile boolean sBinding = false;
    private static Shizuku.UserServiceArgs sServiceArgs = null;

    private static final ServiceConnection sConn = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            sBinding = false;
            if (binder != null && binder.pingBinder()) {
                sService = IShizukuShellService.Stub.asInterface(binder);
            }
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            sBinding = false;
            sService = null;
        }
    };

    public static boolean isShizukuRunning() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean hasShizukuPermission() {
        try {
            if (!Shizuku.pingBinder() || Shizuku.isPreV11()) return false;
            return Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static void requestPermission() {
        try {
            if (Shizuku.pingBinder() && !Shizuku.isPreV11()) {
                Shizuku.requestPermission(SHIZUKU_REQ_CODE);
            }
        } catch (Throwable ignored) {}
    }

    public static synchronized void ensureServiceBound(Context context) {
        if (!hasShizukuPermission()) return;
        if (sService != null && sService.asBinder().pingBinder()) return;
        if (sBinding) return;
        try {
            sBinding = true;
            sServiceArgs = new Shizuku.UserServiceArgs(
                    new ComponentName(context.getPackageName(), ShizukuShellService.class.getName()))
                    .daemon(false)
                    .processNameSuffix("shizuku_fs")
                    .debuggable(false)
                    .version(1);
            Shizuku.bindUserService(sServiceArgs, sConn);
        } catch (Throwable ignored) {
            sBinding = false;
        }
    }

    public static synchronized void unbindService() {
        try {
            if (sServiceArgs != null) {
                Shizuku.unbindUserService(sServiceArgs, sConn, true);
            }
        } catch (Throwable ignored) {}
        sService = null;
        sBinding = false;
    }

    public static boolean isServiceConnected() {
        try {
            return sService != null && sService.asBinder().pingBinder();
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static String getStatusText(Context context) {
        if (isServiceConnected()) {
            try {
                int uid = sService.getUid();
                return "Shizuku CONNECTED (UID " + uid + (uid == 0 ? " ROOT" : " ADB SHELL") + ") — Full /Android/data & Paks Access Ready";
            } catch (Throwable ignored) {}
        }
        if (isShizukuRunning()) {
            if (hasShizukuPermission()) {
                ensureServiceBound(context);
                return "Shizuku Permission GRANTED — Binding Shell Service...";
            }
            return "Shizuku Running — Tap 'Grant Shizuku' to unlock /Android/data & Paks";
        }
        return "Shizuku Not Running (Open Shizuku app & start Wireless Debugging, or use Root/Local)";
    }

    public static List<DirItem> listDirectory(Context context, String dirPath) throws Exception {
        List<DirItem> out = new ArrayList<>();
        String cleanDir = dirPath.endsWith("/") && dirPath.length() > 1
                ? dirPath.substring(0, dirPath.length() - 1) : dirPath;

        if (isServiceConnected()) {
            String raw = sService.listDir(cleanDir);
            if (raw != null && raw.startsWith("ERR:")) {
                throw new Exception(raw.substring(4));
            }
            if (raw != null && !raw.trim().isEmpty()) {
                for (String line : raw.split("\n")) {
                    String[] parts = line.split("\\|", 3);
                    if (parts.length == 3) {
                        boolean isD = "D".equals(parts[0]);
                        long sz = 0L;
                        try { sz = Long.parseLong(parts[1]); } catch (Exception ignored) {}
                        String nm = parts[2];
                        out.add(new DirItem(nm, cleanDir + "/" + nm, isD, sz));
                    }
                }
            }
            return out;
        }

        // Fallback: Direct Java File access
        File dir = new File(cleanDir);
        if (!dir.exists() || !dir.isDirectory()) {
            throw new Exception("Directory not found or Shizuku required: " + cleanDir);
        }
        File[] children = dir.listFiles();
        if (children == null) {
            throw new Exception("Access blocked by Android Scoped Storage — Grant Shizuku first!");
        }
        Arrays.sort(children, (a, b) -> {
            if (a.isDirectory() != b.isDirectory()) return a.isDirectory() ? -1 : 1;
            return a.getName().compareToIgnoreCase(b.getName());
        });
        for (File f : children) {
            out.add(new DirItem(f.getName(), f.getAbsolutePath(), f.isDirectory(), f.length()));
        }
        return out;
    }

    public static boolean copyFile(String srcPath, String dstPath) {
        if (isServiceConnected()) {
            try {
                if (sService.copyFile(srcPath, dstPath)) return true;
                // Fallback via shell cp in Shizuku process
                String res = sService.exec("mkdir -p \"" + new File(dstPath).getParent() + "\" && cp -f \"" + srcPath + "\" \"" + dstPath + "\" && echo OK");
                return res != null && res.contains("OK");
            } catch (Throwable ignored) {}
        }
        try {
            File src = new File(srcPath);
            File dst = new File(dstPath);
            File parent = dst.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            try (FileInputStream fis = new FileInputStream(src);
                 FileOutputStream fos = new FileOutputStream(dst)) {
                byte[] buf = new byte[65536];
                int len;
                while ((len = fis.read(buf)) > 0) fos.write(buf, 0, len);
            }
            return true;
        } catch (Throwable ignored) {
            return execSuCommand("mkdir -p \"" + new File(dstPath).getParent() + "\" && cp -f \"" + srcPath + "\" \"" + dstPath + "\" && echo OK").contains("OK");
        }
    }

    public static boolean deletePath(String targetPath) {
        if (isServiceConnected()) {
            try {
                return sService.deletePath(targetPath);
            } catch (Throwable ignored) {}
        }
        File f = new File(targetPath);
        if (f.exists() && f.delete()) return true;
        return execSuCommand("rm -rf \"" + targetPath + "\" && echo OK").contains("OK");
    }

    public static byte[] readFileHead(String targetPath, int maxBytes) {
        if (isServiceConnected()) {
            try {
                byte[] b = sService.readFileBytes(targetPath, maxBytes);
                if (b != null) return b;
            } catch (Throwable ignored) {}
        }
        try {
            File f = new File(targetPath);
            if (!f.exists() || !f.isFile()) return null;
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            try (FileInputStream fis = new FileInputStream(f)) {
                byte[] buf = new byte[16384];
                int total = 0;
                int len;
                while (total < maxBytes && (len = fis.read(buf, 0, Math.min(buf.length, maxBytes - total))) > 0) {
                    bos.write(buf, 0, len);
                    total += len;
                }
            }
            return bos.toByteArray();
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static String execPrivileged(String cmd) {
        if (isServiceConnected()) {
            try {
                return sService.exec(cmd);
            } catch (Throwable e) {
                return "ERR: " + e.getMessage();
            }
        }
        return execSuCommand(cmd);
    }

    public static String silentInstallApk(String apkPath) {
        if (!isServiceConnected()) {
            return "ERR: Shizuku service not connected — grant Shizuku first";
        }
        try {
            File f = new File(apkPath);
            long sz = f.length();
            String cmd = "pm install -r -S " + sz + " < \"" + apkPath + "\"";
            return sService.exec(cmd);
        } catch (Throwable e) {
            return "ERR: " + e.getMessage();
        }
    }

    public static File getBackupRootDir() {
        File dl = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        File dir = new File(dl, "DetorAPKTool/DataBackups");
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    public static String backupFile(String srcPath) throws Exception {
        String name = new File(srcPath).getName();
        File bakDir = getBackupRootDir();
        String safeTag = String.format(Locale.US, "%d_%s", System.currentTimeMillis() / 1000L, name);
        File dst = new File(bakDir, safeTag);
        if (!copyFile(srcPath, dst.getAbsolutePath())) {
            throw new Exception("Backup copy failed (check Shizuku permission)");
        }
        return dst.getAbsolutePath();
    }

    private static String execSuCommand(String cmd) {
        try {
            java.lang.Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line).append("\n");
            }
            p.waitFor();
            return sb.toString().trim();
        } catch (Throwable e) {
            return "ERR: " + e.getMessage();
        }
    }
}
