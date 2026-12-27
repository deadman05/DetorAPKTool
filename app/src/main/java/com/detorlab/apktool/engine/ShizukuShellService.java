package com.detorlab.apktool.engine;

import android.os.Process;

import com.detorlab.apktool.IShizukuShellService;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.util.Arrays;

/**
 * Runs inside Shizuku's privileged UID 2000 (ADB Shell) or UID 0 (Root) process.
 * Grants full non-root access to /sdcard/Android/data, /sdcard/Android/obb, Saved/Paks & pm install.
 */
public class ShizukuShellService extends IShizukuShellService.Stub {

    public ShizukuShellService() {
    }

    @Override
    public void destroy() {
        System.exit(0);
    }

    @Override
    public int getUid() {
        return Process.myUid();
    }

    @Override
    public String exec(String command) {
        if (command == null || command.trim().isEmpty()) return "";
        try {
            ProcessBuilder pb = new ProcessBuilder("sh", "-c", command);
            pb.redirectErrorStream(true);
            java.lang.Process p = pb.start();
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                int lines = 0;
                while ((line = br.readLine()) != null && lines < 400) {
                    sb.append(line).append("\n");
                    lines++;
                }
            }
            p.waitFor();
            return sb.toString().trim();
        } catch (Throwable e) {
            return "ERR: " + e.getMessage();
        }
    }

    @Override
    public String listDir(String dirPath) {
        try {
            File dir = new File(dirPath);
            if (!dir.exists() || !dir.isDirectory()) return "ERR:Directory not found: " + dirPath;
            File[] children = dir.listFiles();
            if (children == null) return "ERR:Permission denied or unreadable: " + dirPath;
            Arrays.sort(children, (a, b) -> {
                if (a.isDirectory() != b.isDirectory()) return a.isDirectory() ? -1 : 1;
                return a.getName().compareToIgnoreCase(b.getName());
            });
            StringBuilder sb = new StringBuilder();
            int limit = Math.min(children.length, 300);
            for (int i = 0; i < limit; i++) {
                File f = children[i];
                sb.append(f.isDirectory() ? "D|" : "F|")
                        .append(f.length()).append("|")
                        .append(f.getName()).append("\n");
            }
            return sb.toString();
        } catch (Throwable e) {
            return "ERR:" + e.getMessage();
        }
    }

    @Override
    public boolean copyFile(String srcPath, String dstPath) {
        try {
            File src = new File(srcPath);
            File dst = new File(dstPath);
            if (!src.exists() || !src.isFile()) return false;
            File parent = dst.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            try (FileInputStream fis = new FileInputStream(src);
                 FileOutputStream fos = new FileOutputStream(dst)) {
                byte[] buf = new byte[65536];
                int len;
                while ((len = fis.read(buf)) > 0) fos.write(buf, 0, len);
                fos.flush();
            }
            return true;
        } catch (Throwable e) {
            return false;
        }
    }

    @Override
    public boolean deletePath(String path) {
        try {
            return deleteRecursive(new File(path));
        } catch (Throwable e) {
            return false;
        }
    }

    private boolean deleteRecursive(File f) {
        if (f == null || !f.exists()) return false;
        if (f.isDirectory()) {
            File[] cs = f.listFiles();
            if (cs != null) {
                for (File c : cs) deleteRecursive(c);
            }
        }
        return f.delete();
    }

    @Override
    public byte[] readFileBytes(String path, int maxBytes) {
        try {
            File f = new File(path);
            if (!f.exists() || !f.isFile()) return null;
            int cap = Math.max(1024, Math.min(maxBytes, 512 * 1024));
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            try (FileInputStream fis = new FileInputStream(f)) {
                byte[] buf = new byte[16384];
                int total = 0;
                int len;
                while (total < cap && (len = fis.read(buf, 0, Math.min(buf.length, cap - total))) > 0) {
                    bos.write(buf, 0, len);
                    total += len;
                }
            }
            return bos.toByteArray();
        } catch (Throwable e) {
            return null;
        }
    }

    @Override
    public boolean pathExists(String path) {
        try {
            return new File(path).exists();
        } catch (Throwable e) {
            return false;
        }
    }
}
