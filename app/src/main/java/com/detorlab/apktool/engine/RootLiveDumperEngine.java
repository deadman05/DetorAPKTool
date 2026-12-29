package com.detorlab.apktool.engine;

import android.content.Context;
import android.os.Environment;

import com.detorlab.apktool.util.FileHelper;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Detor v8.2.1 Ultra Dual-Mode Live Runtime Dumper Bridge:
 *  - Mode A (VMOS / Rooted Phone): Runs ARM64 `libdetor_rootdump.so` via `su -c` (UID 0).
 *  - Mode B (Virtual Space Same-UID, NO Root / NO su): Runs `libdetor_rootdump.so` directly
 *    from `nativeLibraryDir` (Android 10-15 W^X compliant) to inspect & dump any game running
 *    under the same Virtual Space UID (BlackBox64, DualSpace, Parallel Space 64-bit, etc.)!
 */
public class RootLiveDumperEngine {

    private static volatile Boolean sRootAvailable = null;

    public static class LoadedLibInfo {
        public final String baseHex;
        public final String endHex;
        public final long sizeBytes;
        public final String shortName;
        public final String fullPath;

        public LoadedLibInfo(String baseHex, String endHex, long sizeBytes, String shortName, String fullPath) {
            this.baseHex = baseHex;
            this.endHex = endHex;
            this.sizeBytes = sizeBytes;
            this.shortName = shortName;
            this.fullPath = fullPath;
        }

        public String displayLine() {
            return String.format(Locale.US, "%s (%s) @ %s",
                    shortName, FileHelper.formatSize(sizeBytes), baseHex);
        }
    }

    public static class RunningProcInfo {
        public final int pid;
        public final String cmdline;
        public final String topLib;
        public final int libCount;

        public RunningProcInfo(int pid, String cmdline, String topLib, int libCount) {
            this.pid = pid;
            this.cmdline = cmdline;
            this.topLib = topLib;
            this.libCount = libCount;
        }

        public String displayLine() {
            return String.format(Locale.US, "PID %d • %s [%s, %d libs]", pid, cmdline, topLib, libCount);
        }
    }

    public static class DumpResult {
        public final boolean success;
        public final String message;
        public final File savedFile;

        public DumpResult(boolean success, String message, File savedFile) {
            this.success = success;
            this.message = message;
            this.savedFile = savedFile;
        }
    }

    /**
     * Resolves the executable helper binary:
     * 1. Prefer `nativeLibraryDir/libdetor_rootdump.so` — Android PackageManager unpacks this
     *    with `0755` executable SELinux context so non-root Virtual Spaces on Android 10-15 can exec() it!
     * 2. Fallback to extracting `assets/detor_rootdump_arm64` into app filesDir.
     */
    private static File ensureBinaryFile(Context context) throws Exception {
        String natDir = context.getApplicationInfo().nativeLibraryDir;
        if (natDir != null && !natDir.isEmpty()) {
            File nativeBin = new File(natDir, "libdetor_rootdump.so");
            if (nativeBin.exists() && nativeBin.length() >= 4096) {
                return nativeBin;
            }
        }
        File bin = new File(context.getFilesDir(), "detor_rootdump_v821");
        if (!bin.exists() || bin.length() < 4096) {
            try (InputStream is = context.getAssets().open("detor_rootdump_arm64");
                 FileOutputStream fos = new FileOutputStream(bin)) {
                byte[] buf = new byte[32768];
                int len;
                while ((len = is.read(buf)) > 0) fos.write(buf, 0, len);
            }
            bin.setExecutable(true, false);
            bin.setReadable(true, false);
        }
        return bin;
    }

    public static File getLiveDumpsDir() {
        File dl = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        File dir = new File(dl, "DetorAPKTool/LiveDumps");
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    /**
     * Picks a directory guaranteed writable by BOTH our app and our child native binary
     * (handles Android 11+ Scoped Storage inside Virtual Spaces cleanly!).
     */
    public static File getWritableLiveDumpsDir(Context context) {
        File pubDir = getLiveDumpsDir();
        if (canActuallyWrite(pubDir)) return pubDir;
        if (context != null) {
            File ext = context.getExternalFilesDir("LiveDumps");
            if (ext != null) {
                if (!ext.exists()) ext.mkdirs();
                if (canActuallyWrite(ext)) return ext;
            }
            File priv = new File(context.getFilesDir(), "LiveDumps");
            if (!priv.exists()) priv.mkdirs();
            return priv;
        }
        return pubDir;
    }

    public static List<File> getAllDumpDirs(Context context) {
        List<File> dirs = new ArrayList<>();
        File pub = getLiveDumpsDir();
        if (pub.exists()) dirs.add(pub);
        if (context != null) {
            File ext = context.getExternalFilesDir("LiveDumps");
            if (ext != null && ext.exists() && !ext.equals(pub)) dirs.add(ext);
            File priv = new File(context.getFilesDir(), "LiveDumps");
            if (priv.exists()) dirs.add(priv);
        }
        return dirs;
    }

    private static boolean canActuallyWrite(File dir) {
        if (dir == null) return false;
        if (!dir.exists() && !dir.mkdirs()) return false;
        File probe = new File(dir, ".detor_wtest");
        try (FileOutputStream fos = new FileOutputStream(probe)) {
            fos.write(1);
            return true;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (probe.exists()) probe.delete();
        }
    }

    private static String readProcessOutput(Process p) throws Exception {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
             BufferedReader er = new BufferedReader(new InputStreamReader(p.getErrorStream()))) {
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append("\n");
            while ((line = er.readLine()) != null) {
                if (sb.length() == 0) sb.append("ERR|").append(line).append("\n");
            }
        }
        p.waitFor();
        return sb.toString().trim();
    }

    private static String execViaSu(File bin, String... args) {
        try {
            StringBuilder cmd = new StringBuilder();
            cmd.append("chmod 755 \"").append(bin.getAbsolutePath()).append("\" 2>/dev/null; \"")
                    .append(bin.getAbsolutePath()).append("\"");
            for (String a : args) {
                cmd.append(" \"").append(a.replace("\"", "\\\"")).append("\"");
            }
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd.toString()});
            return readProcessOutput(p);
        } catch (Throwable e) {
            return "";
        }
    }

    private static String execDirectSameUid(File bin, String... args) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(bin.getAbsolutePath());
        cmd.addAll(Arrays.asList(args));
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(false);
        Process p = pb.start();
        return readProcessOutput(p);
    }

    /**
     * Auto-routes to Root (`su`) if available, otherwise executes directly as Same-UID (Virtual Space).
     */
    private static String runBinaryAuto(Context context, String... args) throws Exception {
        File bin = ensureBinaryFile(context);
        if (sRootAvailable == null) {
            String probe = execViaSu(bin, "check");
            sRootAvailable = probe.startsWith("OK|UID=0|");
        }
        if (Boolean.TRUE.equals(sRootAvailable)) {
            String out = execViaSu(bin, args);
            if (!out.isEmpty()) return out;
        }
        return execDirectSameUid(bin, args);
    }

    public static void resetModeCache() {
        sRootAvailable = null;
    }

    public static String checkRootStatus(Context context) {
        resetModeCache();
        try {
            File bin = ensureBinaryFile(context);
            String suOut = execViaSu(bin, "check");
            if (suOut.startsWith("OK|UID=0|")) {
                sRootAvailable = true;
                List<RunningProcInfo> procs = listRunningProcesses(context);
                return "VMOS / Root READY (" + suOut.replace("OK|", "")
                        + " | " + procs.size() + " app procs) — Zero-Repack Live Dump Active!";
            }
            sRootAvailable = false;
            String directOut = execDirectSameUid(bin, "check");
            if (directOut.startsWith("OK|")) {
                List<RunningProcInfo> procs = listRunningProcesses(context);
                if (!procs.isEmpty()) {
                    return "Virtual Space Same-UID READY (" + directOut.replace("OK|", "")
                            + " | " + procs.size() + " game/app proc visible) — No-Root Live Dump Active!";
                }
                return "Same-UID Engine READY (" + directOut.replace("OK|", "")
                        + ") — 0 target procs visible yet. Clone Detor Tool + Game inside same 64-bit Virtual Space & launch game!";
            }
            return "Live Dumper exec error: " + (directOut.isEmpty() ? "No output" : directOut);
        } catch (Throwable e) {
            return "Same-UID / Root exec blocked: " + e.getMessage()
                    + " (Install inside 64-bit Virtual Space or VMOS with Root ON)";
        }
    }

    public static List<RunningProcInfo> listRunningProcesses(Context context) {
        List<RunningProcInfo> outList = new ArrayList<>();
        try {
            String out = runBinaryAuto(context, "procs");
            for (String line : out.split("\n")) {
                if (line.startsWith("PROC|")) {
                    String[] parts = line.split("\\|", 5);
                    if (parts.length >= 5) {
                        int pid = 0, cnt = 0;
                        try { pid = Integer.parseInt(parts[1]); } catch (Exception ignored) {}
                        try { cnt = Integer.parseInt(parts[4]); } catch (Exception ignored) {}
                        if (pid > 0) {
                            outList.add(new RunningProcInfo(pid, parts[2], parts[3], cnt));
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}
        return outList;
    }

    public static List<LoadedLibInfo> listRunningGameLibs(Context context, String pkgOrPid) throws Exception {
        String out = runBinaryAuto(context, "libs", pkgOrPid.trim());
        List<LoadedLibInfo> list = new ArrayList<>();
        if (out.startsWith("ERR|")) {
            throw new Exception(out.substring(4));
        }
        for (String line : out.split("\n")) {
            if (line.startsWith("LIB|")) {
                String[] parts = line.split("\\|", 6);
                if (parts.length >= 6) {
                    long sz = 0L;
                    try { sz = Long.parseLong(parts[3]); } catch (Exception ignored) {}
                    list.add(new LoadedLibInfo(parts[1], parts[2], sz, parts[4], parts[5]));
                }
            }
        }
        return list;
    }

    public static DumpResult dumpRunningSo(Context context, String pkgOrPid, String libName) {
        try {
            File outDir = getWritableLiveDumpsDir(context);
            String safePkg = pkgOrPid.replaceAll("[^A-Za-z0-9_.]", "_");
            String cleanLib = libName.contains("/") ? libName.substring(libName.lastIndexOf('/') + 1) : libName;
            File outFile = new File(outDir, safePkg + "_" + cleanLib);
            String out = runBinaryAuto(context, "dumpso", pkgOrPid.trim(), cleanLib, outFile.getAbsolutePath());
            if (out.startsWith("OK|DUMPED|")) {
                return new DumpResult(true, out, outFile);
            }
            return new DumpResult(false, out.startsWith("ERR|") ? out.substring(4) : out, null);
        } catch (Throwable e) {
            return new DumpResult(false, "Live dump error: " + e.getMessage(), null);
        }
    }

    public static DumpResult dumpRunningUnityMetadata(Context context, String pkgOrPid) {
        try {
            File outDir = getWritableLiveDumpsDir(context);
            String safePkg = pkgOrPid.replaceAll("[^A-Za-z0-9_.]", "_");
            File outFile = new File(outDir, safePkg + "_global-metadata.dat");
            String out = runBinaryAuto(context, "dumpmeta", pkgOrPid.trim(), outFile.getAbsolutePath());
            if (out.startsWith("OK|META|")) {
                return new DumpResult(true, out, outFile);
            }
            return new DumpResult(false, out.startsWith("ERR|") ? out.substring(4) : out, null);
        } catch (Throwable e) {
            return new DumpResult(false, "Meta dump error: " + e.getMessage(), null);
        }
    }

    public static List<String> externalRamScan(Context context, String pkgOrPid, String type, String value) throws Exception {
        String out = runBinaryAuto(context, "scan", pkgOrPid.trim(), type, value.trim());
        if (out.startsWith("ERR|")) throw new Exception(out.substring(4));
        List<String> hits = new ArrayList<>();
        for (String line : out.split("\n")) {
            if (line.startsWith("HIT|")) {
                hits.add(line.substring(4));
            }
        }
        return hits;
    }

    public static boolean externalRamWrite(Context context, String pkgOrPid, String addrHex, String type, String newVal) throws Exception {
        String out = runBinaryAuto(context, "write", pkgOrPid.trim(), addrHex.trim(), type, newVal.trim());
        return out.startsWith("OK|WRITTEN|");
    }
}
