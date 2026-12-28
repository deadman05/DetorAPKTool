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
import java.util.List;
import java.util.Locale;

/**
 * Detor v8.2 Ultra VMOS / Root External Live Runtime Dumper Bridge:
 *  - Extracts NDK-compiled ARM64 `detor_rootdump_arm64` binary & runs via `su -c`
 *  - Lists live running game `.so` bases, dumps decrypted `.so` with ELF64 header fix,
 *    dumps decrypted Unity `global-metadata.dat` from RAM, and runs zero-repack RAM scan/write!
 */
public class RootLiveDumperEngine {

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

    private static File ensureBinaryExtracted(Context context) throws Exception {
        File bin = new File(context.getFilesDir(), "detor_rootdump_v82");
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

    private static String runSuBinary(Context context, String args) throws Exception {
        File bin = ensureBinaryExtracted(context);
        String cmd = "chmod 755 \"" + bin.getAbsolutePath() + "\" 2>/dev/null; \""
                + bin.getAbsolutePath() + "\" " + args;
        Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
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

    public static String checkRootStatus(Context context) {
        try {
            String out = runSuBinary(context, "check");
            if (out.startsWith("OK|")) {
                return "VMOS / Root READY (" + out.replace("OK|", "") + ") — Zero-Repack Live .so & RAM Dumper Active!";
            }
            return "Root (su) unavailable: " + (out.isEmpty() ? "Run inside VMOS/F1 VM (64-bit Root ON) or Rooted phone" : out);
        } catch (Throwable e) {
            return "Non-Root Device Detected — Use VMOS (64-bit Root ON) for BGMI, or use 'Inject RAM Scanner' above for Non-Root Unity/Offline games!";
        }
    }

    public static List<LoadedLibInfo> listRunningGameLibs(Context context, String pkg) throws Exception {
        String out = runSuBinary(context, "libs \"" + pkg.trim() + "\"");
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

    public static DumpResult dumpRunningSo(Context context, String pkg, String libName) {
        try {
            File outDir = getLiveDumpsDir();
            String safePkg = pkg.replaceAll("[^A-Za-z0-9_.]", "_");
            String cleanLib = libName.contains("/") ? libName.substring(libName.lastIndexOf('/') + 1) : libName;
            File outFile = new File(outDir, safePkg + "_" + cleanLib);
            String out = runSuBinary(context, "dumpso \"" + pkg.trim() + "\" \"" + cleanLib + "\" \"" + outFile.getAbsolutePath() + "\"");
            if (out.startsWith("OK|DUMPED|")) {
                return new DumpResult(true, out, outFile);
            }
            return new DumpResult(false, out.startsWith("ERR|") ? out.substring(4) : out, null);
        } catch (Throwable e) {
            return new DumpResult(false, "Root/su error: " + e.getMessage(), null);
        }
    }

    public static DumpResult dumpRunningUnityMetadata(Context context, String pkg) {
        try {
            File outDir = getLiveDumpsDir();
            String safePkg = pkg.replaceAll("[^A-Za-z0-9_.]", "_");
            File outFile = new File(outDir, safePkg + "_global-metadata.dat");
            String out = runSuBinary(context, "dumpmeta \"" + pkg.trim() + "\" \"" + outFile.getAbsolutePath() + "\"");
            if (out.startsWith("OK|META|")) {
                return new DumpResult(true, out, outFile);
            }
            return new DumpResult(false, out.startsWith("ERR|") ? out.substring(4) : out, null);
        } catch (Throwable e) {
            return new DumpResult(false, "Root/su error: " + e.getMessage(), null);
        }
    }

    public static List<String> externalRamScan(Context context, String pkg, String type, String value) throws Exception {
        String out = runSuBinary(context, "scan \"" + pkg.trim() + "\" \"" + type + "\" \"" + value.trim() + "\"");
        if (out.startsWith("ERR|")) throw new Exception(out.substring(4));
        List<String> hits = new ArrayList<>();
        for (String line : out.split("\n")) {
            if (line.startsWith("HIT|")) {
                hits.add(line.substring(4));
            }
        }
        return hits;
    }

    public static boolean externalRamWrite(Context context, String pkg, String addrHex, String type, String newVal) throws Exception {
        String out = runSuBinary(context, "write \"" + pkg.trim() + "\" \"" + addrHex.trim() + "\" \"" + type + "\" \"" + newVal.trim() + "\"");
        return out.startsWith("OK|WRITTEN|");
    }
}
