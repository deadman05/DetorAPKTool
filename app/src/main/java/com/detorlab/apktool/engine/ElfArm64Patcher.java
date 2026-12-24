package com.detorlab.apktool.engine;

import android.content.Context;

import com.detorlab.apktool.util.FileHelper;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure-Java ELF64 ARM64 (.so) Symbol Scanner & Binary Hex Patcher:
 *  - Parses ELF64 Program Headers (PT_LOAD) to map Virtual Addresses -> exact File Offsets
 *  - Parses .dynsym/.dynstr and .symtab/.strtab for exported Java_* JNI & C++ symbols
 *  - Provides verified ARM64 machine-code presets (RET, NOP, Return True/False/999999/Float)
 *  - Applies surgical byte patches cleanly while preserving 4096-byte page alignment
 */
public class ElfArm64Patcher {

    public static final String PRESET_RET_TRUE = "RET_TRUE";
    public static final String PRESET_RET_FALSE = "RET_FALSE";
    public static final String PRESET_DISABLE_RET = "DISABLE_RET";
    public static final String PRESET_NOP = "NOP";
    public static final String PRESET_RET_999999 = "RET_999999";
    public static final String PRESET_RET_FLOAT_999999 = "RET_FLOAT_999999";

    public static final String[] PRESET_LABELS = {
        "Return True (MOV W0, #1; RET)",
        "Return False (MOV W0, #0; RET)",
        "Disable Function (RET)",
        "Skip Instruction (NOP)",
        "Return 999999 Int (MOVZ/MOVK W0; RET)",
        "Return 999999.0f Float (FMOV S0; RET)",
        "Custom ARM64 Hex Bytes"
    };

    public static final String[] PRESET_KEYS = {
        PRESET_RET_TRUE,
        PRESET_RET_FALSE,
        PRESET_DISABLE_RET,
        PRESET_NOP,
        PRESET_RET_999999,
        PRESET_RET_FLOAT_999999,
        "CUSTOM"
    };

    public static class ElfSymbol {
        public final String libPath;
        public final String name;
        public final long vaddr;
        public final long fileOffset;
        public final long size;

        public ElfSymbol(String libPath, String name, long vaddr, long fileOffset, long size) {
            this.libPath = libPath;
            this.name = name;
            this.vaddr = vaddr;
            this.fileOffset = fileOffset;
            this.size = size;
        }

        public String displayLine() {
            String shortLib = libPath.contains("/") ? libPath.substring(libPath.lastIndexOf('/') + 1) : libPath;
            return String.format(Locale.US, "[0x%X] %s :: %s", fileOffset, shortLib, name);
        }
    }

    public static class NativePatchRule {
        public final String libPath;
        public final long fileOffset;
        public final byte[] patchBytes;
        public final String label;

        public NativePatchRule(String libPath, long fileOffset, byte[] patchBytes, String label) {
            this.libPath = libPath;
            this.fileOffset = fileOffset;
            this.patchBytes = patchBytes;
            this.label = label;
        }

        public String summary() {
            String shortLib = libPath.contains("/") ? libPath.substring(libPath.lastIndexOf('/') + 1) : libPath;
            return String.format(Locale.US, "%s @ 0x%X -> %s (%s)",
                    shortLib, fileOffset, label, bytesToHex(patchBytes));
        }
    }

    public static class NativeScanResult {
        public final List<String> arm64Libs = new ArrayList<>();
        public final List<ElfSymbol> symbols = new ArrayList<>();
        public final List<String> editableAssets = new ArrayList<>();
    }

    private static class LoadSegment {
        final long pOffset;
        final long pVaddr;
        final long pFilesz;

        LoadSegment(long pOffset, long pVaddr, long pFilesz) {
            this.pOffset = pOffset;
            this.pVaddr = pVaddr;
            this.pFilesz = pFilesz;
        }
    }

    public static byte[] getPresetBytes(String presetKey) {
        if (PRESET_RET_TRUE.equals(presetKey)) {
            return parseHexBytes("20 00 80 52 C0 03 5F D6");
        } else if (PRESET_RET_FALSE.equals(presetKey)) {
            return parseHexBytes("00 00 80 52 C0 03 5F D6");
        } else if (PRESET_DISABLE_RET.equals(presetKey)) {
            return parseHexBytes("C0 03 5F D6");
        } else if (PRESET_NOP.equals(presetKey)) {
            return parseHexBytes("1F 20 03 D5");
        } else if (PRESET_RET_999999.equals(presetKey)) {
            return parseHexBytes("E0 47 88 52 E0 01 A0 72 C0 03 5F D6");
        } else if (PRESET_RET_FLOAT_999999.equals(presetKey)) {
            return parseHexBytes("00 7E 84 52 80 2E A9 72 00 00 27 1E C0 03 5F D6");
        }
        return null;
    }

    public static byte[] parseHexBytes(String hexInput) {
        if (hexInput == null) return null;
        String clean = hexInput.replaceAll("[^0-9A-Fa-f]", "");
        if (clean.isEmpty() || (clean.length() % 2) != 0) return null;
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    public static long parseHexOffset(String offsetStr) {
        if (offsetStr == null) return -1;
        String clean = offsetStr.trim().toLowerCase(Locale.US);
        if (clean.startsWith("0x")) clean = clean.substring(2);
        clean = clean.replaceAll("[^0-9a-f]", "");
        if (clean.isEmpty()) return -1;
        try {
            return Long.parseLong(clean, 16);
        } catch (Exception e) {
            return -1;
        }
    }

    public static String bytesToHex(byte[] bytes) {
        if (bytes == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(' ');
            sb.append(String.format(Locale.US, "%02X", bytes[i] & 0xFF));
        }
        return sb.toString();
    }

    public static NativeScanResult scanNativeAndAssets(Context context, File baseOrBundle, List<File> splits) throws Exception {
        NativeScanResult result = new NativeScanResult();
        List<File> filesToInspect = new ArrayList<>();
        File tempDir = null;

        if (FileHelper.isBundleExtension(baseOrBundle.getName())) {
            tempDir = new File(context.getCacheDir(), "elfscan_" + System.currentTimeMillis());
            tempDir.mkdirs();
            try (ZipFile zf = new ZipFile(baseOrBundle)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                int idx = 0;
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    if (!e.isDirectory() && e.getName().toLowerCase(Locale.US).endsWith(".apk")) {
                        File f = new File(tempDir, (++idx) + ".apk");
                        try (InputStream is = zf.getInputStream(e); OutputStream os = new FileOutputStream(f)) {
                            byte[] buf = new byte[32768];
                            int len;
                            while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                        }
                        filesToInspect.add(f);
                    }
                }
            }
        } else {
            filesToInspect.add(baseOrBundle);
            if (splits != null) filesToInspect.addAll(splits);
        }

        try {
            for (File apk : filesToInspect) {
                try (ZipFile zf = new ZipFile(apk)) {
                    Enumeration<? extends ZipEntry> en = zf.entries();
                    while (en.hasMoreElements()) {
                        ZipEntry entry = en.nextElement();
                        if (entry.isDirectory()) continue;
                        String name = entry.getName();
                        String lower = name.toLowerCase(Locale.US);

                        if (name.startsWith("lib/arm64-v8a/") && name.endsWith(".so")) {
                            if (!result.arm64Libs.contains(name)) result.arm64Libs.add(name);
                            // Parse ELF64 symbols up to 48 MB so we stay OOM-safe
                            if (entry.getSize() > 64 && entry.getSize() <= 48 * 1024 * 1024) {
                                byte[] soBytes = readAll(zf.getInputStream(entry));
                                parseElf64Symbols(name, soBytes, result.symbols);
                            }
                        } else if ((lower.startsWith("assets/") || lower.startsWith("res/raw/"))
                                && (lower.endsWith(".json") || lower.endsWith(".xml")
                                || lower.endsWith(".plist") || lower.endsWith(".cfg")
                                || lower.endsWith(".ini") || lower.endsWith(".txt") || lower.endsWith(".lua"))
                                && entry.getSize() > 0 && entry.getSize() <= 15 * 1024 * 1024) {
                            if (!result.editableAssets.contains(name)) result.editableAssets.add(name);
                        }
                    }
                } catch (Exception ignored) {}
            }
        } finally {
            if (tempDir != null) {
                File[] fs = tempDir.listFiles();
                if (fs != null) for (File f : fs) f.delete();
                tempDir.delete();
            }
        }

        Collections.sort(result.arm64Libs);
        Collections.sort(result.editableAssets);
        Collections.sort(result.symbols, (a, b) -> {
            boolean aJni = a.name.startsWith("Java_");
            boolean bJni = b.name.startsWith("Java_");
            if (aJni != bJni) return aJni ? -1 : 1;
            return a.name.compareToIgnoreCase(b.name);
        });
        return result;
    }

    public static byte[] readEntryFromBundle(Context context, File baseOrBundle, List<File> splits, String targetEntryPath) throws Exception {
        if (FileHelper.isBundleExtension(baseOrBundle.getName())) {
            File tempDir = new File(context.getCacheDir(), "assetread_" + System.currentTimeMillis());
            tempDir.mkdirs();
            try (ZipFile zf = new ZipFile(baseOrBundle)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                int idx = 0;
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    if (!e.isDirectory() && e.getName().toLowerCase(Locale.US).endsWith(".apk")) {
                        File f = new File(tempDir, (++idx) + ".apk");
                        try (InputStream is = zf.getInputStream(e); OutputStream os = new FileOutputStream(f)) {
                            byte[] buf = new byte[32768];
                            int len;
                            while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                        }
                        byte[] found = readSingleZipEntry(f, targetEntryPath);
                        if (found != null) return found;
                    }
                }
            } finally {
                File[] fs = tempDir.listFiles();
                if (fs != null) for (File f : fs) f.delete();
                tempDir.delete();
            }
            return null;
        }

        byte[] baseHit = readSingleZipEntry(baseOrBundle, targetEntryPath);
        if (baseHit != null) return baseHit;
        if (splits != null) {
            for (File sp : splits) {
                byte[] hit = readSingleZipEntry(sp, targetEntryPath);
                if (hit != null) return hit;
            }
        }
        return null;
    }

    private static byte[] readSingleZipEntry(File apk, String entryPath) {
        try (ZipFile zf = new ZipFile(apk)) {
            ZipEntry e = zf.getEntry(entryPath);
            if (e != null) return readAll(zf.getInputStream(e));
        } catch (Exception ignored) {}
        return null;
    }

    public static int applyNativePatches(byte[] soBytes, List<NativePatchRule> rules) {
        if (soBytes == null || rules == null || rules.isEmpty()) return 0;
        int applied = 0;
        for (NativePatchRule rule : rules) {
            if (rule.patchBytes == null || rule.patchBytes.length == 0) continue;
            if (rule.fileOffset < 0 || rule.fileOffset + rule.patchBytes.length > soBytes.length) continue;
            System.arraycopy(rule.patchBytes, 0, soBytes, (int) rule.fileOffset, rule.patchBytes.length);
            applied++;
        }
        return applied;
    }

    private static void parseElf64Symbols(String libPath, byte[] data, List<ElfSymbol> outSymbols) {
        if (data == null || data.length < 64) return;
        if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return;
        if (data[4] != 2 || data[5] != 1) return; // Must be ELF64 Little-Endian

        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int eMachine = buf.getShort(18) & 0xFFFF;
        if (eMachine != 183) return; // EM_AARCH64 = 183

        long ePhoff = buf.getLong(32);
        long eShoff = buf.getLong(40);
        int ePhentsize = buf.getShort(54) & 0xFFFF;
        int ePhnum = buf.getShort(56) & 0xFFFF;
        int eShentsize = buf.getShort(58) & 0xFFFF;
        int eShnum = buf.getShort(60) & 0xFFFF;

        // Read PT_LOAD program headers for accurate vaddr -> fileOffset mapping
        List<LoadSegment> loads = new ArrayList<>();
        if (ePhoff > 0 && ePhentsize >= 56 && ePhnum > 0) {
            for (int i = 0; i < ePhnum; i++) {
                long off = ePhoff + (long) i * ePhentsize;
                if (off + 56 > data.length) break;
                int pType = buf.getInt((int) off);
                if (pType == 1) { // PT_LOAD
                    long pOffset = buf.getLong((int) off + 8);
                    long pVaddr = buf.getLong((int) off + 16);
                    long pFilesz = buf.getLong((int) off + 32);
                    loads.add(new LoadSegment(pOffset, pVaddr, pFilesz));
                }
            }
        }

        if (eShoff <= 0 || eShentsize < 64 || eShnum <= 0) return;

        Map<String, ElfSymbol> unique = new LinkedHashMap<>();

        for (int i = 0; i < eShnum; i++) {
            long shPos = eShoff + (long) i * eShentsize;
            if (shPos + 64 > data.length) break;
            int shType = buf.getInt((int) shPos + 4);
            // SHT_SYMTAB = 2, SHT_DYNSYM = 11
            if (shType != 2 && shType != 11) continue;

            long symOffset = buf.getLong((int) shPos + 24);
            long symSize = buf.getLong((int) shPos + 32);
            int strTabIdx = buf.getInt((int) shPos + 40);
            long symEntSize = buf.getLong((int) shPos + 56);
            if (symEntSize < 24 || strTabIdx < 0 || strTabIdx >= eShnum) continue;

            long strShPos = eShoff + (long) strTabIdx * eShentsize;
            if (strShPos + 64 > data.length) continue;
            long strOffset = buf.getLong((int) strShPos + 24);
            long strSize = buf.getLong((int) strShPos + 32);
            if (strOffset < 0 || strOffset + strSize > data.length) continue;

            long count = symSize / symEntSize;
            for (long s = 0; s < count; s++) {
                long entPos = symOffset + s * symEntSize;
                if (entPos + 24 > data.length) break;

                int stName = buf.getInt((int) entPos);
                int stInfo = data[(int) entPos + 4] & 0xFF;
                int stShndx = buf.getShort((int) entPos + 6) & 0xFFFF;
                long stValue = buf.getLong((int) entPos + 8);
                long stSize = buf.getLong((int) entPos + 16);

                int symType = stInfo & 0x0F; // STT_FUNC = 2
                if (symType != 2 || stShndx == 0 || stValue == 0) continue;

                String name = readCString(data, (int) (strOffset + stName), (int) (strOffset + strSize));
                if (name == null || name.length() < 4) continue;
                if (!isUsefulSymbolName(name)) continue;

                long fileOff = vaddrToFileOffset(stValue, loads);
                if (fileOff < 0 || fileOff + 4 > data.length) continue;

                if (!unique.containsKey(name) && unique.size() < 600) {
                    unique.put(name, new ElfSymbol(libPath, name, stValue, fileOff, stSize));
                }
            }
        }
        outSymbols.addAll(unique.values());
    }

    private static boolean isUsefulSymbolName(String name) {
        if (name.startsWith("Java_")) return true;
        if (name.startsWith("_Z")) {
            String l = name.toLowerCase(Locale.US);
            return l.contains("fuel") || l.contains("health") || l.contains("damage")
                    || l.contains("die") || l.contains("death") || l.contains("neck")
                    || l.contains("coin") || l.contains("gem") || l.contains("diamond")
                    || l.contains("ammo") || l.contains("nitro") || l.contains("boost")
                    || l.contains("adfree") || l.contains("premium") || l.contains("vip")
                    || l.contains("god") || l.contains("invinc") || l.contains("unlock");
        }
        return false;
    }

    private static long vaddrToFileOffset(long vaddr, List<LoadSegment> loads) {
        for (LoadSegment seg : loads) {
            if (vaddr >= seg.pVaddr && vaddr < seg.pVaddr + seg.pFilesz) {
                return (vaddr - seg.pVaddr) + seg.pOffset;
            }
        }
        return vaddr; // Fallback if flat mapped
    }

    private static String readCString(byte[] data, int start, int limit) {
        if (start < 0 || start >= limit || start >= data.length) return null;
        int end = start;
        int max = Math.min(limit, Math.min(data.length, start + 220));
        while (end < max && data[end] != 0) end++;
        if (end == start) return null;
        return new String(data, start, end - start, StandardCharsets.UTF_8);
    }

    private static byte[] readAll(InputStream is) throws Exception {
        try (InputStream in = is) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int len;
            while ((len = in.read(buf)) > 0) bos.write(buf, 0, len);
            return bos.toByteArray();
        }
    }
}
