package com.detorlab.apktool.engine;

import com.detorlab.apktool.util.FileHelper;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/**
 * Detor v8.1 Ultra Pure-Java Unreal Engine (.pak) Unpacker, Editor & Repacker:
 *  - Parses UE4 Pak footer (0x5A6F12E1) & index across v3..v9 (with v11/encrypted diagnostics)
 *  - Extracts individual entries or full archive to Downloads/DetorAPKTool/UnpackedPaks/
 *  - Supports Uncompressed (method=0) & Zlib block decompression (java.util.zip.Inflater)
 *  - Repacks modified .pak OR builds a brand-new patch .pak (v4 universal or v8 with Zlib table)
 */
public class Ue4PakEngine {

    public static final int UE4_PAK_MAGIC = 0x5A6F12E1;
    private static final int DEFAULT_BLOCK_SIZE = 65536;

    public static class CompBlock {
        public final long start;
        public final long end;

        public CompBlock(long start, long end) {
            this.start = start;
            this.end = end;
        }
    }

    public static class PakEntry {
        public final String path;
        public final long offset;
        public final long compressedSize;
        public final long uncompressedSize;
        public final int compressionMethod;
        public final String compressionName;
        public final boolean encrypted;
        public final int blockSize;
        public final byte[] sha1;
        public final List<CompBlock> blocks = new ArrayList<>();

        public PakEntry(String path, long offset, long compressedSize, long uncompressedSize,
                        int compressionMethod, String compressionName, boolean encrypted,
                        int blockSize, byte[] sha1) {
            this.path = path;
            this.offset = offset;
            this.compressedSize = compressedSize;
            this.uncompressedSize = uncompressedSize;
            this.compressionMethod = compressionMethod;
            this.compressionName = compressionName;
            this.encrypted = encrypted;
            this.blockSize = blockSize;
            this.sha1 = sha1;
        }

        public String displayLine() {
            String tag = encrypted ? "[ENC]" : (compressionMethod == 0 ? "[RAW]" : "[" + compressionName + "]");
            return String.format(Locale.US, "%s %s (%s)", tag, path, FileHelper.formatSize(uncompressedSize));
        }
    }

    public static class PakArchive {
        public File sourceFile;
        public int version = 4;
        public boolean indexEncrypted = false;
        public long indexOffset = 0;
        public long indexSize = 0;
        public String mountPoint = "../../../";
        public final List<String> compressionNames = new ArrayList<>();
        public final List<PakEntry> entries = new ArrayList<>();
        public String warningNote = "";

        public String summaryLine() {
            String name = sourceFile != null ? sourceFile.getName() : "New Patch .pak";
            return String.format(Locale.US, "%s | UE4 Pak v%d | Mount: %s | Entries: %d%s",
                    name, version, mountPoint, entries.size(),
                    indexEncrypted ? " [AES ENCRYPTED]" : "");
        }
    }

    public static PakArchive openArchive(File pakFile) throws Exception {
        if (pakFile == null || !pakFile.exists()) throw new Exception("Pak file not found");
        long fileLen = pakFile.length();
        if (fileLen < 44) throw new Exception("File too small to be a UE4 .pak archive");

        PakArchive arc = new PakArchive();
        arc.sourceFile = pakFile;

        try (RandomAccessFile raf = new RandomAccessFile(pakFile, "r")) {
            int tailLen = (int) Math.min(512L, fileLen);
            byte[] tail = new byte[tailLen];
            raf.seek(fileLen - tailLen);
            raf.readFully(tail);

            ByteBuffer tb = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN);
            int magicPos = -1;
            for (int i = tailLen - 4; i >= 0; i--) {
                if (tb.getInt(i) == UE4_PAK_MAGIC) {
                    magicPos = i;
                    break;
                }
            }
            if (magicPos < 0) {
                throw new Exception("UE4 Pak magic (0x5A6F12E1) not found — custom XOR/encrypted footer or non-UE4 .pak");
            }

            arc.version = (magicPos + 8 <= tailLen) ? tb.getInt(magicPos + 4) : 4;
            arc.indexOffset = (magicPos + 16 <= tailLen) ? tb.getLong(magicPos + 8) : -1L;
            arc.indexSize = (magicPos + 24 <= tailLen) ? tb.getLong(magicPos + 16) : -1L;
            arc.indexEncrypted = (arc.version >= 4 && magicPos >= 1 && tail[magicPos - 1] != 0);

            // Parse v8+ compression method names table right after 20-byte index hash
            int compTableStart = magicPos + 44; // magic(4)+ver(4)+idxOff(8)+idxSz(8)+sha1(20)
            if (arc.version >= 8 && compTableStart < tailLen) {
                for (int pos = compTableStart; pos + 32 <= tailLen; pos += 32) {
                    int end = pos;
                    while (end < pos + 32 && tail[end] != 0) end++;
                    String mName = new String(tail, pos, end - pos, StandardCharsets.US_ASCII).trim();
                    if (!mName.isEmpty()) arc.compressionNames.add(mName);
                }
            }

            if (arc.indexEncrypted) {
                arc.warningNote = "Index is AES-256 encrypted. Cannot unpack without game AES key.";
                return arc;
            }
            if (arc.indexOffset < 0 || arc.indexSize <= 0 || arc.indexOffset + arc.indexSize > fileLen) {
                throw new Exception("Invalid index bounds in .pak footer");
            }
            if (arc.indexSize > 48L * 1024L * 1024L) {
                throw new Exception("Pak index too large (>48 MB) for phone RAM");
            }

            byte[] idxBytes = new byte[(int) arc.indexSize];
            raf.seek(arc.indexOffset);
            raf.readFully(idxBytes);
            ByteBuffer ib = ByteBuffer.wrap(idxBytes).order(ByteOrder.LITTLE_ENDIAN);

            arc.mountPoint = readFString(ib);
            if (arc.mountPoint == null || arc.mountPoint.isEmpty()) arc.mountPoint = "../../../";

            if (arc.version >= 10) {
                arc.warningNote = "UE4 Pak v" + arc.version + " uses PathHashIndex/EncodedEntries. Showing scanned paths; use 'Create New Patch .pak' (v4/v8) for clean patching.";
                scanFallbackPaths(idxBytes, arc);
                return arc;
            }

            if (ib.remaining() < 4) return arc;
            int count = ib.getInt();
            if (count < 0 || count > 250000) {
                arc.warningNote = "Non-standard Pak v" + arc.version + " index layout (count=" + count + "). Showing detected paths.";
                scanFallbackPaths(idxBytes, arc);
                return arc;
            }

            for (int i = 0; i < count; i++) {
                if (ib.remaining() < 48) break;
                String name = readFString(ib);
                if (name == null) break;
                long off = ib.getLong();
                long compSz = ib.getLong();
                long uncompSz = ib.getLong();
                int compMethod = ib.getInt();
                byte[] sha1 = new byte[20];
                ib.get(sha1);

                List<CompBlock> blocks = new ArrayList<>();
                if (arc.version >= 3 && compMethod != 0) {
                    if (ib.remaining() < 4) break;
                    int bCount = ib.getInt();
                    if (bCount < 0 || bCount > 100000 || ib.remaining() < bCount * 16) break;
                    for (int b = 0; b < bCount; b++) {
                        long bs = ib.getLong();
                        long be = ib.getLong();
                        blocks.add(new CompBlock(bs, be));
                    }
                }
                boolean enc = false;
                int blkSz = 0;
                if (arc.version >= 4 && ib.remaining() >= 5) {
                    enc = (ib.get() != 0);
                    blkSz = ib.getInt();
                }

                String cName = resolveCompressionName(arc, compMethod);
                PakEntry pe = new PakEntry(name, off, compSz, uncompSz, compMethod, cName, enc, blkSz, sha1);
                pe.blocks.addAll(blocks);
                arc.entries.add(pe);
            }
        }
        return arc;
    }

    public static byte[] extractEntryBytes(PakArchive arc, PakEntry entry) throws Exception {
        if (arc == null || arc.sourceFile == null || entry == null) throw new Exception("Invalid entry");
        if (entry.encrypted) throw new Exception("Entry is AES-encrypted: " + entry.path);
        if (entry.offset < 0 || entry.uncompressedSize < 0) throw new Exception("Fallback entry (v11 encoded) — cannot raw extract");
        if (entry.uncompressedSize > 32L * 1024L * 1024L) throw new Exception("Entry > 32 MB — too large for in-app buffer");

        int inlineHeaderLen = computeInlineHeaderSize(arc.version, entry.compressionMethod, entry.blocks.size());

        try (RandomAccessFile raf = new RandomAccessFile(arc.sourceFile, "r")) {
            if (entry.compressionMethod == 0) {
                int len = (int) entry.uncompressedSize;
                byte[] out = new byte[len];
                raf.seek(entry.offset + inlineHeaderLen);
                raf.readFully(out);
                return out;
            }

            String cn = entry.compressionName.toUpperCase(Locale.US);
            if (!cn.contains("ZLIB")) {
                throw new Exception("Unsupported compression '" + entry.compressionName + "' (only Uncompressed & Zlib supported on-device)");
            }

            ByteArrayOutputStream bos = new ByteArrayOutputStream((int) Math.max(256, entry.uncompressedSize));
            if (!entry.blocks.isEmpty()) {
                for (CompBlock blk : entry.blocks) {
                    long startOff = (arc.version >= 7 && blk.start < entry.offset)
                            ? (entry.offset + blk.start) : blk.start;
                    long endOff = (arc.version >= 7 && blk.end <= entry.offset + entry.compressedSize + inlineHeaderLen && blk.start < entry.offset)
                            ? (entry.offset + blk.end) : blk.end;
                    int cLen = (int) (endOff - startOff);
                    if (cLen <= 0 || startOff < 0 || startOff + cLen > raf.length()) {
                        throw new Exception("Corrupt block bounds in " + entry.path);
                    }
                    byte[] cBuf = new byte[cLen];
                    raf.seek(startOff);
                    raf.readFully(cBuf);
                    inflateZlib(cBuf, bos);
                }
            } else {
                byte[] cBuf = new byte[(int) entry.compressedSize];
                raf.seek(entry.offset + inlineHeaderLen);
                raf.readFully(cBuf);
                inflateZlib(cBuf, bos);
            }
            return bos.toByteArray();
        }
    }

    public static int unpackAllToFolder(PakArchive arc, File outDir) throws Exception {
        if (!outDir.exists()) outDir.mkdirs();
        int count = 0;
        for (PakEntry e : arc.entries) {
            if (e.encrypted || e.offset < 0) continue;
            if (e.uncompressedSize > 24L * 1024L * 1024L) continue;
            try {
                byte[] data = extractEntryBytes(arc, e);
                String safeRel = e.path.replace("\\", "/");
                while (safeRel.startsWith("/")) safeRel = safeRel.substring(1);
                safeRel = safeRel.replace("../", "");
                File outFile = new File(outDir, safeRel);
                File parent = outFile.getParentFile();
                if (parent != null && !parent.exists()) parent.mkdirs();
                try (FileOutputStream fos = new FileOutputStream(outFile)) {
                    fos.write(data);
                }
                count++;
            } catch (Throwable ignored) {}
        }
        return count;
    }

    /**
     * Repacks an existing archive (applying overrides + deletions + newly added entries)
     * OR builds a brand-new UE4 .pak archive from overrides only (when baseArchive == null).
     * Writes clean UE4 Pak v4 (universal) or v8 (with Zlib method table).
     */
    public static int buildOrRepackPak(
            PakArchive baseArchive,
            Map<String, byte[]> overridesAndNewFiles,
            Set<String> deletedPaths,
            String mountPoint,
            int targetVersion,
            boolean useZlibCompression,
            File outPakFile
    ) throws Exception {
        int ver = (targetVersion == 8) ? 8 : 4;
        String mp = (mountPoint != null && !mountPoint.trim().isEmpty()) ? mountPoint.trim() : "../../../";
        if (!mp.endsWith("/")) mp = mp + "/";

        // Collect final map of path -> raw uncompressed bytes
        Map<String, byte[]> finalFiles = new LinkedHashMap<>();
        if (baseArchive != null && baseArchive.sourceFile != null && !baseArchive.indexEncrypted) {
            for (PakEntry pe : baseArchive.entries) {
                if (deletedPaths != null && deletedPaths.contains(pe.path)) continue;
                if (overridesAndNewFiles != null && overridesAndNewFiles.containsKey(pe.path)) {
                    finalFiles.put(pe.path, overridesAndNewFiles.get(pe.path));
                } else if (pe.offset >= 0 && !pe.encrypted) {
                    finalFiles.put(pe.path, extractEntryBytes(baseArchive, pe));
                }
            }
        }
        if (overridesAndNewFiles != null) {
            for (Map.Entry<String, byte[]> e : overridesAndNewFiles.entrySet()) {
                String cleanPath = e.getKey().replace("\\", "/");
                while (cleanPath.startsWith("/")) cleanPath = cleanPath.substring(1);
                if (deletedPaths != null && deletedPaths.contains(cleanPath)) continue;
                finalFiles.put(cleanPath, e.getValue());
            }
        }

        if (finalFiles.isEmpty()) {
            throw new Exception("No files to pack into .pak archive");
        }

        List<WrittenRecord> records = new ArrayList<>();
        try (FileOutputStream fos = new FileOutputStream(outPakFile)) {
            long cursor = 0L;

            for (Map.Entry<String, byte[]> item : finalFiles.entrySet()) {
                String path = item.getKey();
                byte[] raw = item.getValue();
                long entryStart = cursor;

                boolean compressThis = useZlibCompression && raw.length >= 64;
                int compMethod = compressThis ? 1 : 0; // 1 = Zlib in both v4 and our v8 table

                List<byte[]> compChunks = new ArrayList<>();
                List<CompBlock> blocks = new ArrayList<>();
                byte[] payloadToHash;

                if (compressThis) {
                    int numBlocks = (raw.length + DEFAULT_BLOCK_SIZE - 1) / DEFAULT_BLOCK_SIZE;
                    int hdrSize = computeInlineHeaderSize(ver, compMethod, numBlocks);
                    long relPos = hdrSize;
                    ByteArrayOutputStream allComp = new ByteArrayOutputStream();
                    for (int off = 0; off < raw.length; off += DEFAULT_BLOCK_SIZE) {
                        int chunkLen = Math.min(DEFAULT_BLOCK_SIZE, raw.length - off);
                        byte[] deflated = deflateZlib(raw, off, chunkLen);
                        compChunks.add(deflated);
                        long bStart = (ver >= 7) ? relPos : (entryStart + relPos);
                        long bEnd = bStart + deflated.length;
                        blocks.add(new CompBlock(bStart, bEnd));
                        relPos += deflated.length;
                        allComp.write(deflated);
                    }
                    payloadToHash = allComp.toByteArray();
                } else {
                    payloadToHash = raw;
                }

                byte[] sha1 = computeSha1(payloadToHash);
                long compSize = payloadToHash.length;

                // Write inline entry header (offset field is always 0 inside inline record)
                byte[] inlineHdr = encodeEntryRecord(ver, 0L, compSize, raw.length, compMethod, sha1, blocks,
                        compressThis ? DEFAULT_BLOCK_SIZE : 0);
                fos.write(inlineHdr);
                cursor += inlineHdr.length;

                if (compressThis) {
                    for (byte[] c : compChunks) {
                        fos.write(c);
                        cursor += c.length;
                    }
                } else {
                    fos.write(raw);
                    cursor += raw.length;
                }

                records.add(new WrittenRecord(path, entryStart, compSize, raw.length, compMethod, sha1, blocks,
                        compressThis ? DEFAULT_BLOCK_SIZE : 0));
            }

            // Build & write Index
            long indexOffset = cursor;
            ByteArrayOutputStream idxBos = new ByteArrayOutputStream();
            writeFString(idxBos, mp);
            writeIntLE(idxBos, records.size());
            for (WrittenRecord rec : records) {
                writeFString(idxBos, rec.path);
                byte[] recBytes = encodeEntryRecord(ver, rec.offset, rec.compSize, rec.uncompSize,
                        rec.compMethod, rec.sha1, rec.blocks, rec.blockSize);
                idxBos.write(recBytes);
            }
            byte[] indexBytes = idxBos.toByteArray();
            byte[] indexSha1 = computeSha1(indexBytes);
            fos.write(indexBytes);

            // Build & write UE4 Footer
            ByteArrayOutputStream ftr = new ByteArrayOutputStream();
            if (ver >= 7) {
                ftr.write(new byte[16]); // EncryptionKeyGuid (16 zero bytes)
            }
            ftr.write(0); // bEncryptedIndex = false
            writeIntLE(ftr, UE4_PAK_MAGIC);
            writeIntLE(ftr, ver);
            writeLongLE(ftr, indexOffset);
            writeLongLE(ftr, indexBytes.length);
            ftr.write(indexSha1); // 20 bytes
            if (ver >= 8) {
                // 4 compression method slots (32 bytes each): slot 1 = "Zlib"
                byte[] compSlots = new byte[32 * 4];
                byte[] zName = "Zlib".getBytes(StandardCharsets.US_ASCII);
                System.arraycopy(zName, 0, compSlots, 0, zName.length);
                ftr.write(compSlots);
            }
            fos.write(ftr.toByteArray());
            fos.flush();
        }
        return records.size();
    }

    private static class WrittenRecord {
        final String path;
        final long offset;
        final long compSize;
        final long uncompSize;
        final int compMethod;
        final byte[] sha1;
        final List<CompBlock> blocks;
        final int blockSize;

        WrittenRecord(String path, long offset, long compSize, long uncompSize,
                      int compMethod, byte[] sha1, List<CompBlock> blocks, int blockSize) {
            this.path = path;
            this.offset = offset;
            this.compSize = compSize;
            this.uncompSize = uncompSize;
            this.compMethod = compMethod;
            this.sha1 = sha1;
            this.blocks = blocks;
            this.blockSize = blockSize;
        }
    }

    private static int computeInlineHeaderSize(int version, int compMethod, int blockCount) {
        int size = 8 + 8 + 8 + 4 + 20; // offset + compSize + uncompSize + method + sha1
        if (version >= 3 && compMethod != 0) {
            size += 4 + blockCount * 16;
        }
        if (version >= 4) {
            size += 1 + 4; // bEncrypted + compressionBlockSize
        }
        return size;
    }

    private static byte[] encodeEntryRecord(
            int version, long offset, long compSize, long uncompSize,
            int compMethod, byte[] sha1, List<CompBlock> blocks, int blockSize
    ) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        writeLongLE(bos, offset);
        writeLongLE(bos, compSize);
        writeLongLE(bos, uncompSize);
        writeIntLE(bos, compMethod);
        bos.write(sha1, 0, 20);
        if (version >= 3 && compMethod != 0) {
            writeIntLE(bos, blocks.size());
            for (CompBlock b : blocks) {
                writeLongLE(bos, b.start);
                writeLongLE(bos, b.end);
            }
        }
        if (version >= 4) {
            bos.write(0); // bEncrypted = false
            writeIntLE(bos, blockSize);
        }
        return bos.toByteArray();
    }

    private static String resolveCompressionName(PakArchive arc, int method) {
        if (method == 0) return "RAW";
        if (arc.version < 8) {
            if (method == 1) return "Zlib";
            if (method == 2) return "Gzip";
            return "M" + method;
        }
        int idx = method - 1;
        if (idx >= 0 && idx < arc.compressionNames.size()) {
            return arc.compressionNames.get(idx);
        }
        return method == 1 ? "Zlib" : ("M" + method);
    }

    private static void scanFallbackPaths(byte[] idxBytes, PakArchive arc) {
        int start = -1;
        for (int i = 0; i < idxBytes.length && arc.entries.size() < 500; i++) {
            int b = idxBytes[i] & 0xFF;
            if (b >= 0x20 && b <= 0x7E) {
                if (start < 0) start = i;
            } else {
                if (b == 0 && start >= 0) {
                    int len = i - start;
                    if (len >= 5 && len <= 160) {
                        String s = new String(idxBytes, start, len, StandardCharsets.US_ASCII);
                        if (s.contains("/") || s.endsWith(".lua") || s.endsWith(".uasset") || s.endsWith(".ini")) {
                            arc.entries.add(new PakEntry(s, -1L, 0, 0, 0, "IDX", false, 0, new byte[20]));
                        }
                    }
                }
                start = -1;
            }
        }
    }

    private static String readFString(ByteBuffer bb) {
        if (bb.remaining() < 4) return null;
        int len = bb.getInt();
        if (len == 0) return "";
        if (len > 0) {
            if (len > 4096 || bb.remaining() < len) return null;
            byte[] buf = new byte[len];
            bb.get(buf);
            int actual = (buf[len - 1] == 0) ? len - 1 : len;
            return new String(buf, 0, actual, StandardCharsets.UTF_8);
        } else {
            int chars = -len;
            int bytes = chars * 2;
            if (chars > 4096 || bb.remaining() < bytes) return null;
            byte[] buf = new byte[bytes];
            bb.get(buf);
            String s = new String(buf, StandardCharsets.UTF_16LE);
            return s.endsWith("\0") ? s.substring(0, s.length() - 1) : s;
        }
    }

    private static void writeFString(ByteArrayOutputStream bos, String s) throws Exception {
        byte[] utf8 = s.getBytes(StandardCharsets.UTF_8);
        writeIntLE(bos, utf8.length + 1);
        bos.write(utf8);
        bos.write(0);
    }

    private static void writeIntLE(ByteArrayOutputStream bos, int v) {
        bos.write(v & 0xFF);
        bos.write((v >>> 8) & 0xFF);
        bos.write((v >>> 16) & 0xFF);
        bos.write((v >>> 24) & 0xFF);
    }

    private static void writeLongLE(ByteArrayOutputStream bos, long v) {
        for (int i = 0; i < 8; i++) {
            bos.write((int) ((v >>> (i * 8)) & 0xFFL));
        }
    }

    private static byte[] computeSha1(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return md.digest(data);
    }

    private static byte[] deflateZlib(byte[] src, int off, int len) {
        Deflater def = new Deflater(Deflater.DEFAULT_COMPRESSION);
        def.setInput(src, off, len);
        def.finish();
        ByteArrayOutputStream bos = new ByteArrayOutputStream(len);
        byte[] buf = new byte[8192];
        while (!def.finished()) {
            int n = def.deflate(buf);
            if (n <= 0) break;
            bos.write(buf, 0, n);
        }
        def.end();
        return bos.toByteArray();
    }

    private static void inflateZlib(byte[] comp, ByteArrayOutputStream out) throws Exception {
        Inflater inf = new Inflater();
        inf.setInput(comp);
        byte[] buf = new byte[16384];
        try {
            while (!inf.finished()) {
                int n = inf.inflate(buf);
                if (n <= 0) {
                    if (inf.needsInput() || inf.needsDictionary()) break;
                } else {
                    out.write(buf, 0, n);
                }
            }
        } finally {
            inf.end();
        }
    }
}
