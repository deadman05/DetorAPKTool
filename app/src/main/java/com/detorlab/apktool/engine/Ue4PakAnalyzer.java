package com.detorlab.apktool.engine;

import com.detorlab.apktool.util.FileHelper;

import java.io.File;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Detor v8.0 Ultra UE4 .pak Inspector & Lua Script Deobfuscation / Payload Analyzer:
 *  - Inspects Unreal Engine .pak files (magic 0x5A6F12E1, Pak versions v3..v11, encryption flag, index offset/size, mount point, embedded .lua/.uasset paths)
 *  - Decodes Lua decimal escape sequences (\049\098...) & analyzes encrypted Lua loaders (XChaCha20, AES, Base64, Online Auth, Engine Hooks)
 */
public class Ue4PakAnalyzer {

    private static final int UE4_PAK_MAGIC = 0x5A6F12E1;
    private static final Pattern LUA_DEC_ESCAPE = Pattern.compile("\\\\(\\d{1,3})");
    private static final Pattern URL_PATTERN = Pattern.compile("https?://[A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=%-]+");

    public static String inspectPakFile(File pakFile) {
        if (pakFile == null || !pakFile.exists()) return "File not found.";
        long fileLen = pakFile.length();
        StringBuilder sb = new StringBuilder();
        sb.append("=== UE4 .PAK FILE INSPECTOR ===\n");
        sb.append("File : ").append(pakFile.getName()).append("\n");
        sb.append("Size : ").append(FileHelper.formatSize(fileLen)).append(" (").append(fileLen).append(" bytes)\n\n");

        if (fileLen < 44) {
            sb.append("[WARN] File too small to be a valid UE4 .pak archive.");
            return sb.toString();
        }

        try (RandomAccessFile raf = new RandomAccessFile(pakFile, "r")) {
            int tailLen = (int) Math.min(512L, fileLen);
            byte[] tail = new byte[tailLen];
            raf.seek(fileLen - tailLen);
            raf.readFully(tail);

            int magicPos = -1;
            ByteBuffer tb = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN);
            for (int i = tailLen - 4; i >= 0; i--) {
                if (tb.getInt(i) == UE4_PAK_MAGIC) {
                    magicPos = i;
                    break;
                }
            }

            if (magicPos < 0) {
                sb.append("[INFO] Standard UE4 Pak magic (0x5A6F12E1) not found in footer.\n");
                sb.append("This .pak may use custom XOR/obfuscated footer encryption or non-UE4 archive format.\n");
                return sb.toString();
            }

            int version = (magicPos + 8 <= tailLen) ? tb.getInt(magicPos + 4) : -1;
            long indexOffset = (magicPos + 16 <= tailLen) ? tb.getLong(magicPos + 8) : -1L;
            long indexSize = (magicPos + 24 <= tailLen) ? tb.getLong(magicPos + 16) : -1L;
            boolean encryptedIndex = (magicPos >= 1 && tail[magicPos - 1] != 0);

            sb.append("Magic           : 0x5A6F12E1 (Valid Unreal Engine Pak)\n");
            sb.append("Pak Version     : v").append(version).append("\n");
            sb.append("Index Encrypted : ").append(encryptedIndex ? "YES (AES-256 Encrypted Index)" : "NO (Readable Index)").append("\n");
            sb.append(String.format(Locale.US, "Index Offset    : 0x%X (%d)\n", indexOffset, indexOffset));
            sb.append(String.format(Locale.US, "Index Size      : %s (%d bytes)\n\n", FileHelper.formatSize(Math.max(0, indexSize)), indexSize));

            if (!encryptedIndex && indexOffset >= 0 && indexSize > 0 && indexOffset + indexSize <= fileLen) {
                int readLen = (int) Math.min(indexSize, 256L * 1024L);
                byte[] idxBuf = new byte[readLen];
                raf.seek(indexOffset);
                raf.readFully(idxBuf);

                // Extract mount point (FString: int32 len + chars)
                if (readLen >= 8) {
                    int mpLen = ByteBuffer.wrap(idxBuf, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                    if (mpLen > 1 && mpLen < 256 && 4 + mpLen <= readLen) {
                        String mount = new String(idxBuf, 4, mpLen - 1, StandardCharsets.UTF_8);
                        sb.append("Mount Point     : ").append(mount).append("\n");
                    }
                }

                // Scan readable ASCII paths inside the index
                Set<String> paths = new LinkedHashSet<>();
                Set<String> luaPaths = new LinkedHashSet<>();
                int start = -1;
                for (int i = 0; i < readLen; i++) {
                    int b = idxBuf[i] & 0xFF;
                    if (b >= 0x20 && b <= 0x7E) {
                        if (start < 0) start = i;
                    } else {
                        if (b == 0 && start >= 0) {
                            int len = i - start;
                            if (len >= 5 && len <= 160) {
                                String s = new String(idxBuf, start, len, StandardCharsets.US_ASCII);
                                if (s.contains("/") || s.endsWith(".lua") || s.endsWith(".uasset")
                                        || s.endsWith(".uexp") || s.endsWith(".ini") || s.endsWith(".json")) {
                                    paths.add(s);
                                    if (s.toLowerCase(Locale.US).contains(".lua")) luaPaths.add(s);
                                }
                            }
                        }
                        start = -1;
                    }
                }

                sb.append("Embedded Entries: ").append(paths.size()).append(" path(s) found\n");
                if (!luaPaths.isEmpty()) {
                    sb.append("\n[!] LUA SCRIPTS INSIDE PAK (").append(luaPaths.size()).append("):\n");
                    for (String lp : luaPaths) sb.append("  • ").append(lp).append("\n");
                }
                sb.append("\n--- Sample Paths (first 60) ---\n");
                int shown = 0;
                for (String p : paths) {
                    sb.append("  ").append(p).append("\n");
                    if (++shown >= 60) break;
                }
            } else if (encryptedIndex) {
                sb.append("Note: Index is AES-encrypted. Extract AES key from libUE4.so / runtime to unpack.\n");
            }
        } catch (Exception e) {
            sb.append("[ERROR] ").append(e.getMessage());
        }
        return sb.toString();
    }

    /**
     * Decodes Lua decimal escape strings (\049\098\051...) and inspects encrypted Lua loaders
     * (like MEOW_ENCRYPTED_LOCAL_V2, XChaCha20-Poly1305, online key fetchers, UE4 UnLua/slua hooks).
     */
    public static String inspectLuaScript(String fileName, byte[] rawBytes) {
        if (rawBytes == null || rawBytes.length == 0) return "Empty Lua file.";
        String text = new String(rawBytes, StandardCharsets.UTF_8);
        String decoded = decodeLuaDecimalEscapes(text);
        String lower = decoded.toLowerCase(Locale.US);

        StringBuilder sb = new StringBuilder();
        sb.append("=== LUA SCRIPT INSPECTOR & ESCAPE DECODER ===\n");
        sb.append("File : ").append(fileName).append("\n");
        sb.append("Read : ").append(FileHelper.formatSize(rawBytes.length)).append(" inspected\n\n");

        // Detect loader / encryption type
        List<String> tags = new ArrayList<>();
        if (lower.contains("hchacha20") || lower.contains("chacha") || lower.contains("aead.decrypt")) {
            tags.add("XChaCha20-Poly1305 AEAD Encryption");
        }
        if (lower.contains("meow_encrypted") || lower.contains("meowlocalpayload")) {
            tags.add("Meow Encrypted Local V2 Loader");
        }
        if (lower.contains("fetchonline") || lower.contains("embeddedlogin")) {
            tags.add("Online Auth / Key Fetcher Required (Cannot decrypt offline without server key)");
        }
        if (lower.contains("dofile") || lower.contains("loadfile") || lower.contains("loadstring")) {
            tags.add("Dynamic Script Loader (dofile/loadstring)");
        }
        if (lower.contains("gg.searchnumber") || lower.contains("gg.setvalues")) {
            tags.add("GameGuardian Script");
        }
        if (lower.contains("uworld") || lower.contains("gameplaystatics") || lower.contains("canvas")
                || lower.contains("unlua") || lower.contains("slua") || lower.contains("k2_getactorlocation")) {
            tags.add("UE4 In-Engine Lua (UnLua/slua) Hook");
        }
        if (rawBytes.length >= 4 && rawBytes[0] == 0x1B && rawBytes[1] == 'L' && rawBytes[2] == 'u' && rawBytes[3] == 'a') {
            tags.add("Compiled Lua Bytecode (\\x1BLua)");
        }

        sb.append("Detected Mechanisms:\n");
        if (tags.isEmpty()) {
            sb.append("  • Plain / Standard Lua Script\n");
        } else {
            for (String t : tags) sb.append("  • ").append(t).append("\n");
        }

        // Extract decoded Id / Sha / Size metadata if present
        Matcher idM = Pattern.compile("Id\\s*=\\s*\"([^\"]{4,80})\"").matcher(decoded);
        Matcher shaM = Pattern.compile("Sha\\s*=\\s*\"([^\"]{16,96})\"").matcher(decoded);
        Matcher szM = Pattern.compile("Size\\s*=\\s*(\\d+)").matcher(decoded);
        if (idM.find() || shaM.find() || szM.find()) {
            sb.append("\nDecoded Payload Header:\n");
            idM.reset(); shaM.reset(); szM.reset();
            if (idM.find()) sb.append("  Payload ID   : ").append(idM.group(1)).append("\n");
            if (shaM.find()) sb.append("  Payload SHA  : ").append(shaM.group(1)).append("\n");
            if (szM.find()) sb.append("  Payload Size : ").append(szM.group(1)).append(" bytes\n");
        }

        // Extract decoded escaped strings that became readable!
        Set<String> decodedStrings = new LinkedHashSet<>();
        Matcher strM = Pattern.compile("\"((?:\\\\\\d{1,3}){3,})\"").matcher(text);
        while (strM.find() && decodedStrings.size() < 40) {
            String plain = decodeLuaDecimalEscapes(strM.group(1)).trim();
            if (plain.length() >= 3) decodedStrings.add(plain);
        }
        if (!decodedStrings.isEmpty()) {
            sb.append("\nDecoded Obfuscated Strings (").append(decodedStrings.size()).append("):\n");
            for (String ds : decodedStrings) {
                sb.append("  \"").append(ds.replace("\n", "\\n")).append("\"\n");
            }
        }

        // Extract URLs
        Set<String> urls = new LinkedHashSet<>();
        Matcher um = URL_PATTERN.matcher(decoded);
        while (um.find() && urls.size() < 20) urls.add(um.group());
        if (!urls.isEmpty()) {
            sb.append("\nExtracted URLs:\n");
            for (String u : urls) sb.append("  ").append(u).append("\n");
        }

        return sb.toString();
    }

    public static String decodeLuaDecimalEscapes(String input) {
        if (input == null || !input.contains("\\")) return input != null ? input : "";
        Matcher m = LUA_DEC_ESCAPE.matcher(input);
        StringBuffer out = new StringBuffer();
        while (m.find()) {
            try {
                int code = Integer.parseInt(m.group(1));
                if (code >= 0 && code <= 255) {
                    m.appendReplacement(out, Matcher.quoteReplacement(String.valueOf((char) code)));
                    continue;
                }
            } catch (Exception ignored) {}
            m.appendReplacement(out, Matcher.quoteReplacement(m.group(0)));
        }
        m.appendTail(out);
        return out.toString();
    }
}
