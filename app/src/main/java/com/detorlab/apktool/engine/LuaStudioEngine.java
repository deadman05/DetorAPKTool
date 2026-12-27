package com.detorlab.apktool.engine;

import android.util.Base64;

import com.detorlab.apktool.util.FileHelper;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Detor v8.1 Ultra Lua Script Studio Engine:
 *  - Multi-Layer Deobfuscator:
 *      1) Decimal escapes (\049\098...) -> printable ASCII (keeps valid Lua syntax!)
 *      2) Hex escapes (\x68\x65...) -> printable ASCII
 *      3) string.char(65, 66, ...) constant folding -> "AB..."
 *      4) Constant string concatenation folding ("foo" .. "bar" -> "foobar")
 *  - Smart Lua Beautifier / Formatter (splits 1-line minified Lua & auto-indents blocks)
 *  - Compact Lua Minifier (strips comments & redundant whitespace while preserving strings)
 *  - Deep Loader / Encryption / UE4 UnLua / GameGuardian Analyzer + Base64 Payload Inspector
 */
public class LuaStudioEngine {

    private static final Pattern DEC_ESCAPE = Pattern.compile("\\\\(\\d{1,3})");
    private static final Pattern HEX_ESCAPE = Pattern.compile("\\\\x([0-9A-Fa-f]{2})");
    private static final Pattern STRING_CHAR_CALL = Pattern.compile("string\\.char\\s*\\(([0-9,\\s]+)\\)");
    private static final Pattern CONCAT_STRINGS = Pattern.compile("\"([^\"\\\\\\n]{1,120})\"\\s*\\.\\.\\s*\"([^\"\\\\\\n]{1,120})\"");
    private static final Pattern URL_PATTERN = Pattern.compile("https?://[A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=%-]+");
    private static final Pattern B64_BLOB_PATTERN = Pattern.compile("Data\\s*=\\s*\"([A-Za-z0-9_+/=-]{64,})\"");

    private static final Set<String> INDENT_OPEN_WORDS = new HashSet<>(Arrays.asList(
            "function", "then", "do", "repeat"
    ));

    public static class DeobfResult {
        public final String output;
        public final int decEscapesDecoded;
        public final int hexEscapesDecoded;
        public final int stringCharsFolded;
        public final int concatsFolded;

        public DeobfResult(String output, int dec, int hex, int sc, int cc) {
            this.output = output;
            this.decEscapesDecoded = dec;
            this.hexEscapesDecoded = hex;
            this.stringCharsFolded = sc;
            this.concatsFolded = cc;
        }

        public String statsLine() {
            return String.format(Locale.US, "Decoded: %d dec-escapes | %d hex-escapes | %d string.char() | %d concats",
                    decEscapesDecoded, hexEscapesDecoded, stringCharsFolded, concatsFolded);
        }
    }

    public static DeobfResult deobfuscate(String source) {
        if (source == null || source.isEmpty()) return new DeobfResult("", 0, 0, 0, 0);

        int[] decCnt = {0};
        int[] hexCnt = {0};
        int[] scCnt = {0};
        int[] ccCnt = {0};

        // 1. Decode decimal escapes (\049 -> 1), keeping control chars properly escaped for valid Lua
        String cur = decodeEscapesSafely(source, DEC_ESCAPE, 10, decCnt);

        // 2. Decode hex escapes (\x41 -> A)
        cur = decodeEscapesSafely(cur, HEX_ESCAPE, 16, hexCnt);

        // 3. Fold string.char(72, 101, 108, 108, 111) -> "Hello"
        Matcher scm = STRING_CHAR_CALL.matcher(cur);
        StringBuffer scBuf = new StringBuffer();
        while (scm.find()) {
            String[] nums = scm.group(1).split(",");
            StringBuilder plain = new StringBuilder();
            boolean allPrintable = nums.length > 0 && nums.length <= 256;
            for (String nStr : nums) {
                String t = nStr.trim();
                if (t.isEmpty()) continue;
                try {
                    int code = Integer.parseInt(t);
                    if (code >= 32 && code <= 126) {
                        if (code == '"' || code == '\\') plain.append('\\');
                        plain.append((char) code);
                    } else if (code == 10) {
                        plain.append("\\n");
                    } else if (code == 9) {
                        plain.append("\\t");
                    } else {
                        allPrintable = false;
                        break;
                    }
                } catch (Exception e) {
                    allPrintable = false;
                    break;
                }
            }
            if (allPrintable && plain.length() > 0) {
                scCnt[0]++;
                scm.appendReplacement(scBuf, Matcher.quoteReplacement("\"" + plain + "\""));
            } else {
                scm.appendReplacement(scBuf, Matcher.quoteReplacement(scm.group(0)));
            }
        }
        scm.appendTail(scBuf);
        cur = scBuf.toString();

        // 4. Fold simple literal concatenations ("a" .. "b" -> "ab") up to 4 passes
        for (int pass = 0; pass < 4; pass++) {
            Matcher cm = CONCAT_STRINGS.matcher(cur);
            StringBuffer cb = new StringBuffer();
            boolean changed = false;
            while (cm.find()) {
                ccCnt[0]++;
                changed = true;
                cm.appendReplacement(cb, Matcher.quoteReplacement("\"" + cm.group(1) + cm.group(2) + "\""));
            }
            cm.appendTail(cb);
            cur = cb.toString();
            if (!changed) break;
        }

        return new DeobfResult(cur, decCnt[0], hexCnt[0], scCnt[0], ccCnt[0]);
    }

    private static String decodeEscapesSafely(String input, Pattern pat, int radix, int[] counter) {
        Matcher m = pat.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            try {
                int code = Integer.parseInt(m.group(1), radix);
                if (code >= 32 && code <= 126) {
                    String rep;
                    if (code == '"') rep = "\\\"";
                    else if (code == '\\') rep = "\\\\";
                    else rep = String.valueOf((char) code);
                    counter[0]++;
                    m.appendReplacement(sb, Matcher.quoteReplacement(rep));
                    continue;
                } else if (code == 10) {
                    counter[0]++;
                    m.appendReplacement(sb, Matcher.quoteReplacement("\\n"));
                    continue;
                } else if (code == 9) {
                    counter[0]++;
                    m.appendReplacement(sb, Matcher.quoteReplacement("\\t"));
                    continue;
                } else if (code == 13) {
                    counter[0]++;
                    m.appendReplacement(sb, Matcher.quoteReplacement("\\r"));
                    continue;
                }
            } catch (Exception ignored) {}
            m.appendReplacement(sb, Matcher.quoteReplacement(m.group(0)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /**
     * Beautifies single-line / minified / obfuscated Lua scripts into clean, indented multi-line code.
     * Respects quoted strings and `--` comments so payloads & strings are never corrupted!
     */
    public static String beautify(String source) {
        if (source == null || source.trim().isEmpty()) return "";
        // First split minified single-line code at safe statement boundaries outside strings/comments
        String expanded = splitMinifiedLua(source);
        String[] rawLines = expanded.split("\n");

        StringBuilder out = new StringBuilder(expanded.length() + 1024);
        int indent = 0;

        for (String raw : rawLines) {
            String line = raw.trim();
            if (line.isEmpty()) continue;

            String codeOnly = stripStringsAndComments(line);
            String firstWord = extractFirstWord(codeOnly);

            boolean startsClose = "end".equals(firstWord) || "until".equals(firstWord)
                    || "else".equals(firstWord) || "elseif".equals(firstWord)
                    || line.startsWith("}");

            if (startsClose) {
                indent = Math.max(0, indent - 1);
            }

            appendIndent(out, indent);
            out.append(line).append("\n");

            // Compute net block depth delta on this line
            int opens = countBlockOpens(codeOnly);
            int closes = countBlockCloses(codeOnly);
            if (startsClose) {
                if ("else".equals(firstWord) || "elseif".equals(firstWord)) {
                    indent++;
                } else {
                    // Already decremented 1 for leading end/until/}, account for any extra opens/closes on same line
                    indent = Math.max(0, indent + opens - Math.max(0, closes - 1));
                }
            } else {
                indent = Math.max(0, indent + opens - closes);
            }
        }
        return out.toString();
    }

    private static String splitMinifiedLua(String src) {
        StringBuilder sb = new StringBuilder(src.length() + 512);
        int n = src.length();
        boolean inStr = false;
        char strChar = 0;
        boolean esc = false;
        boolean inLineComment = false;

        for (int i = 0; i < n; i++) {
            char c = src.charAt(i);
            if (inLineComment) {
                sb.append(c);
                if (c == '\n') inLineComment = false;
                continue;
            }
            if (inStr) {
                sb.append(c);
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == strChar) inStr = false;
                continue;
            }
            if (c == '-' && i + 1 < n && src.charAt(i + 1) == '-') {
                inLineComment = true;
                sb.append(c);
                continue;
            }
            if (c == '"' || c == '\'') {
                inStr = true;
                strChar = c;
                sb.append(c);
                continue;
            }

            if (c == ';') {
                sb.append("\n");
                continue;
            }

            // Insert clean line breaks after block-boundary keywords when minified on 1 line
            if (isWordAt(src, i, "then")) {
                sb.append("then\n");
                i += 3;
                continue;
            }
            if (isWordAt(src, i, "else")) {
                sb.append("\nelse\n");
                i += 3;
                continue;
            }
            if (isWordAt(src, i, "elseif")) {
                sb.append("\nelseif");
                i += 5;
                continue;
            }
            if (isWordAt(src, i, "end")) {
                sb.append("\nend");
                // Keep trailing ')' or ',' attached to `end)` / `end,`
                int nextNonSpace = i + 3;
                while (nextNonSpace < n && src.charAt(nextNonSpace) == ' ') nextNonSpace++;
                if (nextNonSpace < n && src.charAt(nextNonSpace) != ')' && src.charAt(nextNonSpace) != ',' && src.charAt(nextNonSpace) != ';') {
                    sb.append("\n");
                }
                i += 2;
                continue;
            }
            if (isWordAt(src, i, "local") && sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') {
                sb.append("\nlocal");
                i += 4;
                continue;
            }
            sb.append(c);
        }
        return sb.toString();
    }

    /**
     * Compact Lua minifier (removes -- single-line comments and collapses whitespace safely).
     */
    public static String minify(String source) {
        if (source == null || source.isEmpty()) return "";
        StringBuilder sb = new StringBuilder(source.length());
        int n = source.length();
        boolean inStr = false;
        char strChar = 0;
        boolean esc = false;
        boolean inComment = false;
        boolean prevSpace = false;

        for (int i = 0; i < n; i++) {
            char c = source.charAt(i);
            if (inComment) {
                if (c == '\n') {
                    inComment = false;
                    if (!prevSpace && sb.length() > 0) { sb.append(' '); prevSpace = true; }
                }
                continue;
            }
            if (inStr) {
                sb.append(c);
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == strChar) inStr = false;
                prevSpace = false;
                continue;
            }
            if (c == '-' && i + 1 < n && source.charAt(i + 1) == '-' && !(i + 3 < n && source.charAt(i + 2) == '[' && source.charAt(i + 3) == '[')) {
                inComment = true;
                continue;
            }
            if (c == '"' || c == '\'') {
                inStr = true;
                strChar = c;
                sb.append(c);
                prevSpace = false;
                continue;
            }
            if (c == '\n' || c == '\r' || c == '\t' || c == ' ') {
                if (!prevSpace && sb.length() > 0) {
                    sb.append(' ');
                    prevSpace = true;
                }
                continue;
            }
            sb.append(c);
            prevSpace = false;
        }
        return sb.toString().trim();
    }

    public static String analyzeFull(String fileName, String source) {
        if (source == null || source.isEmpty()) return "Empty Lua script.";
        DeobfResult deobf = deobfuscate(source);
        String decoded = deobf.output;
        String baseReport = Ue4PakAnalyzer.inspectLuaScript(fileName, source.getBytes(StandardCharsets.UTF_8));

        StringBuilder sb = new StringBuilder();
        sb.append(baseReport).append("\n");
        sb.append("--- Deobfuscator Stats ---\n");
        sb.append(deobf.statsLine()).append("\n");
        sb.append("Lines: ").append(source.split("\n").length)
                .append(" | Length: ").append(FileHelper.formatSize(source.length())).append("\n");

        // Check for large Base64URL/Base64 payload blobs (like MeowLocalPayload.Data)
        Matcher bm = B64_BLOB_PATTERN.matcher(decoded);
        if (bm.find()) {
            String blob = bm.group(1);
            sb.append("\n--- Embedded Base64 Payload Detected ---\n");
            sb.append("Encoded Length : ").append(blob.length()).append(" chars\n");
            try {
                String std = blob.replace('-', '+').replace('_', '/');
                int pad = std.length() % 4;
                if (pad > 0) std = std + "====".substring(pad);
                int sampleLen = Math.min(std.length(), 128);
                sampleLen = (sampleLen / 4) * 4;
                byte[] head = Base64.decode(std.substring(0, sampleLen), Base64.DEFAULT);
                sb.append("First 24 Bytes : ").append(ElfArm64Patcher.bytesToHex(Arrays.copyOf(head, Math.min(24, head.length)))).append("\n");
                sb.append("Entropy Note   : High-entropy ciphertext (requires runtime/server decryption key).\n");
            } catch (Throwable ignored) {}
        }

        // Extract top function definitions
        Set<String> funcs = new LinkedHashSet<>();
        Matcher fm = Pattern.compile("\\bfunction\\s+([A-Za-z0-9_.:]+)\\s*\\(").matcher(decoded);
        while (fm.find() && funcs.size() < 25) funcs.add(fm.group(1));
        if (!funcs.isEmpty()) {
            sb.append("\nFunctions Found (").append(funcs.size()).append("):\n");
            for (String f : funcs) sb.append("  • ").append(f).append("()\n");
        }

        return sb.toString();
    }

    public static String getUe4BootstrapTemplate(String externalLuaPath) {
        String p = (externalLuaPath != null && !externalLuaPath.trim().isEmpty())
                ? externalLuaPath.trim()
                : "/sdcard/Android/data/com.pubg.imobile/files/detor/main.lua";
        return "-- Detor APK Tool v8.1 Ultra — UE4 UnLua/slua Bootstrapper Template\n"
                + "-- Pack this script into a UE4 Patch .pak matching your target game's startup script path.\n\n"
                + "local DETOR_SCRIPT_PATH = \"" + p + "\"\n\n"
                + "local function loadDetorPayload()\n"
                + "    local f = io.open(DETOR_SCRIPT_PATH, \"rb\")\n"
                + "    if not f then\n"
                + "        return false, \"Script not found\"\n"
                + "    end\n"
                + "    local src = f:read(\"*a\")\n"
                + "    f:close()\n"
                + "    local chunk, err = load(src, \"@detor_main\")\n"
                + "    if not chunk then\n"
                + "        return false, err\n"
                + "    end\n"
                + "    return pcall(chunk)\n"
                + "end\n\n"
                + "pcall(loadDetorPayload)\n";
    }

    private static boolean isWordAt(String s, int pos, String word) {
        int wl = word.length();
        if (pos + wl > s.length()) return false;
        if (!s.regionMatches(pos, word, 0, wl)) return false;
        if (pos > 0 && isIdentChar(s.charAt(pos - 1))) return false;
        if (pos + wl < s.length() && isIdentChar(s.charAt(pos + wl))) return false;
        return true;
    }

    private static boolean isIdentChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
    }

    private static String stripStringsAndComments(String line) {
        StringBuilder sb = new StringBuilder();
        boolean inStr = false;
        char q = 0;
        boolean esc = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (!inStr && c == '-' && i + 1 < line.length() && line.charAt(i + 1) == '-') break;
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == q) inStr = false;
                continue;
            }
            if (c == '"' || c == '\'') {
                inStr = true;
                q = c;
                sb.append(' ');
                continue;
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private static String extractFirstWord(String code) {
        int i = 0;
        while (i < code.length() && !isIdentChar(code.charAt(i))) {
            if (code.charAt(i) == '}') return "}";
            i++;
        }
        int start = i;
        while (i < code.length() && isIdentChar(code.charAt(i))) i++;
        return code.substring(start, i);
    }

    private static int countBlockOpens(String code) {
        int opens = 0;
        for (int i = 0; i < code.length(); i++) {
            if (code.charAt(i) == '{') opens++;
        }
        Matcher m = Pattern.compile("\\b(function|then|do|repeat)\\b").matcher(code);
        while (m.find()) opens++;
        return opens;
    }

    private static int countBlockCloses(String code) {
        int closes = 0;
        for (int i = 0; i < code.length(); i++) {
            if (code.charAt(i) == '}') closes++;
        }
        Matcher m = Pattern.compile("\\b(end|until)\\b").matcher(code);
        while (m.find()) closes++;
        return closes;
    }

    private static void appendIndent(StringBuilder sb, int level) {
        for (int i = 0; i < level; i++) sb.append("    ");
    }
}
