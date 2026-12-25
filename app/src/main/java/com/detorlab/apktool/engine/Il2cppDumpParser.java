package com.detorlab.apktool.engine;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses Il2CppDumper dump.cs files for Unity libil2cpp.so offset discovery.
 */
public class Il2cppDumpParser {

    public static class DumpMethod {
        public final String className;
        public final String signature;
        public final long fileOffset;
        public final long rva;

        public DumpMethod(String className, String signature, long fileOffset, long rva) {
            this.className = className;
            this.signature = signature;
            this.fileOffset = fileOffset;
            this.rva = rva;
        }

        public String displayLine() {
            return String.format(Locale.US, "[0x%X] %s :: %s", fileOffset, className, signature);
        }
    }

    private static final Pattern CLASS_PATTERN =
            Pattern.compile("\\b(?:class|struct)\\s+([A-Za-z0-9_<>.,`]+)");
    private static final Pattern OFFSET_PATTERN =
            Pattern.compile("RVA:\\s*0x([0-9A-Fa-f]+).*?Offset:\\s*0x([0-9A-Fa-f]+)");

    public static List<DumpMethod> parse(String dumpText) {
        List<DumpMethod> out = new ArrayList<>();
        if (dumpText == null || dumpText.isEmpty()) return out;

        String currentClass = "Global";
        String[] lines = dumpText.split("\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.isEmpty()) continue;

            if (line.contains("class ") || line.contains("struct ")) {
                Matcher cm = CLASS_PATTERN.matcher(line);
                if (cm.find()) {
                    currentClass = cm.group(1);
                }
            }

            if (line.startsWith("// RVA:")) {
                Matcher om = OFFSET_PATTERN.matcher(line);
                if (om.find()) {
                    try {
                        long rva = Long.parseLong(om.group(1), 16);
                        long offset = Long.parseLong(om.group(2), 16);
                        String sig = "";
                        for (int j = i + 1; j < Math.min(lines.length, i + 4); j++) {
                            String next = lines[j].trim();
                            if (!next.isEmpty() && !next.startsWith("[") && !next.startsWith("//")) {
                                sig = next.replace("{ }", "").replace(";", "").trim();
                                break;
                            }
                        }
                        if (!sig.isEmpty() && offset > 0) {
                            out.add(new DumpMethod(currentClass, sig, offset, rva));
                        }
                    } catch (Throwable ignored) {}
                }
            }
        }
        return out;
    }

    public static List<DumpMethod> filter(List<DumpMethod> all, String query, int limit) {
        List<DumpMethod> res = new ArrayList<>();
        if (all == null) return res;
        String q = query != null ? query.trim().toLowerCase(Locale.US) : "";
        for (DumpMethod m : all) {
            if (q.isEmpty()
                    || m.className.toLowerCase(Locale.US).contains(q)
                    || m.signature.toLowerCase(Locale.US).contains(q)) {
                res.add(m);
                if (res.size() >= limit) break;
            }
        }
        return res;
    }
}
