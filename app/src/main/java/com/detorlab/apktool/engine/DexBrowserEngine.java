package com.detorlab.apktool.engine;

import android.content.Context;

import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Method;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Detor v5.0 Pro Manual DEX Method Browser & Ad SDK Detector.
 */
public class DexBrowserEngine {

    public static class DexMethodEntry {
        public final String classDescriptor;
        public final String shortClassName;
        public final String methodName;
        public final String returnType;
        public final int paramCount;
        public final boolean isStatic;
        public final String methodKey;

        public DexMethodEntry(String classDescriptor, String methodName, String returnType,
                              int paramCount, boolean isStatic, String methodKey) {
            this.classDescriptor = classDescriptor;
            this.shortClassName = formatShortClass(classDescriptor);
            this.methodName = methodName;
            this.returnType = returnType;
            this.paramCount = paramCount;
            this.isStatic = isStatic;
            this.methodKey = methodKey;
        }

        public String displayTitle() {
            return shortClassName + "." + methodName + "(" + paramCount + "p) : " + prettyType(returnType);
        }

        public String displaySubtitle() {
            return (isStatic ? "[static] " : "") + classDescriptor;
        }
    }

    public static List<DexMethodEntry> searchMethods(
            Context context, File baseOrBundle, List<File> splits, String query, int maxResults
    ) throws Exception {
        List<DexMethodEntry> hits = new ArrayList<>();
        String q = query != null ? query.trim().toLowerCase(Locale.US) : "";
        if (q.isEmpty()) return hits;

        File tmpDir = new File(context.getCacheDir(), "dex_browser_tmp");
        if (!tmpDir.exists()) tmpDir.mkdirs();

        List<File> apkFiles = resolveApkFiles(baseOrBundle, splits, tmpDir);
        try {
            for (File apk : apkFiles) {
                if (hits.size() >= maxResults) break;
                try (ZipFile zf = new ZipFile(apk)) {
                    Enumeration<? extends ZipEntry> entries = zf.entries();
                    while (entries.hasMoreElements() && hits.size() < maxResults) {
                        ZipEntry e = entries.nextElement();
                        String name = e.getName();
                        if (!name.endsWith(".dex") || name.contains("/")) continue;
                        File dexTmp = new File(tmpDir, "scan_" + name);
                        try (InputStream is = zf.getInputStream(e);
                             OutputStream os = new FileOutputStream(dexTmp)) {
                            byte[] buf = new byte[32768];
                            int len;
                            while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                        }
                        try (BufferedInputStream bis = new BufferedInputStream(new FileInputStream(dexTmp))) {
                            DexBackedDexFile dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), bis);
                            for (ClassDef cd : dex.getClasses()) {
                                if (hits.size() >= maxResults) break;
                                String cls = cd.getType();
                                if (cls.startsWith("Landroid/") || cls.startsWith("Landroidx/")
                                        || cls.startsWith("Ljava/") || cls.startsWith("Lkotlin/")) {
                                    continue;
                                }
                                String clsLower = cls.toLowerCase(Locale.US);
                                boolean clsMatched = clsLower.contains(q);
                                for (Method m : cd.getMethods()) {
                                    if (hits.size() >= maxResults) break;
                                    if (m.getImplementation() == null) continue;
                                    String mName = m.getName();
                                    if ("<init>".equals(mName) || "<clinit>".equals(mName)) continue;
                                    if (clsMatched || mName.toLowerCase(Locale.US).contains(q)) {
                                        hits.add(new DexMethodEntry(
                                                cls, mName, m.getReturnType(),
                                                m.getParameterTypes().size(),
                                                AccessFlags.STATIC.isSet(m.getAccessFlags()),
                                                DexAdPatcher.buildMethodKey(m)
                                        ));
                                    }
                                }
                            }
                        } catch (Throwable ignored) {
                        } finally {
                            dexTmp.delete();
                        }
                    }
                }
            }
        } finally {
            cleanupDir(tmpDir);
        }
        return hits;
    }

    public static Set<String> detectPresentAdSdkLabels(Context context, File baseOrBundle, List<File> splits) {
        Set<String> present = new LinkedHashSet<>();
        File tmpDir = new File(context.getCacheDir(), "ad_sdk_scan_tmp");
        if (!tmpDir.exists()) tmpDir.mkdirs();
        try {
            List<File> apkFiles = resolveApkFiles(baseOrBundle, splits, tmpDir);
            for (File apk : apkFiles) {
                try (ZipFile zf = new ZipFile(apk)) {
                    Enumeration<? extends ZipEntry> entries = zf.entries();
                    while (entries.hasMoreElements()) {
                        ZipEntry e = entries.nextElement();
                        String name = e.getName();
                        if (!name.endsWith(".dex") || name.contains("/")) continue;
                        File dexTmp = new File(tmpDir, "ad_" + name);
                        try (InputStream is = zf.getInputStream(e);
                             OutputStream os = new FileOutputStream(dexTmp)) {
                            byte[] buf = new byte[32768];
                            int len;
                            while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                        }
                        try (BufferedInputStream bis = new BufferedInputStream(new FileInputStream(dexTmp))) {
                            DexBackedDexFile dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), bis);
                            for (ClassDef cd : dex.getClasses()) {
                                String cls = cd.getType();
                                for (String[] group : DexAdPatcher.AD_SDK_GROUPS) {
                                    if (present.contains(group[0])) continue;
                                    for (String pfx : group[1].split(",")) {
                                        if (cls.startsWith(pfx.trim())) {
                                            present.add(group[0]);
                                            break;
                                        }
                                    }
                                }
                            }
                        } catch (Throwable ignored) {
                        } finally {
                            dexTmp.delete();
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        } finally {
            cleanupDir(tmpDir);
        }
        return present;
    }

    private static List<File> resolveApkFiles(File baseOrBundle, List<File> splits, File tmpDir) throws Exception {
        List<File> list = new ArrayList<>();
        String lower = baseOrBundle.getName().toLowerCase(Locale.US);
        if (lower.endsWith(".apks") || lower.endsWith(".xapk") || lower.endsWith(".apkm")) {
            try (ZipFile bundle = new ZipFile(baseOrBundle)) {
                Enumeration<? extends ZipEntry> en = bundle.entries();
                int idx = 0;
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    if (!ze.isDirectory() && ze.getName().toLowerCase(Locale.US).endsWith(".apk")) {
                        File ext = new File(tmpDir, "b_" + (idx++) + ".apk");
                        try (InputStream is = bundle.getInputStream(ze);
                             OutputStream os = new FileOutputStream(ext)) {
                            byte[] buf = new byte[32768];
                            int len;
                            while ((len = is.read(buf)) > 0) os.write(buf, 0, len);
                        }
                        list.add(ext);
                    }
                }
            }
        } else {
            list.add(baseOrBundle);
            if (splits != null) {
                for (File s : splits) {
                    if (s != null && s.exists()) list.add(s);
                }
            }
        }
        return list;
    }

    private static void cleanupDir(File dir) {
        if (dir == null || !dir.exists()) return;
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) f.delete();
        }
        dir.delete();
    }

    private static String formatShortClass(String desc) {
        String s = desc;
        if (s.startsWith("L")) s = s.substring(1);
        if (s.endsWith(";")) s = s.substring(0, s.length() - 1);
        int slash = s.lastIndexOf('/');
        return slash >= 0 ? s.substring(slash + 1) : s;
    }

    public static String prettyType(String t) {
        if ("V".equals(t)) return "void";
        if ("Z".equals(t)) return "boolean";
        if ("I".equals(t)) return "int";
        if ("J".equals(t)) return "long";
        if ("F".equals(t)) return "float";
        if ("D".equals(t)) return "double";
        if ("Ljava/lang/String;".equals(t)) return "String";
        return formatShortClass(t);
    }
}
