package com.detorlab.apktool.engine;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/**
 * Persistent storage for user-defined custom Native ARM64 hooks & shareable JSON Hook Packs.
 * Supports per-package hooks (e.g. com.fingersoft.hillclimb) OR universal ("*") hooks.
 */
public class CustomHookStore {

    private static final String PREFS_NAME = "detor_custom_native_hooks_v1";
    private static final String KEY_HOOKS_JSON = "hooks_json";

    public static class SavedCustomHook {
        public String id;
        public String name;
        public String targetPackage;  // "*" for any app/game, or exact packageName
        public String libName;        // e.g. "libgame.so" or "lib/arm64-v8a/libgame.so"
        public String offsetOrSymbol; // e.g. "0x4D1A84" OR "getPlayerInfoAdFreeStatus"
        public String patchHex;       // e.g. "1F 20 03 D5"
        public boolean enabledByDefault;

        public SavedCustomHook(String id, String name, String targetPackage, String libName,
                               String offsetOrSymbol, String patchHex, boolean enabledByDefault) {
            this.id = id;
            this.name = name;
            this.targetPackage = (targetPackage == null || targetPackage.trim().isEmpty()) ? "*" : targetPackage.trim();
            this.libName = (libName == null || libName.trim().isEmpty()) ? "libgame.so" : libName.trim();
            this.offsetOrSymbol = offsetOrSymbol == null ? "" : offsetOrSymbol.trim();
            this.patchHex = patchHex == null ? "" : patchHex.trim();
            this.enabledByDefault = enabledByDefault;
        }

        public JSONObject toJson() throws Exception {
            JSONObject obj = new JSONObject();
            obj.put("id", id);
            obj.put("name", name);
            obj.put("targetPackage", targetPackage);
            obj.put("libName", libName);
            obj.put("offsetOrSymbol", offsetOrSymbol);
            obj.put("patchHex", patchHex);
            obj.put("enabledByDefault", enabledByDefault);
            return obj;
        }

        public static SavedCustomHook fromJson(JSONObject obj) {
            String id = obj.optString("id", "h_" + System.nanoTime());
            String name = obj.optString("name", "Custom Hook");
            String pkg = obj.optString("targetPackage", "*");
            String lib = obj.optString("libName", "libgame.so");
            String off = obj.optString("offsetOrSymbol", "");
            String hex = obj.optString("patchHex", "");
            boolean en = obj.optBoolean("enabledByDefault", true);
            if (off.isEmpty() || hex.isEmpty()) return null;
            return new SavedCustomHook(id, name, pkg, lib, off, hex, en);
        }

        public boolean matchesPackage(String currentPkg) {
            if ("*".equals(targetPackage)) return true;
            if (currentPkg == null || currentPkg.isEmpty()) return true;
            return currentPkg.equalsIgnoreCase(targetPackage)
                    || currentPkg.startsWith(targetPackage + ".");
        }

        public String displayLine() {
            String scope = "*".equals(targetPackage) ? "ALL" : targetPackage;
            return "[CUSTOM] " + name + " | " + libName + " @ " + offsetOrSymbol + " (" + scope + ")";
        }
    }

    public static List<SavedCustomHook> loadAll(Context context) {
        List<SavedCustomHook> list = new ArrayList<>();
        try {
            SharedPreferences sp = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            String raw = sp.getString(KEY_HOOKS_JSON, "[]");
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o != null) {
                    SavedCustomHook h = SavedCustomHook.fromJson(o);
                    if (h != null) list.add(h);
                }
            }
        } catch (Exception ignored) {}
        return list;
    }

    public static void saveAll(Context context, List<SavedCustomHook> hooks) {
        try {
            JSONArray arr = new JSONArray();
            for (SavedCustomHook h : hooks) {
                arr.put(h.toJson());
            }
            SharedPreferences sp = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            sp.edit().putString(KEY_HOOKS_JSON, arr.toString()).apply();
        } catch (Exception ignored) {}
    }

    public static void addOrUpdateHook(Context context, SavedCustomHook hook) {
        List<SavedCustomHook> list = loadAll(context);
        boolean replaced = false;
        for (int i = 0; i < list.size(); i++) {
            SavedCustomHook cur = list.get(i);
            if (cur.id.equals(hook.id) || (cur.libName.equalsIgnoreCase(hook.libName)
                    && cur.offsetOrSymbol.equalsIgnoreCase(hook.offsetOrSymbol)
                    && cur.targetPackage.equalsIgnoreCase(hook.targetPackage))) {
                list.set(i, hook);
                replaced = true;
                break;
            }
        }
        if (!replaced) list.add(hook);
        saveAll(context, list);
    }

    public static void deleteById(Context context, String id) {
        List<SavedCustomHook> list = loadAll(context);
        List<SavedCustomHook> kept = new ArrayList<>();
        for (SavedCustomHook h : list) {
            if (!h.id.equals(id)) kept.add(h);
        }
        saveAll(context, kept);
    }

    public static String exportPackJson(Context context) throws Exception {
        List<SavedCustomHook> list = loadAll(context);
        JSONObject root = new JSONObject();
        root.put("format", "DetorAPKTool_HookPack_v1");
        root.put("author", "@DetorLab");
        JSONArray arr = new JSONArray();
        for (SavedCustomHook h : list) arr.put(h.toJson());
        root.put("hooks", arr);
        return root.toString(2);
    }

    public static int importPackJson(Context context, String jsonText) throws Exception {
        if (jsonText == null || jsonText.trim().isEmpty()) return 0;
        String t = jsonText.trim();
        JSONArray arr;
        if (t.startsWith("[")) {
            arr = new JSONArray(t);
        } else {
            JSONObject root = new JSONObject(t);
            arr = root.optJSONArray("hooks");
            if (arr == null) return 0;
        }
        int imported = 0;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject obj = arr.optJSONObject(i);
            if (obj == null) continue;
            SavedCustomHook h = SavedCustomHook.fromJson(obj);
            if (h != null && ElfArm64Patcher.parseHexBytes(h.patchHex) != null) {
                addOrUpdateHook(context, h);
                imported++;
            }
        }
        return imported;
    }

    public static String normalizeLibPath(String libName, List<String> availableArm64Libs) {
        if (libName == null) return null;
        String clean = libName.trim();
        if (availableArm64Libs != null) {
            for (String full : availableArm64Libs) {
                if (full.equalsIgnoreCase(clean)) return full;
                String leaf = full.contains("/") ? full.substring(full.lastIndexOf('/') + 1) : full;
                if (leaf.equalsIgnoreCase(clean)) return full;
            }
        }
        if (clean.startsWith("lib/")) return clean;
        return "lib/arm64-v8a/" + clean;
    }
}
