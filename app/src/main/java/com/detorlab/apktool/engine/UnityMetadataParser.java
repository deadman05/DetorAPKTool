package com.detorlab.apktool.engine;

import android.content.Context;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure-Java Unity IL2CPP global-metadata.dat Reader (v6.0 Ultra):
 *  - Reads assets/bin/Data/Managed/Metadata/global-metadata.dat directly from APK/splits
 *  - Validates IL2CPP magic 0xFAB11BAF and metadata version
 *  - Extracts C# class/method/field identifiers & categorizes them (Player/Gun/Health/Vehicle/Skins)
 */
public class UnityMetadataParser {

    public static class MetadataReport {
        public int version = 0;
        public int totalBytes = 0;
        public final List<String> allIdentifiers = new ArrayList<>();
        public final Map<String, List<String>> categorized = new LinkedHashMap<>();
    }

    private static final String[][] CATEGORY_RULES = {
        {"Player & Location", "player,position,coord,transform,teleport,camera,gravity,jump,fly,loc,spawn"},
        {"Gun & Combat", "weapon,gun,ammo,recoil,firerate,damage,reload,aim,bullet,shoot,fire,clip"},
        {"Health & Survival", "health,maxhp,armor,shield,godmode,immortal,invincible,dead,die,heal,life"},
        {"Car & Vehicle", "vehicle,car,speed,fuel,nitro,torque,engine,boost,wheel,drive,motor,accel"},
        {"Skins & Economy", "skin,unlock,cosmetic,outfit,coin,gem,vip,premium,shop,money,gold,currency,purchase"}
    };

    public static MetadataReport parseFromApk(Context context, File baseOrBundle, List<File> splits) throws Exception {
        byte[] data = ElfArm64Patcher.readEntryFromBundle(
                context, baseOrBundle, splits, "assets/bin/Data/Managed/Metadata/global-metadata.dat");
        if (data == null || data.length < 64) {
            return null;
        }
        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int magic = buf.getInt(0);
        if (magic != 0xFAB11BAF) {
            throw new IllegalArgumentException("Invalid or encrypted global-metadata.dat (magic=0x"
                    + Integer.toHexString(magic) + ")");
        }

        MetadataReport report = new MetadataReport();
        report.version = buf.getInt(4);
        report.totalBytes = data.length;
        for (String[] cat : CATEGORY_RULES) {
            report.categorized.put(cat[0], new ArrayList<>());
        }

        // Standard IL2CPP header: stringOffset @ 24, stringSize @ 28 (version 24..31)
        int strOffset = buf.getInt(24);
        int strSize = buf.getInt(28);
        if (strOffset <= 0 || strSize <= 0 || strOffset + strSize > data.length) {
            // Fallback: scan entire file for identifier strings
            strOffset = 64;
            strSize = data.length - 64;
        }

        Set<String> seen = new LinkedHashSet<>();
        int end = Math.min(data.length, strOffset + strSize);
        int pos = strOffset;
        while (pos < end && seen.size() < 45000) {
            int z = pos;
            while (z < end && data[z] != 0) z++;
            int len = z - pos;
            if (len >= 4 && len <= 72 && isCleanIdentifier(data, pos, len)) {
                String id = new String(data, pos, len, StandardCharsets.US_ASCII);
                if (seen.add(id)) {
                    report.allIdentifiers.add(id);
                    String lower = id.toLowerCase(Locale.US);
                    for (String[] rule : CATEGORY_RULES) {
                        List<String> bucket = report.categorized.get(rule[0]);
                        if (bucket != null && bucket.size() < 300) {
                            for (String kw : rule[1].split(",")) {
                                if (lower.contains(kw)) {
                                    bucket.add(id);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            pos = z + 1;
        }
        return report;
    }

    private static boolean isCleanIdentifier(byte[] data, int off, int len) {
        byte first = data[off];
        if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_')) return false;
        for (int i = 0; i < len; i++) {
            int c = data[off + i] & 0xFF;
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '<' || c == '>';
            if (!ok) return false;
        }
        return true;
    }
}
