package com.detorlab.apktool.engine;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Safely patches offline JSON & XML game config assets:
 *  - Zero Shop Prices (price/cost -> 0)
 *  - 10x Level/Mission Rewards
 *  - Player-Only Health Boost (ONLY playerHealth / heroHp keys — NEVER touches enemy/bot HP!)
 */
public class AssetPricePatcher {

    private static final Pattern JSON_PRICE_PATTERN = Pattern.compile(
            "(\"(?:price|cost|coinCost|coinsCost|diamondCost|gemCost|goldCost|unlockCost|upgradeCost|buyPrice)\"\\s*:\\s*)([1-9][0-9]*)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern XML_PRICE_PATTERN = Pattern.compile(
            "((?:price|cost|coinCost|diamondCost|unlockCost)=\")([1-9][0-9]*)(\")",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern JSON_REWARD_PATTERN = Pattern.compile(
            "(\"(?:reward|coinReward|coinsReward|diamondReward|gemReward|goldReward|bonus|winReward)\"\\s*:\\s*)([1-9][0-9]{0,6})",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern XML_REWARD_PATTERN = Pattern.compile(
            "((?:reward|coinReward|bonus)=\")([1-9][0-9]{0,6})(\")",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern JSON_PLAYER_HP_PATTERN = Pattern.compile(
            "(\"(?:playerHealth|playerHp|playerMaxHealth|playerMaxHp|heroHealth|heroHp|heroMaxHealth|maxPlayerHealth|starterHealth|playerLife|playerLives)\"\\s*:\\s*)([1-9][0-9]*)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern XML_PLAYER_HP_PATTERN = Pattern.compile(
            "((?:playerHealth|playerHp|playerMaxHealth|heroHealth|heroHp|maxPlayerHealth)=\")([1-9][0-9]*)(\")",
            Pattern.CASE_INSENSITIVE
    );

    public static boolean isEligibleAsset(String entryPath, long size) {
        if (size <= 16 || size > 15 * 1024 * 1024) return false;
        String lower = entryPath.toLowerCase(Locale.US);
        return (lower.startsWith("assets/") || lower.startsWith("res/raw/"))
                && (lower.endsWith(".json") || lower.endsWith(".xml"));
    }

    public static byte[] patchAssetBytes(
            byte[] raw,
            boolean zeroPrices,
            boolean boostRewards,
            boolean boostPlayerHealth,
            int[] counterOut
    ) {
        if ((!zeroPrices && !boostRewards && !boostPlayerHealth) || raw == null) return raw;
        String text = new String(raw, StandardCharsets.UTF_8);
        String updated = text;
        int edits = 0;

        if (zeroPrices) {
            Matcher m1 = JSON_PRICE_PATTERN.matcher(updated);
            StringBuffer sb1 = new StringBuffer();
            while (m1.find()) {
                m1.appendReplacement(sb1, Matcher.quoteReplacement(m1.group(1) + "0"));
                edits++;
            }
            m1.appendTail(sb1);
            updated = sb1.toString();

            Matcher m2 = XML_PRICE_PATTERN.matcher(updated);
            StringBuffer sb2 = new StringBuffer();
            while (m2.find()) {
                m2.appendReplacement(sb2, Matcher.quoteReplacement(m2.group(1) + "0" + m2.group(3)));
                edits++;
            }
            m2.appendTail(sb2);
            updated = sb2.toString();
        }

        if (boostRewards) {
            Matcher m3 = JSON_REWARD_PATTERN.matcher(updated);
            StringBuffer sb3 = new StringBuffer();
            while (m3.find()) {
                long val = Long.parseLong(m3.group(2));
                long boosted = Math.min(val * 10L, 9999999L);
                m3.appendReplacement(sb3, Matcher.quoteReplacement(m3.group(1) + boosted));
                edits++;
            }
            m3.appendTail(sb3);
            updated = sb3.toString();

            Matcher m4 = XML_REWARD_PATTERN.matcher(updated);
            StringBuffer sb4 = new StringBuffer();
            while (m4.find()) {
                long val = Long.parseLong(m4.group(2));
                long boosted = Math.min(val * 10L, 9999999L);
                m4.appendReplacement(sb4, Matcher.quoteReplacement(m4.group(1) + boosted + m4.group(3)));
                edits++;
            }
            m4.appendTail(sb4);
            updated = sb4.toString();
        }

        if (boostPlayerHealth) {
            Matcher m5 = JSON_PLAYER_HP_PATTERN.matcher(updated);
            StringBuffer sb5 = new StringBuffer();
            while (m5.find()) {
                m5.appendReplacement(sb5, Matcher.quoteReplacement(m5.group(1) + "999999"));
                edits++;
            }
            m5.appendTail(sb5);
            updated = sb5.toString();

            Matcher m6 = XML_PLAYER_HP_PATTERN.matcher(updated);
            StringBuffer sb6 = new StringBuffer();
            while (m6.find()) {
                m6.appendReplacement(sb6, Matcher.quoteReplacement(m6.group(1) + "999999" + m6.group(3)));
                edits++;
            }
            m6.appendTail(sb6);
            updated = sb6.toString();
        }

        if (edits > 0) {
            if (counterOut != null && counterOut.length > 0) counterOut[0] += edits;
            return updated.getBytes(StandardCharsets.UTF_8);
        }
        return raw;
    }
}
