package com.detorlab.apktool.engine;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;

public class VirusTotalClient {

    public static String checkSha256(String sha256, String apiKey) {
        if (apiKey == null || apiKey.trim().isEmpty()) {
            return "VirusTotal API key set nahi hai. Top-right Settings icon tap karke apni free VT API key daalein.";
        }
        HttpURLConnection conn = null;
        try {
            URL url = new URL("https://www.virustotal.com/api/v3/files/" + sha256);
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setRequestProperty("x-apikey", apiKey.trim());
            conn.setConnectTimeout(12000);
            conn.setReadTimeout(12000);

            int code = conn.getResponseCode();
            if (code == 404) {
                return "VirusTotal: Is APK ka SHA-256 hash database mein nahi mila (naya ya private build ho sakta hai).";
            }
            if (code == 401 || code == 403) {
                return "VirusTotal: Invalid API key ya rate limit exceeded (HTTP " + code + ").";
            }
            InputStream is = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(is))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line);
            }
            JSONObject root = new JSONObject(sb.toString());
            JSONObject stats = root.getJSONObject("data")
                    .getJSONObject("attributes")
                    .getJSONObject("last_analysis_stats");

            int malicious = stats.optInt("malicious", 0);
            int suspicious = stats.optInt("suspicious", 0);
            int harmless = stats.optInt("harmless", 0);
            int undetected = stats.optInt("undetected", 0);
            int total = malicious + suspicious + harmless + undetected;

            if (malicious > 0 || suspicious > 0) {
                return "VirusTotal ALERT: " + malicious + " malicious, " + suspicious + " suspicious / " + total + " engines flagged this APK!";
            }
            return "VirusTotal CLEAN: 0/" + total + " security vendors flagged this file.";
        } catch (Exception e) {
            return "VirusTotal lookup failed: " + e.getMessage();
        } finally {
            if (conn != null) conn.disconnect();
        }
    }
}
