package com.detorlab.apktool.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.detorlab.apktool.MainActivity;
import com.detorlab.apktool.R;
import com.detorlab.apktool.SharedApkState;
import com.detorlab.apktool.engine.ApkScanner;
import com.detorlab.apktool.engine.GameProtectionAnalyzer;
import com.detorlab.apktool.engine.VirusTotalClient;
import com.detorlab.apktool.model.ScanReport;
import com.detorlab.apktool.util.FileHelper;
import com.google.android.material.button.MaterialButton;

import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class ScannerFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private ProgressBar progressScan;
    private TextView tvEmptyScanner, tvAppTitle, tvAppMeta, tvScoreValue, tvScoreLabel;
    private TextView tvVtResult, tvThreatsBody, tvAdsBody, tvTelegramBody, tvPermissionsBody, tvSignatureBody;
    private LinearLayout layoutReport;

    private final ActivityResultLauncher<String[]> apkPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                progressScan.setVisibility(View.VISIBLE);
                tvEmptyScanner.setVisibility(View.GONE);
                executor.execute(() -> {
                    try {
                        File copied = FileHelper.copyUriToCache(requireContext(), uri, "selected.apk");
                        SharedApkState.setCurrentApk(copied, copied.getName());
                        ScanReport report = ApkScanner.scan(requireContext(), copied);
                        SharedApkState.setLatestReport(report);
                        runOnUi(() -> renderReport(report));
                    } catch (Exception e) {
                        runOnUi(() -> {
                            progressScan.setVisibility(View.GONE);
                            Toast.makeText(getContext(), "Scan error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                        });
                    }
                });
            });

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.fragment_scanner, container, false);

        progressScan = v.findViewById(R.id.progressScan);
        tvEmptyScanner = v.findViewById(R.id.tvEmptyScanner);
        layoutReport = v.findViewById(R.id.layoutReport);
        tvAppTitle = v.findViewById(R.id.tvAppTitle);
        tvAppMeta = v.findViewById(R.id.tvAppMeta);
        tvScoreValue = v.findViewById(R.id.tvScoreValue);
        tvScoreLabel = v.findViewById(R.id.tvScoreLabel);
        tvVtResult = v.findViewById(R.id.tvVtResult);
        tvThreatsBody = v.findViewById(R.id.tvThreatsBody);
        tvAdsBody = v.findViewById(R.id.tvAdsBody);
        tvTelegramBody = v.findViewById(R.id.tvTelegramBody);
        tvPermissionsBody = v.findViewById(R.id.tvPermissionsBody);
        tvSignatureBody = v.findViewById(R.id.tvSignatureBody);

        MaterialButton btnPickApk = v.findViewById(R.id.btnPickApk);
        MaterialButton btnPickInstalled = v.findViewById(R.id.btnPickInstalled);
        MaterialButton btnGoPatcher = v.findViewById(R.id.btnGoPatcher);
        MaterialButton btnVirusTotal = v.findViewById(R.id.btnVirusTotal);
        MaterialButton btnShareTgReport = v.findViewById(R.id.btnShareTgReport);
        MaterialButton btnOpenInspectorFromScan = v.findViewById(R.id.btnOpenInspectorFromScan);

        btnPickApk.setOnClickListener(view -> apkPicker.launch(new String[]{"*/*"}));

        btnPickInstalled.setOnClickListener(view -> {
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).switchToTab(R.id.nav_apps);
            }
        });

        btnGoPatcher.setOnClickListener(view -> {
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).openClassicPatcher();
            }
        });

        btnVirusTotal.setOnClickListener(view -> runVirusTotalCheck());
        btnShareTgReport.setOnClickListener(view -> copyTelegramAuditReport());
        btnOpenInspectorFromScan.setOnClickListener(view -> { if (getActivity() instanceof MainActivity) ((MainActivity) getActivity()).openInspector(); });

        ScanReport existing = SharedApkState.getLatestReport();
        File currentFile = SharedApkState.getCurrentApkFile();
        if (existing != null && currentFile != null && existing.apkFile.equals(currentFile)) {
            renderReport(existing);
        } else if (currentFile != null && currentFile.exists()) {
            triggerScanFile(currentFile);
        }

        return v;
    }

    private void copyTelegramAuditReport() {
        ScanReport r = SharedApkState.getLatestReport();
        if (r == null || getContext() == null) return;

        String ads = r.detectedAdSdks.isEmpty() ? "None" : String.join(", ", r.detectedAdSdks);
        String tg = r.telegramLinks.isEmpty() ? "None" : String.valueOf(r.telegramLinks.size()) + " found";
        String htmlReport = "<b>DETOR APK SECURITY AUDIT</b>\n"
                + "<blockquote>"
                + "<b>App:</b> " + r.displayName + "\n"
                + "<b>Package:</b> <code>" + r.packageName + "</code>\n"
                + "<b>Version:</b> v" + r.versionName + " (" + FileHelper.formatSize(SharedApkState.getTotalTargetBytes()) + ")\n"
                + "<b>Safety Score:</b> " + r.safetyScore + "/100 (" + r.riskLevel + ")\n"
                + "<b>Ad SDKs:</b> " + ads + "\n"
                + "<b>Injected TG Links:</b> " + tg + "\n"
                + "<b>High-Risk Perms:</b> " + r.highRiskPermissions.size() + "/" + r.allPermissions.size() + "\n"
                + "<b>SHA-256:</b> <code>" + r.sha256 + "</code>"
                + "</blockquote>\n"
                + "<b>Scanned with Detor APK Tool v7.2 Ultra • @DetorLab</b>";

        ClipboardManager cm = (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("DetorAuditReport", htmlReport));
            Toast.makeText(getContext(), "Telegram HTML Audit Report copied!", Toast.LENGTH_SHORT).show();
        }
    }

    private void triggerScanFile(File file) {
        progressScan.setVisibility(View.VISIBLE);
        tvEmptyScanner.setVisibility(View.GONE);
        executor.execute(() -> {
            try {
                ScanReport report = ApkScanner.scan(requireContext(), file);
                SharedApkState.setLatestReport(report);
                runOnUi(() -> renderReport(report));
            } catch (Exception e) {
                runOnUi(() -> {
                    progressScan.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "Scan failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void runVirusTotalCheck() {
        ScanReport report = SharedApkState.getLatestReport();
        if (report == null || getContext() == null) return;
        SharedPreferences prefs = getContext().getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
        String key = prefs.getString(MainActivity.KEY_VT_API, "");

        tvVtResult.setVisibility(View.VISIBLE);
        tvVtResult.setText("Checking SHA-256 on VirusTotal...");
        executor.execute(() -> {
            String res = VirusTotalClient.checkSha256(report.sha256, key);
            runOnUi(() -> tvVtResult.setText(res));
        });
    }

    private void renderReport(ScanReport r) {
        progressScan.setVisibility(View.GONE);
        tvEmptyScanner.setVisibility(View.GONE);
        layoutReport.setVisibility(View.VISIBLE);
        tvVtResult.setVisibility(View.GONE);

        String splitBadge = SharedApkState.isSplitTarget() ? " [Split]" : "";
        tvAppTitle.setText(r.displayName + splitBadge);
        tvAppMeta.setText(r.packageName + " • v" + r.versionName + " • " + FileHelper.formatSize(SharedApkState.getTotalTargetBytes()));
        tvScoreValue.setText(r.safetyScore + "/100");
        tvScoreLabel.setText(r.riskLevel);

        int scoreColor;
        if (r.safetyScore >= 75) scoreColor = ContextCompat.getColor(requireContext(), R.color.accent_emerald);
        else if (r.safetyScore >= 45) scoreColor = ContextCompat.getColor(requireContext(), R.color.accent_amber);
        else scoreColor = ContextCompat.getColor(requireContext(), R.color.accent_red);
        tvScoreValue.setTextColor(scoreColor);
        tvScoreLabel.setTextColor(scoreColor);

        if (r.suspiciousFindings.isEmpty()) {
            tvThreatsBody.setText("Koi malware red-flag ya hardcoded spyware bot token nahi mila.");
        } else {
            StringBuilder sb = new StringBuilder();
            for (String s : r.suspiciousFindings) sb.append("• ").append(s).append("\n");
            tvThreatsBody.setText(sb.toString().trim());
        }

        StringBuilder adSb = new StringBuilder();
        adSb.append("Ad SDKs (").append(r.detectedAdSdks.size()).append("):\n");
        if (r.detectedAdSdks.isEmpty()) {
            adSb.append("  None detected\n");
        } else {
            for (String ad : r.detectedAdSdks) adSb.append("  • ").append(ad).append("\n");
        }
        adSb.append("\nTrackers & Analytics (").append(r.detectedTrackers.size()).append("):\n");
        if (r.detectedTrackers.isEmpty()) {
            adSb.append("  None detected");
        } else {
            for (String tr : r.detectedTrackers) adSb.append("  • ").append(tr).append("\n");
        }
        tvAdsBody.setText(adSb.toString().trim());

        if (r.telegramLinks.isEmpty()) {
            tvTelegramBody.setText("Koi injected Telegram link ya channel popup detect nahi hua.");
        } else {
            StringBuilder tgSb = new StringBuilder();
            tgSb.append("Found ").append(r.telegramLinks.size()).append(" Telegram link(s):\n");
            for (String link : r.telegramLinks) tgSb.append("• ").append(link).append("\n");
            if (!r.telegramClasses.isEmpty()) {
                tgSb.append("\nDetected in classes:\n");
                int count = 0;
                for (String cls : r.telegramClasses) {
                    if (count++ >= 8) break;
                    tgSb.append("  ").append(cls).append("\n");
                }
            }
            tvTelegramBody.setText(tgSb.toString().trim());
        }

        StringBuilder permSb = new StringBuilder();
        permSb.append("Total Permissions: ").append(r.allPermissions.size())
                .append(" | High-Risk: ").append(r.highRiskPermissions.size()).append("\n\n");
        if (r.highRiskPermissions.isEmpty()) {
            permSb.append("Koi high-risk spyware permission nahi mili.");
        } else {
            for (String hp : r.highRiskPermissions) permSb.append("• ").append(hp).append("\n");
        }
        tvPermissionsBody.setText(permSb.toString().trim());

        String abis = r.nativeAbis.isEmpty() ? "Split/Java (check native split)" : String.join(", ", r.nativeAbis);
        String sigText = "SDK: min=" + r.minSdk + ", target=" + r.targetSdk
                + " | DEX Files: " + r.dexCount + " | Classes: " + r.dexClassNames.size() + "\n"
                + "Native ABIs: " + abis + "\n"
                + "Cert Subject: " + r.certSubject + "\n"
                + "Cert SHA-256: " + r.certSha256 + "\n"
                + "APK SHA-256: " + r.sha256 + "\n"
                + "APK MD5: " + r.md5;
        tvSignatureBody.setText(sigText);

        // v7.2: Automatically append Engine & Anti-Cheat / Packer analysis to Scanner view!
        File curApk = SharedApkState.getCurrentApkFile();
        if (curApk != null && curApk.exists()) {
            executor.execute(() -> {
                try {
                    GameProtectionAnalyzer.AnalysisReport prot = SharedApkState.getLastProtectionReport();
                    if (prot == null) {
                        prot = GameProtectionAnalyzer.analyze(
                                requireContext(), curApk, SharedApkState.getCurrentSplitFiles());
                        SharedApkState.setLastProtectionReport(prot);
                    }
                    final String extra = "\n\n=== ENGINE & ANTI-CHEAT DETECTOR ===\n"
                            + "Engine: " + prot.engineName + " | Mod Risk: " + prot.riskLevel
                            + (prot.detectedProtections.isEmpty()
                            ? "\nShields: None detected (Mod-Friendly)"
                            : ("\nShields: " + String.join(", ", prot.detectedProtections)))
                            + (prot.hasUnityActkObscured ? "\nNote: Unity ACTk ObscuredInt detected (use XOR Scan / Saves Editor)" : "");
                    runOnUi(() -> tvSignatureBody.setText(sigText + extra));
                } catch (Throwable ignored) {}
            });
        }
    }

    private void runOnUi(Runnable action) {
        if (getActivity() != null && isAdded()) getActivity().runOnUiThread(action);
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }
}
