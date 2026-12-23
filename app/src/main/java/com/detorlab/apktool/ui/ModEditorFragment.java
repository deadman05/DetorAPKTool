package com.detorlab.apktool.ui;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.fragment.app.Fragment;

import com.detorlab.apktool.R;
import com.detorlab.apktool.SharedApkState;
import com.detorlab.apktool.engine.ApkDiffEngine;
import com.detorlab.apktool.engine.ApkRepackerSigner;
import com.detorlab.apktool.engine.ApkScanner;
import com.detorlab.apktool.engine.DexAdPatcher;
import com.detorlab.apktool.engine.SmartModScanner;
import com.detorlab.apktool.engine.SplitApkInstaller;
import com.detorlab.apktool.model.ScanReport;
import com.detorlab.apktool.util.FileHelper;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.switchmaterial.SwitchMaterial;
import com.google.android.material.tabs.TabLayout;

import java.io.File;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class ModEditorFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private LinearLayout panelCoinsPro, panelQuickEditor, panelApkDiff, layoutModOutput;
    private TextView tvModTarget, tvAssetScanSummary, tvDetectedMethodsHeader, tvDetectedMethodsPreview, tvIl2cppInfo;
    private TextView tvEditorTarget, tvCustomIconStatus, tvDiffFilesSelected, tvDiffResult, tvModSuccessInfo, tvModConsole;
    private ProgressBar progressModScan, progressDiff;
    private SwitchMaterial swZeroPrices, swBoostRewards;
    private EditText etNewAppName, etNewPackageName, etNewVersionName, etNewVersionCode, etStringFind, etStringReplace;
    private MaterialButton btnPickRemovePerms, btnBuildModdedApk, btnBuildEditedApk;

    private SmartModScanner.ScanResult lastModScan;
    private final Set<String> selectedRemovePerms = new HashSet<>();
    private File customIconFile;
    private File diffFileA, diffFileB;
    private File lastBuiltApk;

    private final ActivityResultLauncher<String[]> modApkPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                executor.execute(() -> {
                    try {
                        File copied = FileHelper.copyUriToCache(requireContext(), uri, "mod_target.apk");
                        SharedApkState.setCurrentApk(copied, copied.getName());
                        SharedApkState.setLatestReport(null);
                        runOnUi(() -> {
                            updateTargetLabels();
                            appendConsole("[Loaded] " + copied.getName());
                        });
                    } catch (Exception e) {
                        runOnUi(() -> Toast.makeText(getContext(), "Load error: " + e.getMessage(), Toast.LENGTH_LONG).show());
                    }
                });
            });

    private final ActivityResultLauncher<String[]> iconPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                executor.execute(() -> {
                    try {
                        File copied = FileHelper.copyUriToCache(requireContext(), uri, "custom_icon.png");
                        customIconFile = copied;
                        runOnUi(() -> {
                            tvCustomIconStatus.setVisibility(View.VISIBLE);
                            tvCustomIconStatus.setText("Custom Icon selected: " + copied.getName());
                        });
                    } catch (Exception e) {
                        runOnUi(() -> Toast.makeText(getContext(), "Icon error: " + e.getMessage(), Toast.LENGTH_SHORT).show());
                    }
                });
            });

    private final ActivityResultLauncher<String[]> diffPickerA =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                executor.execute(() -> {
                    try {
                        diffFileA = FileHelper.copyUriToCache(requireContext(), uri, "diff_a.apk");
                        runOnUi(this::updateDiffLabels);
                    } catch (Exception e) {
                        runOnUi(() -> Toast.makeText(getContext(), "Error: " + e.getMessage(), Toast.LENGTH_SHORT).show());
                    }
                });
            });

    private final ActivityResultLauncher<String[]> diffPickerB =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                executor.execute(() -> {
                    try {
                        diffFileB = FileHelper.copyUriToCache(requireContext(), uri, "diff_b.apk");
                        runOnUi(this::updateDiffLabels);
                    } catch (Exception e) {
                        runOnUi(() -> Toast.makeText(getContext(), "Error: " + e.getMessage(), Toast.LENGTH_SHORT).show());
                    }
                });
            });

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.fragment_modder, container, false);

        TabLayout modderTabs = v.findViewById(R.id.modderTabs);
        panelCoinsPro = v.findViewById(R.id.panelCoinsPro);
        panelQuickEditor = v.findViewById(R.id.panelQuickEditor);
        panelApkDiff = v.findViewById(R.id.panelApkDiff);
        layoutModOutput = v.findViewById(R.id.layoutModOutput);

        tvModTarget = v.findViewById(R.id.tvModTarget);
        tvAssetScanSummary = v.findViewById(R.id.tvAssetScanSummary);
        tvDetectedMethodsHeader = v.findViewById(R.id.tvDetectedMethodsHeader);
        tvDetectedMethodsPreview = v.findViewById(R.id.tvDetectedMethodsPreview);
        tvIl2cppInfo = v.findViewById(R.id.tvIl2cppInfo);
        progressModScan = v.findViewById(R.id.progressModScan);
        swZeroPrices = v.findViewById(R.id.swZeroPrices);
        swBoostRewards = v.findViewById(R.id.swBoostRewards);
        btnBuildModdedApk = v.findViewById(R.id.btnBuildModdedApk);

        tvEditorTarget = v.findViewById(R.id.tvEditorTarget);
        etNewAppName = v.findViewById(R.id.etNewAppName);
        etNewPackageName = v.findViewById(R.id.etNewPackageName);
        etNewVersionName = v.findViewById(R.id.etNewVersionName);
        etNewVersionCode = v.findViewById(R.id.etNewVersionCode);
        etStringFind = v.findViewById(R.id.etStringFind);
        etStringReplace = v.findViewById(R.id.etStringReplace);
        btnPickRemovePerms = v.findViewById(R.id.btnPickRemovePerms);
        tvCustomIconStatus = v.findViewById(R.id.tvCustomIconStatus);
        btnBuildEditedApk = v.findViewById(R.id.btnBuildEditedApk);

        tvDiffFilesSelected = v.findViewById(R.id.tvDiffFilesSelected);
        tvDiffResult = v.findViewById(R.id.tvDiffResult);
        progressDiff = v.findViewById(R.id.progressDiff);
        tvModSuccessInfo = v.findViewById(R.id.tvModSuccessInfo);
        tvModConsole = v.findViewById(R.id.tvModConsole);

        modderTabs.addTab(modderTabs.newTab().setText("Coins & Pro"));
        modderTabs.addTab(modderTabs.newTab().setText("Quick Editor"));
        modderTabs.addTab(modderTabs.newTab().setText("APK Diff"));

        modderTabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override
            public void onTabSelected(TabLayout.Tab tab) {
                int pos = tab.getPosition();
                panelCoinsPro.setVisibility(pos == 0 ? View.VISIBLE : View.GONE);
                panelQuickEditor.setVisibility(pos == 1 ? View.VISIBLE : View.GONE);
                panelApkDiff.setVisibility(pos == 2 ? View.VISIBLE : View.GONE);
                tvModConsole.setVisibility(pos == 2 ? View.GONE : View.VISIBLE);
            }
            @Override public void onTabUnselected(TabLayout.Tab tab) {}
            @Override public void onTabReselected(TabLayout.Tab tab) {}
        });

        v.findViewById(R.id.btnModPickApk).setOnClickListener(view -> modApkPicker.launch(new String[]{"*/*"}));
        v.findViewById(R.id.btnScanModHooks).setOnClickListener(view -> runSmartModScan());
        v.findViewById(R.id.btnSelectMethodsDialog).setOnClickListener(view -> openSelectHooksDialog());
        btnBuildModdedApk.setOnClickListener(view -> buildCoinsAndProModApk());

        v.findViewById(R.id.btnPickCustomIcon).setOnClickListener(view -> iconPicker.launch(new String[]{"image/*"}));
        btnPickRemovePerms.setOnClickListener(view -> openPermissionRemoverDialog());
        btnBuildEditedApk.setOnClickListener(view -> buildQuickEditedApk());

        v.findViewById(R.id.btnPickDiffA).setOnClickListener(view -> diffPickerA.launch(new String[]{"*/*"}));
        v.findViewById(R.id.btnPickDiffB).setOnClickListener(view -> diffPickerB.launch(new String[]{"*/*"}));
        v.findViewById(R.id.btnRunDiff).setOnClickListener(view -> runApkDiff());

        v.findViewById(R.id.btnModInstallOut).setOnClickListener(view -> {
            if (lastBuiltApk != null && lastBuiltApk.exists()) {
                if (SplitApkInstaller.ensureInstallPermission(requireContext())) {
                    FileHelper.installSingleApk(requireContext(), lastBuiltApk);
                }
            }
        });
        v.findViewById(R.id.btnModShareOut).setOnClickListener(view -> {
            if (lastBuiltApk != null && lastBuiltApk.exists()) {
                FileHelper.shareFile(requireContext(), lastBuiltApk);
            }
        });

        updateTargetLabels();
        return v;
    }

    private void updateTargetLabels() {
        File f = SharedApkState.getCurrentApkFile();
        String txt = (f != null && f.exists())
                ? "Target: " + SharedApkState.getCurrentApkName() + " (" + FileHelper.formatSize(SharedApkState.getTotalTargetBytes()) + ")"
                : "Target: Koi APK selected nahi hai";
        tvModTarget.setText(txt);
        tvEditorTarget.setText(txt);
    }

    private void runSmartModScan() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya installed game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        progressModScan.setVisibility(View.VISIBLE);
        appendConsole("[SmartScan] Scanning DEX currency/pro methods, JSON/XML assets & IL2CPP metadata...");
        executor.execute(() -> {
            try {
                SmartModScanner.ScanResult res = SmartModScanner.scan(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles());
                lastModScan = res;
                runOnUi(() -> renderModScanResult(res));
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    appendConsole("[ERROR] " + e.getMessage());
                });
            }
        });
    }

    private void renderModScanResult(SmartModScanner.ScanResult res) {
        progressModScan.setVisibility(View.GONE);
        int selectedCount = 0;
        for (SmartModScanner.ModCandidate c : res.dexCandidates) if (c.selected) selectedCount++;

        tvDetectedMethodsHeader.setText("Detected DEX Mod Hooks (" + selectedCount + "/" + res.dexCandidates.size() + " selected)");

        if (res.dexCandidates.isEmpty()) {
            tvDetectedMethodsPreview.setText("Koi Java/Kotlin currency ya Pro boolean method nahi mila."
                    + (res.isUnityIl2cpp ? "\nYeh Unity IL2CPP game hai — logic native libil2cpp.so mein hai." : ""));
        } else {
            StringBuilder sb = new StringBuilder();
            int show = Math.min(res.dexCandidates.size(), 10);
            for (int i = 0; i < show; i++) {
                SmartModScanner.ModCandidate c = res.dexCandidates.get(i);
                sb.append(c.selected ? "[x] " : "[ ] ").append(c.shortLabel).append("\n");
            }
            if (res.dexCandidates.size() > show) {
                sb.append("... +").append(res.dexCandidates.size() - show).append(" more (tap 'Select Hooks')");
            }
            tvDetectedMethodsPreview.setText(sb.toString().trim());
        }

        if (res.assetConfigFiles.isEmpty()) {
            tvAssetScanSummary.setText("No plain JSON/XML shop configs detected in assets/ (you can still force-toggle switches below).");
        } else {
            tvAssetScanSummary.setText("Found " + res.assetConfigFiles.size() + " shop/reward config(s): "
                    + res.assetConfigFiles.get(0) + (res.assetConfigFiles.size() > 1 ? " + more" : ""));
        }

        if (res.isUnityIl2cpp) {
            tvIl2cppInfo.setVisibility(View.VISIBLE);
            StringBuilder il = new StringBuilder();
            il.append("[Unity IL2CPP Detected -> libil2cpp.so + global-metadata.dat]\n");
            if (res.il2cppSymbols.isEmpty()) {
                il.append("Game logic C++ native ARM64 mein compiled hai (Asset JSON modder try karein).");
            } else {
                il.append("Found ").append(res.il2cppSymbols.size()).append(" currency/unlock symbols:\n");
                int c = 0;
                for (String sym : res.il2cppSymbols) {
                    if (c++ >= 12) break;
                    il.append("  • ").append(sym).append("\n");
                }
            }
            tvIl2cppInfo.setText(il.toString().trim());
        } else {
            tvIl2cppInfo.setVisibility(View.GONE);
        }

        appendConsole("[SmartScan] Done -> DEX hooks: " + res.dexCandidates.size()
                + " | Shop assets: " + res.assetConfigFiles.size()
                + " | IL2CPP: " + (res.isUnityIl2cpp ? "YES" : "NO"));
    }

    private void openSelectHooksDialog() {
        if (lastModScan == null || lastModScan.dexCandidates.isEmpty()) {
            Toast.makeText(getContext(), "Pehle 'Scan Coins / Pro' chalayein", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] labels = new String[lastModScan.dexCandidates.size()];
        boolean[] checked = new boolean[lastModScan.dexCandidates.size()];
        for (int i = 0; i < lastModScan.dexCandidates.size(); i++) {
            labels[i] = lastModScan.dexCandidates.get(i).shortLabel;
            checked[i] = lastModScan.dexCandidates.get(i).selected;
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("Select DEX Mod Hooks")
                .setMultiChoiceItems(labels, checked, (d, which, isChecked) ->
                        lastModScan.dexCandidates.get(which).selected = isChecked)
                .setPositiveButton("Apply Selection", (d, w) -> renderModScanResult(lastModScan))
                .setNeutralButton("Select All", (d, w) -> {
                    for (SmartModScanner.ModCandidate c : lastModScan.dexCandidates) c.selected = true;
                    renderModScanResult(lastModScan);
                })
                .setNegativeButton("Clear All", (d, w) -> {
                    for (SmartModScanner.ModCandidate c : lastModScan.dexCandidates) c.selected = false;
                    renderModScanResult(lastModScan);
                })
                .show();
    }

    private void openPermissionRemoverDialog() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        executor.execute(() -> {
            try {
                ScanReport rep = SharedApkState.getLatestReport();
                if (rep == null || !target.equals(rep.apkFile)) {
                    rep = ApkScanner.scan(requireContext(), target);
                    SharedApkState.setLatestReport(rep);
                }
                List<String> perms = new ArrayList<>(rep.allPermissions);
                runOnUi(() -> {
                    if (perms.isEmpty()) {
                        Toast.makeText(getContext(), "Is APK mein koi permission nahi mili", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String[] items = new String[perms.size()];
                    boolean[] checked = new boolean[perms.size()];
                    for (int i = 0; i < perms.size(); i++) {
                        items[i] = perms.get(i).replace("android.permission.", "");
                        checked[i] = selectedRemovePerms.contains(perms.get(i));
                    }
                    new AlertDialog.Builder(requireContext())
                            .setTitle("Tick Permissions To REMOVE")
                            .setMultiChoiceItems(items, checked, (d, which, isChecked) -> {
                                String full = perms.get(which);
                                if (isChecked) selectedRemovePerms.add(full);
                                else selectedRemovePerms.remove(full);
                            })
                            .setPositiveButton("Done", (d, w) ->
                                    btnPickRemovePerms.setText("Remove Perms (" + selectedRemovePerms.size() + ")"))
                            .show();
                });
            } catch (Exception e) {
                runOnUi(() -> Toast.makeText(getContext(), "Error: " + e.getMessage(), Toast.LENGTH_SHORT).show());
            }
        });
    }

    private void buildCoinsAndProModApk() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }

        DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
        opts.mergeUniversalApk = true;
        opts.killSignature = true;
        opts.stubAdSdks = true;
        opts.neutralizeAdUrls = true;
        opts.disableManifestAds = true;
        opts.removeTelegramPopups = true;
        opts.zeroAssetPrices = swZeroPrices.isChecked();
        opts.boostAssetRewards = swBoostRewards.isChecked();
        opts.alignAndSign = true;

        if (lastModScan != null) {
            for (SmartModScanner.ModCandidate c : lastModScan.dexCandidates) {
                if (c.selected) opts.customMethodMods.put(c.methodKey, c.modAction);
            }
        }

        if (opts.customMethodMods.isEmpty() && !opts.zeroAssetPrices && !opts.boostAssetRewards) {
            Toast.makeText(getContext(), "Koi hook ya Zero-Price/10x-Reward switch select karein", Toast.LENGTH_SHORT).show();
            return;
        }

        executeBuild(target, opts, "_detor_modded", "Modded");
    }

    private void buildQuickEditedApk() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }

        DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
        opts.mergeUniversalApk = true;
        opts.killSignature = true;
        opts.stubAdSdks = false;
        opts.neutralizeAdUrls = false;
        opts.disableManifestAds = false;
        opts.removeTelegramPopups = false;
        opts.alignAndSign = true;

        String appName = etNewAppName.getText().toString().trim();
        String pkgName = etNewPackageName.getText().toString().trim();
        String verName = etNewVersionName.getText().toString().trim();
        String verCodeStr = etNewVersionCode.getText().toString().trim();
        String strFind = etStringFind.getText().toString();
        String strRep = etStringReplace.getText().toString();

        if (!appName.isEmpty()) opts.newAppName = appName;
        if (!pkgName.isEmpty()) opts.newPackageName = pkgName;
        if (!verName.isEmpty()) opts.newVersionName = verName;
        if (!verCodeStr.isEmpty()) {
            try { opts.newVersionCode = Integer.parseInt(verCodeStr); } catch (Exception ignored) {}
        }
        if (customIconFile != null && customIconFile.exists()) {
            opts.customIconPath = customIconFile.getAbsolutePath();
        }
        opts.removePermissions.addAll(selectedRemovePerms);
        if (!strFind.isEmpty()) {
            opts.customStringReplacements.put(strFind, strRep);
        }

        executeBuild(target, opts, pkgName.isEmpty() ? "_detor_edited" : "_detor_clone", "Edited");
    }

    private void executeBuild(File target, DexAdPatcher.PatchOptions opts, String suffix, String subFolder) {
        btnBuildModdedApk.setEnabled(false);
        btnBuildEditedApk.setEnabled(false);
        progressModScan.setVisibility(View.VISIBLE);
        layoutModOutput.setVisibility(View.GONE);
        tvModConsole.setText("[DetorModder v3.0] Starting Universal APK build...");

        executor.execute(() -> {
            try {
                File out = ApkRepackerSigner.mergeAndPatchToUniversalApk(
                        requireContext(),
                        target,
                        SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentApkName(),
                        opts,
                        suffix,
                        line -> runOnUi(() -> appendConsole(line)));
                lastBuiltApk = out;
                String saved = FileHelper.saveToDownloads(requireContext(), out, out.getName(), subFolder);
                runOnUi(() -> {
                    appendConsole("[Saved] " + saved);
                    progressModScan.setVisibility(View.GONE);
                    btnBuildModdedApk.setEnabled(true);
                    btnBuildEditedApk.setEnabled(true);
                    layoutModOutput.setVisibility(View.VISIBLE);
                    tvModSuccessInfo.setText("Ready -> " + saved);
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    appendConsole("[ERROR] " + e.getMessage());
                    progressModScan.setVisibility(View.GONE);
                    btnBuildModdedApk.setEnabled(true);
                    btnBuildEditedApk.setEnabled(true);
                    Toast.makeText(getContext(), "Build error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void updateDiffLabels() {
        String a = diffFileA != null ? diffFileA.getName() + " (" + FileHelper.formatSize(diffFileA.length()) + ")" : "None";
        String b = diffFileB != null ? diffFileB.getName() + " (" + FileHelper.formatSize(diffFileB.length()) + ")" : "None";
        tvDiffFilesSelected.setText("APK A: " + a + "\nAPK B: " + b);
    }

    private void runApkDiff() {
        if (diffFileA == null || diffFileB == null || !diffFileA.exists() || !diffFileB.exists()) {
            Toast.makeText(getContext(), "Dono APK A (Original) aur APK B (Mod) select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        progressDiff.setVisibility(View.VISIBLE);
        tvDiffResult.setText("Comparing APK A vs APK B (certificates, permissions, DEX, .so, Telegram links)...");
        executor.execute(() -> {
            try {
                String report = ApkDiffEngine.compare(requireContext(), diffFileA, diffFileB);
                runOnUi(() -> {
                    progressDiff.setVisibility(View.GONE);
                    tvDiffResult.setText(report);
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressDiff.setVisibility(View.GONE);
                    tvDiffResult.setText("Diff error: " + e.getMessage());
                });
            }
        });
    }

    private void appendConsole(String line) {
        tvModConsole.append("\n" + line);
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
