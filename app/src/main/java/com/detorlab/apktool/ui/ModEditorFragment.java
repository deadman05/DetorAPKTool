package com.detorlab.apktool.ui;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.core.content.ContextCompat;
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
    private LinearLayout cardModNoAds, cardModCoins, cardModGod, cardModPro, cardModAmmoFuel, cardModBypass;
    private ImageView ivModNoAds, ivModCoins, ivModGod, ivModPro, ivModAmmoFuel, ivModBypass;
    private TextView tvModNoAdsState, tvModCoinsState, tvModGodState, tvModProState, tvModAmmoFuelState, tvModBypassState;
    private TextView tvModTarget, tvPurchaseShieldBadge, tvDetectedMethodsHeader, tvDetectedMethodsPreview, tvIl2cppInfo;
    private TextView tvEditorTarget, tvCustomIconStatus, tvDiffFilesSelected, tvDiffResult, tvModSuccessInfo, tvModConsole;
    private ProgressBar progressModScan, progressDiff;
    private EditText etCustomCoinsVal, etCustomHpVal, etBrandToast;
    private EditText etNewAppName, etNewPackageName, etNewVersionName, etNewVersionCode, etStringFind, etStringReplace;
    private MaterialButton btnPickRemovePerms, btnBuildModdedApk, btnBuildEditedApk, btnExportIl2cpp, btnModUninstallOrig;

    // 1-Click Toggle States
    private boolean modNoAds = true;
    private boolean modCoins = false;
    private boolean modGod = false;
    private boolean modPro = false;
    private boolean modAmmoFuel = false;
    private boolean modBypass = false;

    private SmartModScanner.ScanResult lastModScan;
    private File lastScannedFile;
    private boolean userCustomizedManualHooks = false;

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
                        lastModScan = null;
                        lastScannedFile = null;
                        userCustomizedManualHooks = false;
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

        cardModNoAds = v.findViewById(R.id.cardModNoAds);
        cardModCoins = v.findViewById(R.id.cardModCoins);
        cardModGod = v.findViewById(R.id.cardModGod);
        cardModPro = v.findViewById(R.id.cardModPro);
        cardModAmmoFuel = v.findViewById(R.id.cardModAmmoFuel);
        cardModBypass = v.findViewById(R.id.cardModBypass);

        ivModNoAds = v.findViewById(R.id.ivModNoAds);
        ivModCoins = v.findViewById(R.id.ivModCoins);
        ivModGod = v.findViewById(R.id.ivModGod);
        ivModPro = v.findViewById(R.id.ivModPro);
        ivModAmmoFuel = v.findViewById(R.id.ivModAmmoFuel);
        ivModBypass = v.findViewById(R.id.ivModBypass);

        tvModNoAdsState = v.findViewById(R.id.tvModNoAdsState);
        tvModCoinsState = v.findViewById(R.id.tvModCoinsState);
        tvModGodState = v.findViewById(R.id.tvModGodState);
        tvModProState = v.findViewById(R.id.tvModProState);
        tvModAmmoFuelState = v.findViewById(R.id.tvModAmmoFuelState);
        tvModBypassState = v.findViewById(R.id.tvModBypassState);

        tvModTarget = v.findViewById(R.id.tvModTarget);
        tvPurchaseShieldBadge = v.findViewById(R.id.tvPurchaseShieldBadge);
        tvDetectedMethodsHeader = v.findViewById(R.id.tvDetectedMethodsHeader);
        tvDetectedMethodsPreview = v.findViewById(R.id.tvDetectedMethodsPreview);
        tvIl2cppInfo = v.findViewById(R.id.tvIl2cppInfo);
        btnExportIl2cpp = v.findViewById(R.id.btnExportIl2cpp);
        progressModScan = v.findViewById(R.id.progressModScan);
        etCustomCoinsVal = v.findViewById(R.id.etCustomCoinsVal);
        etCustomHpVal = v.findViewById(R.id.etCustomHpVal);
        etBrandToast = v.findViewById(R.id.etBrandToast);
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
        btnModUninstallOrig = v.findViewById(R.id.btnModUninstallOrig);

        modderTabs.addTab(modderTabs.newTab().setText("1-Click Mod"));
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

        // 1-Click Toggle Card Listeners
        cardModNoAds.setOnClickListener(view -> { modNoAds = !modNoAds; refreshToggleCards(); });
        cardModCoins.setOnClickListener(view -> { modCoins = !modCoins; syncHooksWithToggles(); refreshToggleCards(); });
        cardModGod.setOnClickListener(view -> { modGod = !modGod; syncHooksWithToggles(); refreshToggleCards(); });
        cardModPro.setOnClickListener(view -> { modPro = !modPro; syncHooksWithToggles(); refreshToggleCards(); });
        cardModAmmoFuel.setOnClickListener(view -> { modAmmoFuel = !modAmmoFuel; syncHooksWithToggles(); refreshToggleCards(); });
        cardModBypass.setOnClickListener(view -> { modBypass = !modBypass; refreshToggleCards(); });

        v.findViewById(R.id.btnMegaModPreset).setOnClickListener(view -> {
            modNoAds = true;
            modCoins = true;
            modGod = true;
            modPro = true;
            modAmmoFuel = true;
            modBypass = true;
            userCustomizedManualHooks = false;
            syncHooksWithToggles();
            refreshToggleCards();
            Toast.makeText(getContext(), "MEGA MOD Activated (Billing-Safe)!", Toast.LENGTH_SHORT).show();
        });

        v.findViewById(R.id.btnResetPresets).setOnClickListener(view -> {
            modNoAds = true;
            modCoins = false;
            modGod = false;
            modPro = false;
            modAmmoFuel = false;
            modBypass = false;
            userCustomizedManualHooks = false;
            syncHooksWithToggles();
            refreshToggleCards();
        });

        v.findViewById(R.id.btnModPickApk).setOnClickListener(view -> modApkPicker.launch(new String[]{"*/*"}));
        v.findViewById(R.id.btnScanModHooks).setOnClickListener(view -> runSmartModScan());
        v.findViewById(R.id.btnSelectMethodsDialog).setOnClickListener(view -> openSelectHooksDialog());
        btnExportIl2cpp.setOnClickListener(view -> exportIl2cppReport());
        btnBuildModdedApk.setOnClickListener(view -> buildOneClickModApk());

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
        btnModUninstallOrig.setOnClickListener(view -> {
            String pkg = SharedApkState.getCurrentPackageName();
            if (pkg != null && !pkg.isEmpty()) FileHelper.uninstallPackage(requireContext(), pkg);
        });

        refreshToggleCards();
        updateTargetLabels();
        return v;
    }

    private void refreshToggleCards() {
        if (getContext() == null) return;
        styleCard(cardModNoAds, ivModNoAds, tvModNoAdsState, modNoAds, R.drawable.bg_toggle_on_emerald, R.color.accent_emerald);
        styleCard(cardModCoins, ivModCoins, tvModCoinsState, modCoins, R.drawable.bg_toggle_on_amber, R.color.accent_amber);
        styleCard(cardModGod, ivModGod, tvModGodState, modGod, R.drawable.bg_toggle_on_cyan, R.color.accent_cyan);
        styleCard(cardModPro, ivModPro, tvModProState, modPro, R.drawable.bg_toggle_on_purple, R.color.accent_purple);
        styleCard(cardModAmmoFuel, ivModAmmoFuel, tvModAmmoFuelState, modAmmoFuel, R.drawable.bg_toggle_on_emerald, R.color.accent_emerald);
        styleCard(cardModBypass, ivModBypass, tvModBypassState, modBypass, R.drawable.bg_toggle_on_cyan, R.color.accent_cyan);
    }

    private void styleCard(LinearLayout card, ImageView iv, TextView state, boolean active, int onBgRes, int accentColorRes) {
        int muted = ContextCompat.getColor(requireContext(), R.color.text_muted);
        int accent = ContextCompat.getColor(requireContext(), accentColorRes);
        card.setBackgroundResource(active ? onBgRes : R.drawable.bg_toggle_off);
        iv.setColorFilter(active ? accent : muted);
        state.setText(active ? "ON" : "OFF");
        state.setTextColor(active ? accent : muted);
    }

    private void syncHooksWithToggles() {
        if (lastModScan == null || userCustomizedManualHooks) return;
        applyToggleCategoriesToScan(lastModScan);
        renderModScanResult(lastModScan);
    }

    private void applyToggleCategoriesToScan(SmartModScanner.ScanResult res) {
        for (SmartModScanner.ModCandidate c : res.dexCandidates) {
            if (SmartModScanner.CAT_GOD_PLAYER.equals(c.category) || SmartModScanner.CAT_GOD_GUARDED.equals(c.category)) {
                c.selected = modGod;
            } else if (SmartModScanner.CAT_COINS.equals(c.category) || SmartModScanner.CAT_FREE_SHOP.equals(c.category)) {
                c.selected = modCoins;
            } else if (SmartModScanner.CAT_PRO.equals(c.category)) {
                c.selected = modPro;
            } else if (SmartModScanner.CAT_AMMO_FUEL.equals(c.category)) {
                c.selected = modAmmoFuel;
            }
        }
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
        appendConsole("[SmartScan] Scanning safe DEX hooks (Billing/Purchase traps auto-filtered)...");
        executor.execute(() -> {
            try {
                SmartModScanner.ScanResult res = SmartModScanner.scan(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles());
                lastModScan = res;
                lastScannedFile = target;
                userCustomizedManualHooks = false;
                applyToggleCategoriesToScan(res);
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
        int godCount = 0;
        int coinCount = 0;
        int proCount = 0;
        int ammoCount = 0;
        for (SmartModScanner.ModCandidate c : res.dexCandidates) {
            if (c.selected) selectedCount++;
            if (SmartModScanner.CAT_GOD_PLAYER.equals(c.category) || SmartModScanner.CAT_GOD_GUARDED.equals(c.category)) godCount++;
            else if (SmartModScanner.CAT_COINS.equals(c.category) || SmartModScanner.CAT_FREE_SHOP.equals(c.category)) coinCount++;
            else if (SmartModScanner.CAT_PRO.equals(c.category)) proCount++;
            else if (SmartModScanner.CAT_AMMO_FUEL.equals(c.category)) ammoCount++;
        }

        tvPurchaseShieldBadge.setText("Purchase Loop Filter: " + res.billingTrapsBlocked + " billing/IAP traps auto-blocked");
        tvDetectedMethodsHeader.setText("Manual Hooks: " + selectedCount + "/" + res.dexCandidates.size() + " selected");
        tvDetectedMethodsPreview.setText("Found -> God:" + godCount + " | Coins:" + coinCount
                + " | Pro:" + proCount + " | Ammo/Fuel:" + ammoCount
                + " | Shop Assets:" + res.assetConfigFiles.size());

        if (res.isUnityIl2cpp) {
            tvIl2cppInfo.setVisibility(View.VISIBLE);
            btnExportIl2cpp.setVisibility(res.il2cppSymbols.isEmpty() ? View.GONE : View.VISIBLE);
            StringBuilder il = new StringBuilder();
            il.append("[Unity IL2CPP -> libil2cpp.so + global-metadata.dat]\n");
            if (res.il2cppSymbols.isEmpty()) {
                il.append("Native ARM64 Unity game (No Ads + Asset Mods + AdShield ready).");
            } else {
                il.append("Found ").append(res.il2cppSymbols.size()).append(" symbols (tap Export for full list):\n");
                int cnt = 0;
                for (String sym : res.il2cppSymbols) {
                    if (cnt++ >= 8) break;
                    il.append("  • ").append(sym).append("\n");
                }
            }
            tvIl2cppInfo.setText(il.toString().trim());
        } else {
            tvIl2cppInfo.setVisibility(View.GONE);
            btnExportIl2cpp.setVisibility(View.GONE);
        }

        appendConsole("[SmartScan] Safe hooks: " + res.dexCandidates.size()
                + " | Billing traps blocked: " + res.billingTrapsBlocked);
    }

    private void exportIl2cppReport() {
        if (lastModScan == null || lastModScan.il2cppSymbols.isEmpty()) return;
        executor.execute(() -> {
            try {
                String appName = SharedApkState.getCurrentApkName() != null ? SharedApkState.getCurrentApkName() : "unity_game";
                String content = lastModScan.formatIl2cppReport(appName);
                String saved = FileHelper.saveTextToDownloads(requireContext(), content, appName + "_il2cpp_symbols.txt", "Reports");
                runOnUi(() -> Toast.makeText(getContext(), "Exported: " + saved, Toast.LENGTH_LONG).show());
            } catch (Exception e) {
                runOnUi(() -> Toast.makeText(getContext(), "Export error: " + e.getMessage(), Toast.LENGTH_SHORT).show());
            }
        });
    }

    private void openSelectHooksDialog() {
        if (lastModScan == null || lastModScan.dexCandidates.isEmpty()) {
            Toast.makeText(getContext(), "Pehle 'Scan Hooks' tap karein", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] labels = new String[lastModScan.dexCandidates.size()];
        boolean[] checked = new boolean[lastModScan.dexCandidates.size()];
        for (int i = 0; i < lastModScan.dexCandidates.size(); i++) {
            labels[i] = lastModScan.dexCandidates.get(i).shortLabel;
            checked[i] = lastModScan.dexCandidates.get(i).selected;
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("Manual Hook Picker (Billing Traps Already Removed)")
                .setMultiChoiceItems(labels, checked, (d, which, isChecked) -> {
                    lastModScan.dexCandidates.get(which).selected = isChecked;
                    userCustomizedManualHooks = true;
                })
                .setPositiveButton("Apply", (d, w) -> renderModScanResult(lastModScan))
                .setNeutralButton("God Only", (d, w) -> {
                    userCustomizedManualHooks = true;
                    for (SmartModScanner.ModCandidate c : lastModScan.dexCandidates) {
                        c.selected = SmartModScanner.CAT_GOD_PLAYER.equals(c.category)
                                || SmartModScanner.CAT_GOD_GUARDED.equals(c.category);
                    }
                    renderModScanResult(lastModScan);
                })
                .setNegativeButton("Clear All", (d, w) -> {
                    userCustomizedManualHooks = true;
                    for (SmartModScanner.ModCandidate c : lastModScan.dexCandidates) c.selected = false;
                    renderModScanResult(lastModScan);
                })
                .show();
    }

    private void buildOneClickModApk() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya installed game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!modNoAds && !modCoins && !modGod && !modPro && !modAmmoFuel && !modBypass && !userCustomizedManualHooks) {
            Toast.makeText(getContext(), "Kam se kam 1 mod button ON karein", Toast.LENGTH_SHORT).show();
            return;
        }

        int coinVal = parsePositiveInt(etCustomCoinsVal.getText().toString(), 9999999);
        int hpVal = parsePositiveInt(etCustomHpVal.getText().toString(), 999999);
        String brandToast = etBrandToast.getText().toString().trim();

        btnBuildModdedApk.setEnabled(false);
        btnBuildEditedApk.setEnabled(false);
        progressModScan.setVisibility(View.VISIBLE);
        layoutModOutput.setVisibility(View.GONE);
        tvModConsole.setText("[DetorModder v4.0 Ultra] Starting 1-Click Smart Pipeline...");

        executor.execute(() -> {
            try {
                // Auto-scan if needed for Coins/God/Pro/AmmoFuel
                boolean needsHookScan = modCoins || modGod || modPro || modAmmoFuel;
                if (needsHookScan && (lastModScan == null || !target.equals(lastScannedFile))) {
                    runOnUi(() -> appendConsole("[AutoScan] Scanning safe hooks & filtering Billing/Purchase traps..."));
                    lastModScan = SmartModScanner.scan(requireContext(), target, SharedApkState.getCurrentSplitFiles());
                    lastScannedFile = target;
                    userCustomizedManualHooks = false;
                    applyToggleCategoriesToScan(lastModScan);
                    runOnUi(() -> renderModScanResult(lastModScan));
                }

                DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
                opts.mergeUniversalApk = true;
                opts.killSignature = true;
                opts.stubAdSdks = modNoAds;
                opts.neutralizeAdUrls = modNoAds;
                opts.disableManifestAds = modNoAds;
                opts.removeTelegramPopups = modNoAds;
                opts.bypassRootCheck = modBypass;
                opts.disableForceUpdate = modBypass;
                opts.zeroAssetPrices = modCoins;
                opts.boostAssetRewards = modCoins;
                opts.boostPlayerAssetHealth = modGod;
                opts.customCoinValue = coinVal;
                opts.customHealthValue = hpVal;
                opts.customToastMsg = brandToast.isEmpty() ? null : brandToast;
                opts.alignAndSign = true;

                if (lastModScan != null) {
                    if (!userCustomizedManualHooks) applyToggleCategoriesToScan(lastModScan);
                    for (SmartModScanner.ModCandidate c : lastModScan.dexCandidates) {
                        if (c.selected) {
                            opts.customMethodMods.put(c.methodKey, c.modAction);
                            if (c.guardSpec != null && !c.guardSpec.isEmpty()) {
                                opts.customMethodGuards.put(c.methodKey, c.guardSpec);
                            }
                        }
                    }
                }

                runOnUi(() -> appendConsole("[1-Click] Active -> NoAds=" + modNoAds
                        + ", Coins=" + modCoins + ", God=" + modGod + ", Pro=" + modPro
                        + ", Ammo/Fuel=" + modAmmoFuel + ", AntiRoot/Upd=" + modBypass
                        + " | SafeHooks=" + opts.customMethodMods.size()));

                File out = ApkRepackerSigner.mergeAndPatchToUniversalApk(
                        requireContext(),
                        target,
                        SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentApkName(),
                        opts,
                        "_detor_mod",
                        line -> runOnUi(() -> appendConsole(line)));
                lastBuiltApk = out;
                String saved = FileHelper.saveToDownloads(requireContext(), out, out.getName(), "Modded");
                String pkg = SharedApkState.getCurrentPackageName();
                boolean origInstalled = pkg != null && FileHelper.isPackageInstalled(requireContext(), pkg);

                runOnUi(() -> {
                    appendConsole("[Saved] " + saved);
                    progressModScan.setVisibility(View.GONE);
                    btnBuildModdedApk.setEnabled(true);
                    btnBuildEditedApk.setEnabled(true);
                    layoutModOutput.setVisibility(View.VISIBLE);
                    tvModSuccessInfo.setText("Universal Mod APK Ready -> " + saved);
                    btnModUninstallOrig.setVisibility(origInstalled ? View.VISIBLE : View.GONE);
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
        if (customIconFile != null && customIconFile.exists()) opts.customIconPath = customIconFile.getAbsolutePath();
        opts.removePermissions.addAll(selectedRemovePerms);
        if (!strFind.isEmpty()) opts.customStringReplacements.put(strFind, strRep);

        btnBuildModdedApk.setEnabled(false);
        btnBuildEditedApk.setEnabled(false);
        progressModScan.setVisibility(View.VISIBLE);
        layoutModOutput.setVisibility(View.GONE);
        tvModConsole.setText("[QuickEditor] Building Universal APK...");

        executor.execute(() -> {
            try {
                File out = ApkRepackerSigner.mergeAndPatchToUniversalApk(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentApkName(), opts,
                        pkgName.isEmpty() ? "_detor_edited" : "_detor_clone",
                        line -> runOnUi(() -> appendConsole(line)));
                lastBuiltApk = out;
                String saved = FileHelper.saveToDownloads(requireContext(), out, out.getName(), "Edited");
                runOnUi(() -> {
                    appendConsole("[Saved] " + saved);
                    progressModScan.setVisibility(View.GONE);
                    btnBuildModdedApk.setEnabled(true);
                    btnBuildEditedApk.setEnabled(true);
                    layoutModOutput.setVisibility(View.VISIBLE);
                    tvModSuccessInfo.setText("Ready -> " + saved);
                    btnModUninstallOrig.setVisibility(View.GONE);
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
        tvDiffResult.setText("Comparing APK A vs APK B...");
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

    private static int parsePositiveInt(String s, int fallback) {
        try {
            int v = Integer.parseInt(s.trim());
            return v > 0 ? v : fallback;
        } catch (Exception e) {
            return fallback;
        }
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
