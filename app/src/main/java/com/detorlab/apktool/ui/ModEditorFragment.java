package com.detorlab.apktool.ui;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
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
import com.detorlab.apktool.engine.ElfArm64Patcher;
import com.detorlab.apktool.engine.SmartModScanner;
import com.detorlab.apktool.engine.SplitApkInstaller;
import com.detorlab.apktool.model.ScanReport;
import com.detorlab.apktool.util.FileHelper;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.tabs.TabLayout;

import java.io.File;
import java.util.ArrayList;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class ModEditorFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private LinearLayout panelCoinsPro, panelNativeSo, panelQuickEditor, panelApkDiff, layoutModOutput;
    private LinearLayout cardModNoAds, cardModCoins, cardModGod, cardModPro, cardModAmmoFuel, cardModBypass;
    private ImageView ivModNoAds, ivModCoins, ivModGod, ivModPro, ivModAmmoFuel, ivModBypass;
    private TextView tvModNoAdsState, tvModCoinsState, tvModGodState, tvModProState, tvModAmmoFuelState, tvModBypassState;
    private TextView tvModTarget, tvPurchaseShieldBadge, tvDetectedMethodsHeader, tvDetectedMethodsPreview, tvIl2cppInfo;
    private TextView tvEditorTarget, tvCustomIconStatus, tvDiffFilesSelected, tvDiffResult, tvModSuccessInfo, tvModConsole;
    private ProgressBar progressModScan, progressDiff;
    private EditText etCustomCoinsVal, etCustomHpVal, etBrandToast;
    private EditText etNewAppName, etNewPackageName, etNewVersionName, etNewVersionCode, etStringFind, etStringReplace;
    private MaterialButton btnPickRemovePerms, btnBuildModdedApk, btnBuildEditedApk, btnExportIl2cpp, btnModUninstallOrig;
    private TextView tvNativeTarget, tvNativeQueueSummary, tvAssetEditorSummary;
    private EditText etNativeOffset, etNativeCustomHex;
    private MaterialButton btnPickNativeSymbol, btnPickNativeLib, btnPickArm64Preset, btnBuildNativeApk, btnSelectIapHooksDialog;
    private CheckBox cbQuickClone1Click, cbNativeInclude1Click, cbNativeQuickClone;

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
    // v4.1 Native ARM64 .so & Asset Editor State
    private ElfArm64Patcher.NativeScanResult lastNativeScan;
    private String selectedNativeLibPath = null;
    private String selectedArm64PresetKey = ElfArm64Patcher.PRESET_RET_TRUE;
    private final List<ElfArm64Patcher.NativePatchRule> nativePatchQueue = new ArrayList<>();
    private final Map<String, byte[]> customAssetQueue = new LinkedHashMap<>();
    private String pendingReplaceAssetPath = null;

    private final ActivityResultLauncher<String[]> replaceAssetPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null || pendingReplaceAssetPath == null) return;
                final String targetPath = pendingReplaceAssetPath;
                executor.execute(() -> {
                    try {
                        File copied = FileHelper.copyUriToCache(requireContext(), uri, "asset_replace.bin");
                        byte[] bytes = readFileAllBytes(copied);
                        customAssetQueue.put(targetPath, bytes);
                        runOnUi(() -> {
                            refreshNativeQueueUi();
                            appendConsole("[Asset] Queued replacement for " + targetPath + " (" + FileHelper.formatSize(bytes.length) + ")");
                            Toast.makeText(getContext(), "Queued asset override: " + targetPath, Toast.LENGTH_SHORT).show();
                        });
                    } catch (Exception e) {
                        runOnUi(() -> Toast.makeText(getContext(), "Replace error: " + e.getMessage(), Toast.LENGTH_LONG).show());
                    }
                });
            });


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
                        lastNativeScan = null;
                        selectedNativeLibPath = null;
                        nativePatchQueue.clear();
                        customAssetQueue.clear();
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
        panelNativeSo = v.findViewById(R.id.panelNativeSo);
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
        tvNativeTarget = v.findViewById(R.id.tvNativeTarget);
        tvNativeQueueSummary = v.findViewById(R.id.tvNativeQueueSummary);
        tvAssetEditorSummary = v.findViewById(R.id.tvAssetEditorSummary);
        etNativeOffset = v.findViewById(R.id.etNativeOffset);
        etNativeCustomHex = v.findViewById(R.id.etNativeCustomHex);
        btnPickNativeSymbol = v.findViewById(R.id.btnPickNativeSymbol);
        btnPickNativeLib = v.findViewById(R.id.btnPickNativeLib);
        btnPickArm64Preset = v.findViewById(R.id.btnPickArm64Preset);
        btnBuildNativeApk = v.findViewById(R.id.btnBuildNativeApk);
        btnSelectIapHooksDialog = v.findViewById(R.id.btnSelectIapHooksDialog);
        cbQuickClone1Click = v.findViewById(R.id.cbQuickClone1Click);
        cbNativeInclude1Click = v.findViewById(R.id.cbNativeInclude1Click);
        cbNativeQuickClone = v.findViewById(R.id.cbNativeQuickClone);

        modderTabs.addTab(modderTabs.newTab().setText("1-Click"));
        modderTabs.addTab(modderTabs.newTab().setText("Native .so"));
        modderTabs.addTab(modderTabs.newTab().setText("Editor"));
        modderTabs.addTab(modderTabs.newTab().setText("APK Diff"));

        modderTabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override
            public void onTabSelected(TabLayout.Tab tab) {
                int pos = tab.getPosition();
                panelCoinsPro.setVisibility(pos == 0 ? View.VISIBLE : View.GONE);
                panelNativeSo.setVisibility(pos == 1 ? View.VISIBLE : View.GONE);
                panelQuickEditor.setVisibility(pos == 2 ? View.VISIBLE : View.GONE);
                panelApkDiff.setVisibility(pos == 3 ? View.VISIBLE : View.GONE);
                tvModConsole.setVisibility(pos == 3 ? View.GONE : View.VISIBLE);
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

        
        v.findViewById(R.id.btnScanNativeSo).setOnClickListener(view -> runNativeSoScan());
        btnPickNativeLib.setOnClickListener(view -> openPickNativeLibDialog());
        btnPickNativeSymbol.setOnClickListener(view -> openPickNativeSymbolDialog());
        btnPickArm64Preset.setOnClickListener(view -> openArm64PresetDialog());
        v.findViewById(R.id.btnAddNativePatch).setOnClickListener(view -> addNativePatchToQueue());
        v.findViewById(R.id.btnClearNativeQueue).setOnClickListener(view -> {
            nativePatchQueue.clear();
            customAssetQueue.clear();
            refreshNativeQueueUi();
        });
        v.findViewById(R.id.btnEditJsonAsset).setOnClickListener(view -> openAssetJsonEditorPicker());
        v.findViewById(R.id.btnReplaceAssetFile).setOnClickListener(view -> openReplaceAssetPathDialog());
        btnBuildNativeApk.setOnClickListener(view -> buildNativeAndAssetPatchedApk());
        btnSelectIapHooksDialog.setOnClickListener(view -> openSelectIapHooksDialog());
        v.findViewById(R.id.btnXrefScanNative).setOnClickListener(view -> openArm64XrefPrompt());
        v.findViewById(R.id.btnDisasmOffset).setOnClickListener(view -> openDisasmCurrentOffset());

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
        if (tvNativeTarget != null) tvNativeTarget.setText(txt);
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

        int iapSelected = 0;
        for (SmartModScanner.ModCandidate ic : res.iapCandidates) {
            if (ic.selected) iapSelected++;
        }
        tvPurchaseShieldBadge.setText("Purchase Loop Filter: " + res.billingTrapsBlocked + " traps auto-blocked (" + res.iapCandidates.size() + " inspectable)");
        if (btnSelectIapHooksDialog != null) {
            btnSelectIapHooksDialog.setText("Pick Filtered IAP / Coin Hooks (" + iapSelected + "/" + res.iapCandidates.size() + ")");
        }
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
        if (!modNoAds && !modCoins && !modGod && !modPro && !modAmmoFuel && !modBypass && !userCustomizedManualHooks && nativePatchQueue.isEmpty() && customAssetQueue.isEmpty()) {
            Toast.makeText(getContext(), "Kam se kam 1 mod button ON karein", Toast.LENGTH_SHORT).show();
            return;
        }

        int coinVal = parsePositiveInt(etCustomCoinsVal.getText().toString(), 9999999);
        int hpVal = parsePositiveInt(etCustomHpVal.getText().toString(), 999999);
        String brandToast = etBrandToast.getText().toString().trim();
        final boolean quickClone1Click = cbQuickClone1Click != null && cbQuickClone1Click.isChecked();

        btnBuildModdedApk.setEnabled(false);
        btnBuildEditedApk.setEnabled(false);
        progressModScan.setVisibility(View.VISIBLE);
        layoutModOutput.setVisibility(View.GONE);
        tvModConsole.setText("[DetorModder v4.2 Ultra] Starting 1-Click Smart Pipeline...");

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
                    for (SmartModScanner.ModCandidate ic : lastModScan.iapCandidates) {
                        if (ic.selected) {
                            opts.customMethodMods.put(ic.methodKey, ic.modAction);
                        }
                    }
                }
                if (!nativePatchQueue.isEmpty()) opts.nativePatches.addAll(nativePatchQueue);
                if (!customAssetQueue.isEmpty()) opts.customAssetOverrides.putAll(customAssetQueue);
                if (quickClone1Click) {
                    String basePkg = SharedApkState.getCurrentPackageName();
                    if (basePkg != null && !basePkg.isEmpty() && !basePkg.endsWith(".detormod")) {
                        opts.newPackageName = basePkg + ".detormod";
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


    // =========================================================================
    // v4.1 NATIVE ARM64 .SO SYMBOL/HEX PATCHER & IN-APP ASSET EDITOR
    // =========================================================================
    private void runNativeSoScan() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya installed game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        progressModScan.setVisibility(View.VISIBLE);
        appendConsole("[NativeELF] Scanning arm64-v8a .so libraries, JNI symbols & editable assets...");
        executor.execute(() -> {
            try {
                ElfArm64Patcher.NativeScanResult res = ElfArm64Patcher.scanNativeAndAssets(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles());
                lastNativeScan = res;
                if (!res.arm64Libs.isEmpty()) {
                    // Auto-pick libgame.so or libil2cpp.so if present
                    selectedNativeLibPath = res.arm64Libs.get(0);
                    for (String lib : res.arm64Libs) {
                        String l = lib.toLowerCase(Locale.US);
                        if (l.endsWith("libgame.so") || l.endsWith("libil2cpp.so") || l.endsWith("libcocos2dcpp.so")) {
                            selectedNativeLibPath = lib;
                            break;
                        }
                    }
                }
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    btnPickNativeSymbol.setText("Pick Symbol (" + res.symbols.size() + ")");
                    if (selectedNativeLibPath != null) {
                        String leaf = selectedNativeLibPath.substring(selectedNativeLibPath.lastIndexOf('/') + 1);
                        btnPickNativeLib.setText("Lib: " + leaf);
                    }
                    tvAssetEditorSummary.setText("Scanned -> " + res.arm64Libs.size() + " ARM64 .so libs | "
                            + res.symbols.size() + " ELF symbols | " + res.editableAssets.size() + " editable JSON/XML/Plist files");
                    appendConsole("[NativeELF] Found " + res.arm64Libs.size() + " ARM64 .so lib(s), "
                            + res.symbols.size() + " exported symbols, " + res.editableAssets.size() + " editable assets.");
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    appendConsole("[NativeELF ERROR] " + e.getMessage());
                });
            }
        });
    }

    private void openPickNativeLibDialog() {
        if (lastNativeScan == null || lastNativeScan.arm64Libs.isEmpty()) {
            Toast.makeText(getContext(), "Pehle 'Scan .so Libs' tap karein", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] libs = lastNativeScan.arm64Libs.toArray(new String[0]);
        new AlertDialog.Builder(requireContext())
                .setTitle("Select Target ARM64 Library")
                .setItems(libs, (d, which) -> {
                    selectedNativeLibPath = libs[which];
                    String leaf = selectedNativeLibPath.substring(selectedNativeLibPath.lastIndexOf('/') + 1);
                    btnPickNativeLib.setText("Lib: " + leaf);
                })
                .show();
    }

    private void openPickNativeSymbolDialog() {
        if (lastNativeScan == null || lastNativeScan.symbols.isEmpty()) {
            Toast.makeText(getContext(), "Koi exported ELF symbol nahi mila — manual hex offset use karein", Toast.LENGTH_LONG).show();
            return;
        }
        // Quick keyword filter prompt so 64+ JNI functions are easy to search
        EditText etFilter = new EditText(requireContext());
        etFilter.setHint("Filter symbol (blank = all, e.g. AdFree, Popup, Test, Fuel)");
        etFilter.setSingleLine(true);

        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 24, 48, 8);
        box.addView(etFilter, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(requireContext())
                .setTitle("Search ELF64 Symbols (" + lastNativeScan.symbols.size() + ")")
                .setView(box)
                .setPositiveButton("Show List", (d, w) -> showFilteredSymbolPicker(etFilter.getText().toString().trim()))
                .setNeutralButton("Show All", (d, w) -> showFilteredSymbolPicker(""))
                .show();
    }

    private void showFilteredSymbolPicker(String query) {
        String q = query.toLowerCase(Locale.US);
        List<ElfArm64Patcher.ElfSymbol> matches = new ArrayList<>();
        for (ElfArm64Patcher.ElfSymbol sym : lastNativeScan.symbols) {
            if (q.isEmpty() || sym.name.toLowerCase(Locale.US).contains(q) || sym.libPath.toLowerCase(Locale.US).contains(q)) {
                matches.add(sym);
            }
        }
        if (matches.isEmpty()) {
            Toast.makeText(getContext(), "No symbols match: " + query, Toast.LENGTH_SHORT).show();
            return;
        }
        String[] rows = new String[matches.size()];
        for (int i = 0; i < matches.size(); i++) rows[i] = matches.get(i).displayLine();

        new AlertDialog.Builder(requireContext())
                .setTitle("Tap Symbol To Auto-Fill Offset")
                .setItems(rows, (d, which) -> {
                    ElfArm64Patcher.ElfSymbol chosen = matches.get(which);
                    selectedNativeLibPath = chosen.libPath;
                    String leaf = selectedNativeLibPath.substring(selectedNativeLibPath.lastIndexOf('/') + 1);
                    btnPickNativeLib.setText("Lib: " + leaf);
                    etNativeOffset.setText(String.format(Locale.US, "0x%X", chosen.fileOffset));
                    appendConsole("[Symbol] Selected " + chosen.name + " @ " + String.format(Locale.US, "0x%X", chosen.fileOffset));
                })
                .show();
    }

    private void openArm64PresetDialog() {
        new AlertDialog.Builder(requireContext())
                .setTitle("Choose ARM64 Patch Preset")
                .setItems(ElfArm64Patcher.PRESET_LABELS, (d, which) -> {
                    selectedArm64PresetKey = ElfArm64Patcher.PRESET_KEYS[which];
                    btnPickArm64Preset.setText("Preset: " + ElfArm64Patcher.PRESET_LABELS[which]);
                    byte[] preset = ElfArm64Patcher.getPresetBytes(selectedArm64PresetKey);
                    if (preset != null) {
                        etNativeCustomHex.setText(ElfArm64Patcher.bytesToHex(preset));
                    } else {
                        etNativeCustomHex.setText("");
                        etNativeCustomHex.requestFocus();
                    }
                })
                .show();
    }

    private void addNativePatchToQueue() {
        if (selectedNativeLibPath == null || selectedNativeLibPath.isEmpty()) {
            Toast.makeText(getContext(), "Pehle 'Scan .so Libs' karke .so library select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        long offset = ElfArm64Patcher.parseHexOffset(etNativeOffset.getText().toString());
        if (offset < 0) {
            Toast.makeText(getContext(), "Valid hex offset daalein (e.g. 0x1A2B3C)", Toast.LENGTH_SHORT).show();
            return;
        }
        byte[] patchBytes = ElfArm64Patcher.parseHexBytes(etNativeCustomHex.getText().toString());
        if (patchBytes == null || patchBytes.length == 0) {
            Toast.makeText(getContext(), "Valid ARM64 hex bytes daalein (even hex chars)", Toast.LENGTH_SHORT).show();
            return;
        }
        ElfArm64Patcher.NativePatchRule rule = new ElfArm64Patcher.NativePatchRule(
                selectedNativeLibPath, offset, patchBytes, selectedArm64PresetKey);
        nativePatchQueue.add(rule);
        refreshNativeQueueUi();
        appendConsole("[Queue+] " + rule.summary());
    }

    private void refreshNativeQueueUi() {
        StringBuilder sb = new StringBuilder();
        sb.append("Queued Native Patches: ").append(nativePatchQueue.size())
                .append(" | Asset Overrides: ").append(customAssetQueue.size());
        for (int i = 0; i < nativePatchQueue.size(); i++) {
            sb.append("\n  ").append(i + 1).append(". ").append(nativePatchQueue.get(i).summary());
        }
        for (String assetPath : customAssetQueue.keySet()) {
            sb.append("\n  [Asset] ").append(assetPath).append(" (").append(FileHelper.formatSize(customAssetQueue.get(assetPath).length)).append(")");
        }
        tvNativeQueueSummary.setText(sb.toString());
    }

    private void openAssetJsonEditorPicker() {
        if (lastNativeScan == null || lastNativeScan.editableAssets.isEmpty()) {
            Toast.makeText(getContext(), "Pehle 'Scan .so Libs' tap karein taaki assets list load ho", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] assets = lastNativeScan.editableAssets.toArray(new String[0]);
        new AlertDialog.Builder(requireContext())
                .setTitle("Select JSON / XML / Plist Asset To Edit")
                .setItems(assets, (d, which) -> openAssetSearchReplaceDialog(assets[which]))
                .show();
    }

    private void openAssetSearchReplaceDialog(String assetPath) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null) return;

        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 20, 48, 8);

        TextView hint = new TextView(requireContext());
        hint.setText("File: " + assetPath + "\nExact text/key-value find karke replace karein (e.g. \"fuel\":100 -> \"fuel\":99999):");
        hint.setTextSize(12f);
        box.addView(hint);

        EditText etFind = new EditText(requireContext());
        etFind.setHint("Find text inside file");
        box.addView(etFind);

        EditText etRep = new EditText(requireContext());
        etRep.setHint("Replace with");
        box.addView(etRep);

        new AlertDialog.Builder(requireContext())
                .setTitle("Edit Asset: " + assetPath.substring(assetPath.lastIndexOf('/') + 1))
                .setView(box)
                .setPositiveButton("Apply Edit", (d, w) -> {
                    String find = etFind.getText().toString();
                    String rep = etRep.getText().toString();
                    if (find.isEmpty()) {
                        Toast.makeText(getContext(), "Find text khali nahi hona chahiye", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    executor.execute(() -> {
                        try {
                            byte[] raw = customAssetQueue.containsKey(assetPath)
                                    ? customAssetQueue.get(assetPath)
                                    : ElfArm64Patcher.readEntryFromBundle(requireContext(), target, SharedApkState.getCurrentSplitFiles(), assetPath);
                            if (raw == null) throw new IllegalStateException("Asset not found in bundle");
                            String txt = new String(raw, StandardCharsets.UTF_8);
                            if (!txt.contains(find)) {
                                runOnUi(() -> Toast.makeText(getContext(), "Text not found inside " + assetPath, Toast.LENGTH_LONG).show());
                                return;
                            }
                            int occurrences = (txt.length() - txt.replace(find, "").length()) / find.length();
                            String updated = txt.replace(find, rep);
                            customAssetQueue.put(assetPath, updated.getBytes(StandardCharsets.UTF_8));
                            runOnUi(() -> {
                                refreshNativeQueueUi();
                                appendConsole("[AssetEdit] Replaced " + occurrences + " match(es) in " + assetPath);
                                Toast.makeText(getContext(), "Queued " + occurrences + " edit(s) in " + assetPath, Toast.LENGTH_SHORT).show();
                            });
                        } catch (Exception e) {
                            runOnUi(() -> Toast.makeText(getContext(), "Edit error: " + e.getMessage(), Toast.LENGTH_LONG).show());
                        }
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openReplaceAssetPathDialog() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        EditText etPath = new EditText(requireContext());
        etPath.setHint("e.g. assets/atlas/vehicles-0.png ya assets/default.json");
        etPath.setSingleLine(true);

        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 24, 48, 8);
        box.addView(etPath, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(requireContext())
                .setTitle("Replace Any APK Asset / Vehicle Sprite")
                .setView(box)
                .setPositiveButton("Pick Replacement File", (d, w) -> {
                    String path = etPath.getText().toString().trim();
                    if (path.isEmpty()) {
                        Toast.makeText(getContext(), "Exact asset path daalein", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    pendingReplaceAssetPath = path;
                    replaceAssetPicker.launch(new String[]{"*/*"});
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void buildNativeAndAssetPatchedApk() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        if (nativePatchQueue.isEmpty() && customAssetQueue.isEmpty()) {
            Toast.makeText(getContext(), "Pehle kam se kam 1 Native .so patch ya Asset edit queue karein", Toast.LENGTH_SHORT).show();
            return;
        }

        final boolean mergeOneClick = cbNativeInclude1Click != null && cbNativeInclude1Click.isChecked();
        final boolean quickClone = cbNativeQuickClone != null && cbNativeQuickClone.isChecked();
        final int coinVal = parsePositiveInt(etCustomCoinsVal.getText().toString(), 9999999);
        final int hpVal = parsePositiveInt(etCustomHpVal.getText().toString(), 999999);
        final String brandToast = etBrandToast.getText().toString().trim();

        btnBuildModdedApk.setEnabled(false);
        btnBuildEditedApk.setEnabled(false);
        btnBuildNativeApk.setEnabled(false);
        progressModScan.setVisibility(View.VISIBLE);
        layoutModOutput.setVisibility(View.GONE);
        tvModConsole.setText("[Unified v4.2] Building Universal APK -> Native:" + nativePatchQueue.size()
                + " | Assets:" + customAssetQueue.size()
                + " | Merge1Click:" + mergeOneClick + " | Clone:" + quickClone);

        executor.execute(() -> {
            try {
                DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
                opts.mergeUniversalApk = true;
                opts.killSignature = true;
                opts.alignAndSign = true;
                opts.nativePatches.addAll(nativePatchQueue);
                opts.customAssetOverrides.putAll(customAssetQueue);

                if (mergeOneClick) {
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

                    boolean needsHookScan = modCoins || modGod || modPro || modAmmoFuel;
                    if (needsHookScan && (lastModScan == null || !target.equals(lastScannedFile))) {
                        runOnUi(() -> appendConsole("[Unified] Auto-scanning safe DEX hooks..."));
                        lastModScan = SmartModScanner.scan(requireContext(), target, SharedApkState.getCurrentSplitFiles());
                        lastScannedFile = target;
                        userCustomizedManualHooks = false;
                        applyToggleCategoriesToScan(lastModScan);
                        runOnUi(() -> renderModScanResult(lastModScan));
                    }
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
                        for (SmartModScanner.ModCandidate ic : lastModScan.iapCandidates) {
                            if (ic.selected) {
                                opts.customMethodMods.put(ic.methodKey, ic.modAction);
                            }
                        }
                    }
                } else {
                    opts.stubAdSdks = false;
                    opts.neutralizeAdUrls = false;
                    opts.disableManifestAds = false;
                    opts.removeTelegramPopups = false;
                }

                if (quickClone) {
                    String basePkg = SharedApkState.getCurrentPackageName();
                    if (basePkg != null && !basePkg.isEmpty() && !basePkg.endsWith(".detormod")) {
                        opts.newPackageName = basePkg + ".detormod";
                        runOnUi(() -> appendConsole("[Clone] Package -> " + opts.newPackageName + " (Android 13-17 perms auto-renamed)"));
                    }
                }
                File out = ApkRepackerSigner.mergeAndPatchToUniversalApk(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentApkName(), opts, "_detor_native",
                        line -> runOnUi(() -> appendConsole(line)));
                lastBuiltApk = out;
                String saved = FileHelper.saveToDownloads(requireContext(), out, out.getName(), "NativeMod");
                String pkg = SharedApkState.getCurrentPackageName();
                boolean origInstalled = pkg != null && FileHelper.isPackageInstalled(requireContext(), pkg);

                runOnUi(() -> {
                    appendConsole("[Saved] " + saved);
                    progressModScan.setVisibility(View.GONE);
                    btnBuildModdedApk.setEnabled(true);
                    btnBuildEditedApk.setEnabled(true);
                    btnBuildNativeApk.setEnabled(true);
                    layoutModOutput.setVisibility(View.VISIBLE);
                    tvModSuccessInfo.setText("Native Patched Universal APK -> " + saved);
                    btnModUninstallOrig.setVisibility(origInstalled ? View.VISIBLE : View.GONE);
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    appendConsole("[ERROR] " + e.getMessage());
                    progressModScan.setVisibility(View.GONE);
                    btnBuildModdedApk.setEnabled(true);
                    btnBuildEditedApk.setEnabled(true);
                    btnBuildNativeApk.setEnabled(true);
                    Toast.makeText(getContext(), "Build error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private static byte[] readFileAllBytes(File file) throws Exception {
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        try (java.io.FileInputStream fis = new java.io.FileInputStream(file)) {
            byte[] buf = new byte[32768];
            int len;
            while ((len = fis.read(buf)) > 0) bos.write(buf, 0, len);
        }
        return bos.toByteArray();
    }


    // =========================================================================
    // v4.2 SURGICAL IAP HOOK PICKER, ARM64 STRING XREF SCANNER & DISASSEMBLER
    // =========================================================================
    private void openSelectIapHooksDialog() {
        if (lastModScan == null) {
            Toast.makeText(getContext(), "Pehle 'Scan Hooks' tap karein", Toast.LENGTH_SHORT).show();
            return;
        }
        if (lastModScan.iapCandidates.isEmpty()) {
            Toast.makeText(getContext(), "Is APK mein koi selectable IAP/Coin hook nahi mila", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] labels = new String[lastModScan.iapCandidates.size()];
        boolean[] checked = new boolean[lastModScan.iapCandidates.size()];
        for (int i = 0; i < lastModScan.iapCandidates.size(); i++) {
            labels[i] = lastModScan.iapCandidates.get(i).shortLabel;
            checked[i] = lastModScan.iapCandidates.get(i).selected;
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("Filtered IAP / Billing Hooks (Pick 1-2 Carefully!)")
                .setMultiChoiceItems(labels, checked, (d, which, isChecked) -> {
                    lastModScan.iapCandidates.get(which).selected = isChecked;
                    userCustomizedManualHooks = true;
                })
                .setPositiveButton("Apply", (d, w) -> renderModScanResult(lastModScan))
                .setNegativeButton("Clear IAP", (d, w) -> {
                    for (SmartModScanner.ModCandidate ic : lastModScan.iapCandidates) ic.selected = false;
                    renderModScanResult(lastModScan);
                })
                .show();
    }

    private void openArm64XrefPrompt() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya installed game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        if (selectedNativeLibPath == null || selectedNativeLibPath.isEmpty()) {
            Toast.makeText(getContext(), "Pehle 'Scan .so Libs' tap karein taaki target .so select ho", Toast.LENGTH_SHORT).show();
            return;
        }

        EditText etKeys = new EditText(requireContext());
        etKeys.setHint("Keywords (comma separated)");
        etKeys.setText("fuel,out_of_fuel,driver,coin,crash");
        etKeys.setSingleLine(true);

        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 24, 48, 8);
        box.addView(etKeys, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64 String XREF Scan (" + selectedNativeLibPath.substring(selectedNativeLibPath.lastIndexOf('/') + 1) + ")")
                .setView(box)
                .setPositiveButton("Scan XREFs", (d, w) -> runArm64XrefScan(etKeys.getText().toString().trim()))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void runArm64XrefScan(String keywordCsv) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || selectedNativeLibPath == null || keywordCsv.isEmpty()) return;

        progressModScan.setVisibility(View.VISIBLE);
        appendConsole("[ARM64-XREF] Scanning " + selectedNativeLibPath + " for [" + keywordCsv + "]...");
        executor.execute(() -> {
            try {
                byte[] soBytes = ElfArm64Patcher.readEntryFromBundle(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(), selectedNativeLibPath);
                if (soBytes == null) throw new IllegalStateException("Could not read " + selectedNativeLibPath);
                List<ElfArm64Patcher.StringXrefHit> hits = ElfArm64Patcher.scanStringXrefs(selectedNativeLibPath, soBytes, keywordCsv);
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    appendConsole("[ARM64-XREF] Found " + hits.size() + " code XREF(s).");
                    if (hits.isEmpty()) {
                        Toast.makeText(getContext(), "No ARM64 string XREFs found for: " + keywordCsv, Toast.LENGTH_LONG).show();
                        return;
                    }
                    String[] rows = new String[hits.size()];
                    for (int i = 0; i < hits.size(); i++) rows[i] = hits.get(i).displayLine();
                    new AlertDialog.Builder(requireContext())
                            .setTitle("Tap XREF To Open Live Disassembler (" + hits.size() + ")")
                            .setItems(rows, (dlg, which) -> {
                                ElfArm64Patcher.StringXrefHit chosen = hits.get(which);
                                etNativeOffset.setText(String.format(Locale.US, "0x%X", chosen.codeFileOffset));
                                showDisasmDialogForBytes(soBytes, chosen.codeFileOffset, chosen.matchedString);
                            })
                            .show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    appendConsole("[ARM64-XREF ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "XREF error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void openDisasmCurrentOffset() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || selectedNativeLibPath == null) {
            Toast.makeText(getContext(), "Pehle 'Scan .so Libs' tap karein", Toast.LENGTH_SHORT).show();
            return;
        }
        long offset = ElfArm64Patcher.parseHexOffset(etNativeOffset.getText().toString());
        if (offset < 0) {
            Toast.makeText(getContext(), "Valid hex offset daalein (e.g. 0x4D1A84)", Toast.LENGTH_SHORT).show();
            return;
        }
        progressModScan.setVisibility(View.VISIBLE);
        executor.execute(() -> {
            try {
                byte[] soBytes = ElfArm64Patcher.readEntryFromBundle(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(), selectedNativeLibPath);
                if (soBytes == null) throw new IllegalStateException("Library not found");
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    showDisasmDialogForBytes(soBytes, offset, String.format(Locale.US, "0x%X", offset));
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "Disasm error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void showDisasmDialogForBytes(byte[] soBytes, long centerOffset, String titleHint) {
        List<ElfArm64Patcher.DisasmLine> lines = ElfArm64Patcher.disassembleWindow(soBytes, centerOffset, 18, 18);
        if (lines.isEmpty()) {
            Toast.makeText(getContext(), "Offset out of bounds", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] rows = new String[lines.size()];
        for (int i = 0; i < lines.size(); i++) rows[i] = lines.get(i).displayLine(centerOffset & ~3L);

        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64 Disasm (" + titleHint + ") — Tap Line To Pick Offset")
                .setItems(rows, (d, which) -> {
                    ElfArm64Patcher.DisasmLine picked = lines.get(which);
                    etNativeOffset.setText(String.format(Locale.US, "0x%X", picked.fileOffset));
                    appendConsole("[Disasm] Picked " + picked.displayLine(-1));
                })
                .setNeutralButton("Scroll Up (-0x40)", (d, w) -> showDisasmDialogForBytes(soBytes, Math.max(0, centerOffset - 0x40), titleHint))
                .setPositiveButton("Scroll Down (+0x40)", (d, w) -> showDisasmDialogForBytes(soBytes, Math.min(soBytes.length - 4L, centerOffset + 0x40), titleHint))
                .setNegativeButton("Close", null)
                .show();
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }
}
