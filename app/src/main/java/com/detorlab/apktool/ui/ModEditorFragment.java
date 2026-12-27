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
import com.detorlab.apktool.engine.DexBrowserEngine;
import com.detorlab.apktool.engine.FloatingToolService;
import com.detorlab.apktool.engine.Il2cppDumpParser;
import com.detorlab.apktool.engine.UnityMetadataParser;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.widget.ScrollView;
import com.detorlab.apktool.engine.CustomHookStore;
import com.detorlab.apktool.engine.ElfArm64Patcher;
import com.detorlab.apktool.engine.NativeAutoHookEngine;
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
    private EditText etNativeOffset, etNativeCustomHex, etModMenuTitle;
    private MaterialButton btnPickNativeSymbol, btnPickNativeLib, btnPickArm64Preset, btnBuildNativeApk, btnSelectIapHooksDialog, btnPickAutoNativeHooks1Click;
    private CheckBox cbAutoNative1Click, cbInjectMemScanner1Click, cbQuickClone1Click, cbNativeInclude1Click, cbInjectMemScanner, cbNativeQuickClone;
    private CheckBox cbEditorDebuggable, cbEditorAllowBackup, cbEditorFlagSecure, cbEditorInclude1Click;
    private final Map<String, String> manualDexMethodMods = new LinkedHashMap<>();
    private final Map<String, String> manualDexMethodValues = new LinkedHashMap<>();
    private final Set<String> excludedAdSdkPrefixes = new HashSet<>();
    private final Set<String> customBlockedAdHosts = new HashSet<>();
    private List<Il2cppDumpParser.DumpMethod> loadedDumpMethods = new ArrayList<>();
    private NativeAutoHookEngine.AutoScanReport lastAutoNativeReport;
    private File lastAutoNativeFile;
    private boolean userCustomizedNativeHooks = false;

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

    private final ActivityResultLauncher<String[]> hookPackImportPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                executor.execute(() -> {
                    try {
                        File copied = FileHelper.copyUriToCache(requireContext(), uri, "hookpack.json");
                        String json = new String(readFileAllBytes(copied), StandardCharsets.UTF_8);
                        int count = CustomHookStore.importPackJson(requireContext(), json);
                        runOnUi(() -> {
                            appendConsole("[HookPack] Imported " + count + " custom hook(s)!");
                            Toast.makeText(getContext(), "Imported " + count + " hook(s)!", Toast.LENGTH_LONG).show();
                            lastAutoNativeReport = null;
                        });
                    } catch (Exception e) {
                        runOnUi(() -> Toast.makeText(getContext(), "Import failed: " + e.getMessage(), Toast.LENGTH_LONG).show());
                    }
                });
            });

    private final ActivityResultLauncher<String[]> dumpCsPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                try {
                    java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
                    try (java.io.InputStream is = requireContext().getContentResolver().openInputStream(uri)) {
                        if (is == null) throw new java.io.IOException("Cannot open dump.cs");
                        byte[] buf = new byte[65536];
                        int len;
                        while ((len = is.read(buf)) > 0) bos.write(buf, 0, len);
                    }
                    final String text = new String(bos.toByteArray(), StandardCharsets.UTF_8);
                    executor.execute(() -> {
                        List<Il2cppDumpParser.DumpMethod> parsed = Il2cppDumpParser.parse(text);
                        runOnUi(() -> {
                            loadedDumpMethods = parsed;
                            appendConsole("[dump.cs] Parsed " + parsed.size() + " Unity IL2CPP method offset(s)!");
                            if (parsed.isEmpty()) {
                                Toast.makeText(getContext(), "No RVA/Offset lines found in file", Toast.LENGTH_LONG).show();
                            } else {
                                openDumpCsSearchDialog();
                            }
                        });
                    });
                } catch (Exception e) {
                    Toast.makeText(getContext(), "dump.cs read error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            });

    private final ActivityResultLauncher<String[]> replaceAssetPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null || pendingReplaceAssetPath == null) return;
                final String targetPath = pendingReplaceAssetPath;
                try {
                    java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
                    try (java.io.InputStream is = requireContext().getContentResolver().openInputStream(uri)) {
                        if (is == null) throw new java.io.IOException("Cannot open selected file");
                        byte[] buf = new byte[32768];
                        int len;
                        while ((len = is.read(buf)) > 0) bos.write(buf, 0, len);
                    }
                    byte[] bytes = bos.toByteArray();
                    customAssetQueue.put(targetPath, bytes);
                    refreshNativeQueueUi();
                    appendConsole("[Asset] Queued replacement for " + targetPath + " (" + FileHelper.formatSize(bytes.length) + ")");
                    Toast.makeText(getContext(), "Queued asset: " + targetPath, Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    appendConsole("[Asset ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Picker blocked — use 'Load Local Path' button!", Toast.LENGTH_LONG).show();
                }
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
        etModMenuTitle = v.findViewById(R.id.etModMenuTitle);
        btnPickNativeSymbol = v.findViewById(R.id.btnPickNativeSymbol);
        btnPickNativeLib = v.findViewById(R.id.btnPickNativeLib);
        btnPickArm64Preset = v.findViewById(R.id.btnPickArm64Preset);
        btnBuildNativeApk = v.findViewById(R.id.btnBuildNativeApk);
        btnSelectIapHooksDialog = v.findViewById(R.id.btnSelectIapHooksDialog);
        cbAutoNative1Click = v.findViewById(R.id.cbAutoNative1Click);
        cbEditorDebuggable = v.findViewById(R.id.cbEditorDebuggable);
        cbEditorAllowBackup = v.findViewById(R.id.cbEditorAllowBackup);
        cbEditorFlagSecure = v.findViewById(R.id.cbEditorFlagSecure);
        cbEditorInclude1Click = v.findViewById(R.id.cbEditorInclude1Click);
        btnPickAutoNativeHooks1Click = v.findViewById(R.id.btnPickAutoNativeHooks1Click);
        cbQuickClone1Click = v.findViewById(R.id.cbQuickClone1Click);
        cbNativeInclude1Click = v.findViewById(R.id.cbNativeInclude1Click);
        cbInjectMemScanner1Click = v.findViewById(R.id.cbInjectMemScanner1Click);
        cbInjectMemScanner = v.findViewById(R.id.cbInjectMemScanner);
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
        v.findViewById(R.id.btnManualDexBrowser).setOnClickListener(view -> openManualDexBrowserDialog());
        v.findViewById(R.id.btnManualAdConfig).setOnClickListener(view -> openManualAdConfigDialog());
        v.findViewById(R.id.btnArm64AsmBuilder).setOnClickListener(view -> openArm64AsmBuilderDialog());
        v.findViewById(R.id.btnImportDumpCs).setOnClickListener(view -> openImportDumpCsPrompt());
        v.findViewById(R.id.btnCategoryOffsetDumper).setOnClickListener(view -> runCategorizedOffsetDumper());
        v.findViewById(R.id.btnUnityMetadataRead).setOnClickListener(view -> runUnityMetadataParser());
        v.findViewById(R.id.btnAobPatternScan).setOnClickListener(view -> openAobPatternPrompt());
        v.findViewById(R.id.btnLaunchFloatGame).setOnClickListener(view -> launchGameWithFloatingOverlay());
        v.findViewById(R.id.btnSafePatchOffsetsOnly).setOnClickListener(view -> openSafePatchOffsetsOnlyFlow());
        v.findViewById(R.id.btnExportPatchedSo).setOnClickListener(view -> exportPatchedStandaloneSo());
        v.findViewById(R.id.btnBuildModMenuApk).setOnClickListener(view -> buildFloatingModMenuApkFlow());
        v.findViewById(R.id.btnManageNativeQueue).setOnClickListener(view -> openManageQueueDialog());
        tvNativeQueueSummary.setOnClickListener(view -> openManageQueueDialog());
        v.findViewById(R.id.btnPresetClone1).setOnClickListener(view -> applyQuickClonePreset(1));
        v.findViewById(R.id.btnPresetClone2).setOnClickListener(view -> applyQuickClonePreset(2));
        v.findViewById(R.id.btnPresetClone3).setOnClickListener(view -> applyQuickClonePreset(3));
        v.findViewById(R.id.btnDisasmOffset).setOnClickListener(view -> openDisasmCurrentOffset());
        btnPickAutoNativeHooks1Click.setOnClickListener(view -> runUniversalAutoNativeDiscovery(true));
        v.findViewById(R.id.btnAutoDiscoverNative).setOnClickListener(view -> runUniversalAutoNativeDiscovery(true));
        v.findViewById(R.id.btnSaveCustomHook).setOnClickListener(view -> saveCurrentManualHookToStore());
        v.findViewById(R.id.btnManageHookPacks).setOnClickListener(view -> openCustomHookManagerDialog());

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
        // Safe One-Shot IAP currency getters (e.g. getIAPCoins / getIAPGems) grant ONCE -> ZERO popup loop!
        for (SmartModScanner.ModCandidate ic : res.iapCandidates) {
            if (SmartModScanner.CAT_IAP_ONESHOT.equals(ic.category)) {
                ic.selected = modCoins;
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
            btnSelectIapHooksDialog.setText("One-Shot IAP / Coin Hooks (" + iapSelected + "/" + res.iapCandidates.size() + ")");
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
        List<HookPickerDialog.HookItem> items = new ArrayList<>();
        for (SmartModScanner.ModCandidate c : lastModScan.dexCandidates) {
            String tag = SmartModScanner.CAT_COINS.equals(c.category) || SmartModScanner.CAT_FREE_SHOP.equals(c.category)
                    ? "COINS" : (SmartModScanner.CAT_PRO.equals(c.category) ? "PRO"
                    : (SmartModScanner.CAT_AMMO_FUEL.equals(c.category) ? "FUEL" : "GOD"));
            items.add(new HookPickerDialog.HookItem(tag, c.category, c.shortLabel, c.modAction, c.selected, c));
        }
        HookPickerDialog.show(
                requireContext(),
                "Manual DEX Hooks",
                "Billing traps already filtered • Tap cards to toggle",
                items,
                "God Only",
                (dlg, all, refresh) -> {
                    for (HookPickerDialog.HookItem hi : all) {
                        SmartModScanner.ModCandidate c = (SmartModScanner.ModCandidate) hi.payload;
                        hi.selected = SmartModScanner.CAT_GOD_PLAYER.equals(c.category)
                                || SmartModScanner.CAT_GOD_GUARDED.equals(c.category);
                    }
                    refresh.run();
                },
                "Clear All",
                (dlg, all, refresh) -> {
                    for (HookPickerDialog.HookItem hi : all) hi.selected = false;
                    refresh.run();
                },
                (dlg, all, refresh) -> {
                    userCustomizedManualHooks = true;
                    for (HookPickerDialog.HookItem hi : all) {
                        ((SmartModScanner.ModCandidate) hi.payload).selected = hi.selected;
                    }
                    renderModScanResult(lastModScan);
                }
        );
    }

    private void buildOneClickModApk() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya installed game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        final boolean autoNative1Click = cbAutoNative1Click != null && cbAutoNative1Click.isChecked();
        final boolean injectMem1Click = cbInjectMemScanner1Click != null && cbInjectMemScanner1Click.isChecked();
        final boolean quickClone1Click = cbQuickClone1Click != null && cbQuickClone1Click.isChecked();
        if (!modNoAds && !modCoins && !modGod && !modPro && !modAmmoFuel && !modBypass && !userCustomizedManualHooks && !autoNative1Click && !injectMem1Click && nativePatchQueue.isEmpty() && customAssetQueue.isEmpty() && manualDexMethodMods.isEmpty() && SharedApkState.getPendingEditCount() == 0) {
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
        tvModConsole.setText("[DetorModder v7.2 Ultra] Starting 1-Click Smart Pipeline...");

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
                opts.bypassAntiDebug = modBypass;
                opts.bypassSslPinning = modBypass;
                opts.disableForceUpdate = modBypass;
                opts.zeroAssetPrices = modCoins;
                opts.boostAssetRewards = modCoins;
                opts.boostPlayerAssetHealth = modGod;
                opts.injectMemScanner = injectMem1Click;
                opts.buildFloatingModMenu = injectMem1Click;
                String mmTitle1 = (etModMenuTitle != null) ? etModMenuTitle.getText().toString().trim() : "";
                if (!mmTitle1.isEmpty()) opts.modMenuTitle = mmTitle1;
                opts.excludedAdSdkPrefixes.addAll(excludedAdSdkPrefixes);
                opts.customBlockedAdHosts.addAll(customBlockedAdHosts);
                opts.customMethodMods.putAll(manualDexMethodMods);
                opts.customMethodReturnValues.putAll(manualDexMethodValues);
                opts.customAssetOverrides.putAll(SharedApkState.getPendingFileOverrides());
                opts.deletedEntryPaths.addAll(SharedApkState.getPendingFileDeletes());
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
                if (autoNative1Click) {
                    if (lastAutoNativeReport == null || !target.equals(lastAutoNativeFile)) {
                        runOnUi(() -> appendConsole("[AutoNative] Scanning ARM64 .so for Important & Custom hooks..."));
                        lastAutoNativeReport = NativeAutoHookEngine.autoDiscoverHooks(
                                requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                                SharedApkState.getCurrentPackageName(), lastNativeScan);
                        lastAutoNativeFile = target;
                        runOnUi(this::updateAutoNativeSummaryUi);
                    }
                    if (lastAutoNativeReport != null) {
                        int autoAdded = 0;
                        for (NativeAutoHookEngine.AutoNativeHook ah : lastAutoNativeReport.hooks) {
                            if (ah.selected) {
                                opts.nativePatches.add(ah.toPatchRule());
                                autoAdded++;
                            }
                        }
                        final int finalAutoAdded = autoAdded;
                        runOnUi(() -> appendConsole("[AutoNative] Auto-injected " + finalAutoAdded
                                + " native ARM64 hook(s) (Profile:" + lastAutoNativeReport.verifiedProfileHits
                                + ", XREF:" + lastAutoNativeReport.xrefAutoHits
                                + ", Sym:" + lastAutoNativeReport.symbolAutoHits
                                + ", Custom:" + lastAutoNativeReport.customCount + ")"));
                    }
                }
                List<ElfArm64Patcher.NativePatchRule> combinedNative = new ArrayList<>(nativePatchQueue);
                combinedNative.addAll(SharedApkState.getNativePatchQueue());
                if (!combinedNative.isEmpty()) {
                    for (ElfArm64Patcher.NativePatchRule manualRule : combinedNative) {
                        boolean dup = false;
                        for (ElfArm64Patcher.NativePatchRule existing : opts.nativePatches) {
                            if (existing.libPath.equals(manualRule.libPath) && existing.fileOffset == manualRule.fileOffset) {
                                dup = true;
                                break;
                            }
                        }
                        if (!dup) opts.nativePatches.add(manualRule);
                    }
                }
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
        opts.forceDebuggable = cbEditorDebuggable != null && cbEditorDebuggable.isChecked();
        opts.forceAllowBackup = cbEditorAllowBackup != null && cbEditorAllowBackup.isChecked();
        opts.bypassFlagSecure = cbEditorFlagSecure != null && cbEditorFlagSecure.isChecked();
        opts.customAssetOverrides.putAll(SharedApkState.getPendingFileOverrides());
        opts.deletedEntryPaths.addAll(SharedApkState.getPendingFileDeletes());
        if (cbEditorInclude1Click != null && cbEditorInclude1Click.isChecked()) {
            opts.stubAdSdks = modNoAds;
            opts.neutralizeAdUrls = modNoAds;
            opts.disableManifestAds = modNoAds;
            opts.removeTelegramPopups = modNoAds;
            opts.bypassRootCheck = modBypass;
            opts.bypassAntiDebug = modBypass;
            opts.bypassSslPinning = modBypass;
            opts.disableForceUpdate = modBypass;
            opts.zeroAssetPrices = modCoins;
            opts.boostAssetRewards = modCoins;
            opts.boostPlayerAssetHealth = modGod;
            opts.customCoinValue = parsePositiveInt(etCustomCoinsVal.getText().toString(), 9999999);
            opts.customHealthValue = parsePositiveInt(etCustomHpVal.getText().toString(), 999999);
            opts.excludedAdSdkPrefixes.addAll(excludedAdSdkPrefixes);
            opts.customBlockedAdHosts.addAll(customBlockedAdHosts);
            opts.customMethodMods.putAll(manualDexMethodMods);
            opts.customMethodReturnValues.putAll(manualDexMethodValues);
            opts.nativePatches.addAll(nativePatchQueue);
            opts.customAssetOverrides.putAll(customAssetQueue);
            if (lastModScan != null) {
                for (SmartModScanner.ModCandidate c : lastModScan.dexCandidates) {
                    if (c.selected) opts.customMethodMods.put(c.methodKey, c.modAction);
                }
                for (SmartModScanner.ModCandidate ic : lastModScan.iapCandidates) {
                    if (ic.selected) opts.customMethodMods.put(ic.methodKey, ic.modAction);
                }
            }
        }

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
        sb.append("Native Patches: ").append(nativePatchQueue.size())
                .append(" | Assets: ").append(customAssetQueue.size() + SharedApkState.getPendingFileOverrides().size())
                .append(" | Deletes: ").append(SharedApkState.getPendingFileDeletes().size())
                .append(" (Tap to Manage)");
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

        EditText etLocalFile = new EditText(requireContext());
        etLocalFile.setHint("Optional direct file: /sdcard/Download/DetorCars/badcar_model.json");
        etLocalFile.setSingleLine(true);
        box.setOrientation(LinearLayout.VERTICAL);
        box.addView(etLocalFile, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(requireContext())
                .setTitle("Replace Any APK Asset / Vehicle Sprite")
                .setView(box)
                .setPositiveButton("Pick File", (d, w) -> {
                    String path = etPath.getText().toString().trim();
                    if (path.isEmpty()) {
                        Toast.makeText(getContext(), "Exact asset path daalein", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    pendingReplaceAssetPath = path;
                    replaceAssetPicker.launch(new String[]{"*/*"});
                })
                .setNeutralButton("Load Local Path", (d, w) -> {
                    String path = etPath.getText().toString().trim();
                    String localPath = etLocalFile.getText().toString().trim();
                    if (path.isEmpty() || localPath.isEmpty()) {
                        Toast.makeText(getContext(), "Dono paths bharein", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    try {
                        byte[] bytes = readFileAllBytes(new File(localPath));
                        customAssetQueue.put(path, bytes);
                        refreshNativeQueueUi();
                        appendConsole("[Asset] Loaded local file -> " + path + " (" + FileHelper.formatSize(bytes.length) + ")");
                        Toast.makeText(getContext(), "Loaded: " + path, Toast.LENGTH_SHORT).show();
                    } catch (Exception e) {
                        Toast.makeText(getContext(), "Local read error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                    }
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
        boolean wantMem = (cbInjectMemScanner != null && cbInjectMemScanner.isChecked());
        if (nativePatchQueue.isEmpty() && customAssetQueue.isEmpty() && SharedApkState.getPendingEditCount() == 0 && !wantMem) {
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
        tvModConsole.setText("[Unified v7.2 Ultra] Building Universal APK -> Native:" + nativePatchQueue.size()
                + " | Assets:" + customAssetQueue.size()
                + " | Merge1Click:" + mergeOneClick + " | Clone:" + quickClone);

        executor.execute(() -> {
            try {
                DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
                opts.mergeUniversalApk = true;
                opts.killSignature = true;
                opts.alignAndSign = true;
                opts.nativePatches.addAll(nativePatchQueue);
                boolean modMenuOn = (cbInjectMemScanner != null && cbInjectMemScanner.isChecked())
                        || (cbInjectMemScanner1Click != null && cbInjectMemScanner1Click.isChecked());
                opts.injectMemScanner = modMenuOn;
                opts.buildFloatingModMenu = modMenuOn;
                String mmTitleN = (etModMenuTitle != null) ? etModMenuTitle.getText().toString().trim() : "";
                if (!mmTitleN.isEmpty()) opts.modMenuTitle = mmTitleN;
                opts.customAssetOverrides.putAll(customAssetQueue);

                opts.excludedAdSdkPrefixes.addAll(excludedAdSdkPrefixes);
                opts.customBlockedAdHosts.addAll(customBlockedAdHosts);
                opts.customMethodMods.putAll(manualDexMethodMods);
                opts.customMethodReturnValues.putAll(manualDexMethodValues);
                opts.customAssetOverrides.putAll(SharedApkState.getPendingFileOverrides());
                opts.deletedEntryPaths.addAll(SharedApkState.getPendingFileDeletes());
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
        List<HookPickerDialog.HookItem> items = new ArrayList<>();
        for (SmartModScanner.ModCandidate c : lastModScan.iapCandidates) {
            boolean isOneShot = DexAdPatcher.MOD_ONESHOT_CURRENCY.equals(c.modAction);
            boolean isFreeShop = DexAdPatcher.MOD_FREE_SHOP_PURCHASE.equals(c.modAction);
            String tag = isFreeShop ? "FREE-SHOP" : (isOneShot ? "1-SHOT" : "IAP");
            String detail = isFreeShop
                    ? "Shop Coin/Gem packs buy for FREE (Zero Billing)"
                    : (isOneShot ? "Grants once & stops (No Popup Loop)" : c.modAction);
            items.add(new HookPickerDialog.HookItem(tag, c.category, c.shortLabel, detail, c.selected, c));
        }
        HookPickerDialog.show(
                requireContext(),
                "One-Shot IAP & Coin Hooks",
                "1-SHOT hooks grant coins/gems ONCE — zero popup loop!",
                items,
                "Clear IAP",
                (dlg, all, refresh) -> {
                    for (HookPickerDialog.HookItem hi : all) hi.selected = false;
                    refresh.run();
                },
                null,
                null,
                (dlg, all, refresh) -> {
                    userCustomizedManualHooks = true;
                    for (HookPickerDialog.HookItem hi : all) {
                        ((SmartModScanner.ModCandidate) hi.payload).selected = hi.selected;
                    }
                    renderModScanResult(lastModScan);
                }
        );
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


    // =========================================================================
    // v4.3 UNIVERSAL AUTO-NATIVE HOOK ENGINE, EXTRA PICKER & CUSTOM HOOK PACKS
    // =========================================================================
    private void runUniversalAutoNativeDiscovery(boolean openPickerAfter) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya installed game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        progressModScan.setVisibility(View.VISIBLE);
        appendConsole("[AutoNative v7.2 Ultra] Auto-discovering Important, Extra & Custom ARM64 hooks...");
        executor.execute(() -> {
            try {
                if (lastNativeScan == null || !target.equals(lastAutoNativeFile)) {
                    lastNativeScan = ElfArm64Patcher.scanNativeAndAssets(
                            requireContext(), target, SharedApkState.getCurrentSplitFiles());
                    if (!lastNativeScan.arm64Libs.isEmpty() && selectedNativeLibPath == null) {
                        selectedNativeLibPath = lastNativeScan.arm64Libs.get(0);
                        for (String lib : lastNativeScan.arm64Libs) {
                            String l = lib.toLowerCase(Locale.US);
                            if (l.endsWith("libgame.so") || l.endsWith("libil2cpp.so") || l.endsWith("libcocos2dcpp.so")) {
                                selectedNativeLibPath = lib;
                                break;
                            }
                        }
                    }
                }
                lastAutoNativeReport = NativeAutoHookEngine.autoDiscoverHooks(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentPackageName(), lastNativeScan);
                lastAutoNativeFile = target;
                userCustomizedNativeHooks = false;

                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    if (lastNativeScan != null) {
                        btnPickNativeSymbol.setText("Pick Symbol (" + lastNativeScan.symbols.size() + ")");
                        if (selectedNativeLibPath != null) {
                            String leaf = selectedNativeLibPath.substring(selectedNativeLibPath.lastIndexOf('/') + 1);
                            btnPickNativeLib.setText("Lib: " + leaf);
                        }
                    }
                    syncSelectedAutoHooksToQueue();
                    updateAutoNativeSummaryUi();
                    appendConsole("[AutoNative] Found " + lastAutoNativeReport.hooks.size()
                            + " hook(s) -> Important:" + lastAutoNativeReport.importantCount
                            + " | Extra:" + lastAutoNativeReport.extraCount
                            + " | Custom:" + lastAutoNativeReport.customCount);
                    if (openPickerAfter) {
                        openAutoNativeHookPickerDialog();
                    }
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    appendConsole("[AutoNative ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Auto-scan error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void updateAutoNativeSummaryUi() {
        if (btnPickAutoNativeHooks1Click == null || lastAutoNativeReport == null) return;
        int sel = 0;
        for (NativeAutoHookEngine.AutoNativeHook h : lastAutoNativeReport.hooks) {
            if (h.selected) sel++;
        }
        btnPickAutoNativeHooks1Click.setText("Native / Extra / Custom Hooks (" + sel + "/" + lastAutoNativeReport.hooks.size() + " Active)");
    }

    private void syncSelectedAutoHooksToQueue() {
        if (lastAutoNativeReport == null) return;
        List<ElfArm64Patcher.NativePatchRule> merged = new ArrayList<>();
        for (NativeAutoHookEngine.AutoNativeHook h : lastAutoNativeReport.hooks) {
            if (h.selected) merged.add(h.toPatchRule());
        }
        for (ElfArm64Patcher.NativePatchRule existing : nativePatchQueue) {
            boolean managed = false;
            for (NativeAutoHookEngine.AutoNativeHook h : lastAutoNativeReport.hooks) {
                if (h.libPath.equals(existing.libPath) && h.fileOffset == existing.fileOffset) {
                    managed = true;
                    break;
                }
            }
            if (!managed) merged.add(existing);
        }
        nativePatchQueue.clear();
        nativePatchQueue.addAll(merged);
        refreshNativeQueueUi();
    }

    private void openAutoNativeHookPickerDialog() {
        if (lastAutoNativeReport == null || lastAutoNativeReport.hooks.isEmpty()) {
            new AlertDialog.Builder(requireContext())
                    .setTitle("No Auto Native Hooks Found")
                    .setMessage("Is APK mein koi matching ARM64 hook auto-detect nahi hua. Aap apna khud ka Custom Hook add kar sakte hain ya JSON Hook Pack import kar sakte hain.")
                    .setPositiveButton("+ Add Custom Hook", (d, w) -> openAddCustomHookDialog())
                    .setNeutralButton("My Hooks / Pack", (d, w) -> openCustomHookManagerDialog())
                    .setNegativeButton("Close", null)
                    .show();
            return;
        }
        List<HookPickerDialog.HookItem> items = new ArrayList<>();
        for (NativeAutoHookEngine.AutoNativeHook h : lastAutoNativeReport.hooks) {
            String tag = NativeAutoHookEngine.CAT_IMPORTANT.equals(h.category) ? "AUTO"
                    : (NativeAutoHookEngine.CAT_CUSTOM.equals(h.category) ? "CUSTOM" : "EXTRA");
            String shortLib = h.libPath.contains("/") ? h.libPath.substring(h.libPath.lastIndexOf('/') + 1) : h.libPath;
            String header = String.format(Locale.US, "%s @ 0x%X", shortLib, h.fileOffset);
            items.add(new HookPickerDialog.HookItem(tag, header, h.title, h.detail, h.selected, h));
        }
        HookPickerDialog.show(
                requireContext(),
                "Native ARM64 Hooks",
                "Auto: " + lastAutoNativeReport.importantCount
                        + " • Extra: " + lastAutoNativeReport.extraCount
                        + " • Custom: " + lastAutoNativeReport.customCount,
                items,
                "+ Add Custom",
                (dlg, all, refresh) -> {
                    dlg.dismiss();
                    openAddCustomHookDialog();
                },
                "Toggle All",
                (dlg, all, refresh) -> {
                    boolean anyUnchecked = false;
                    for (HookPickerDialog.HookItem hi : all) {
                        if (!hi.selected) { anyUnchecked = true; break; }
                    }
                    for (HookPickerDialog.HookItem hi : all) hi.selected = anyUnchecked;
                    refresh.run();
                },
                (dlg, all, refresh) -> {
                    userCustomizedNativeHooks = true;
                    for (HookPickerDialog.HookItem hi : all) {
                        ((NativeAutoHookEngine.AutoNativeHook) hi.payload).selected = hi.selected;
                    }
                    syncSelectedAutoHooksToQueue();
                    updateAutoNativeSummaryUi();
                    appendConsole("[AutoNative] Queue updated -> " + nativePatchQueue.size() + " native patch(es) active.");
                }
        );
    }

    private void saveCurrentManualHookToStore() {
        if (selectedNativeLibPath == null || selectedNativeLibPath.isEmpty()) {
            Toast.makeText(getContext(), "Pehle .so library select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        String offText = etNativeOffset.getText().toString().trim();
        String hexText = etNativeCustomHex.getText().toString().trim();
        if (offText.isEmpty() || ElfArm64Patcher.parseHexBytes(hexText) == null) {
            Toast.makeText(getContext(), "Valid Offset aur Hex Bytes daalein pehle", Toast.LENGTH_SHORT).show();
            return;
        }
        String leaf = selectedNativeLibPath.contains("/")
                ? selectedNativeLibPath.substring(selectedNativeLibPath.lastIndexOf('/') + 1)
                : selectedNativeLibPath;
        openAddCustomHookDialogPrefilled(leaf, offText, hexText);
    }

    private void openAddCustomHookDialog() {
        String leaf = (selectedNativeLibPath != null && selectedNativeLibPath.contains("/"))
                ? selectedNativeLibPath.substring(selectedNativeLibPath.lastIndexOf('/') + 1)
                : "libgame.so";
        openAddCustomHookDialogPrefilled(leaf, "", "1F 20 03 D5");
    }

    private void openAddCustomHookDialogPrefilled(String defLib, String defOff, String defHex) {
        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 20, 48, 8);

        EditText etName = new EditText(requireContext());
        etName.setHint("Hook Name (e.g. Unlimited Nitro / Free Upgrade)");
        etName.setSingleLine(true);

        EditText etPkg = new EditText(requireContext());
        etPkg.setHint("Package Name (or * for ALL games)");
        String curPkg = SharedApkState.getCurrentPackageName();
        etPkg.setText(curPkg != null && !curPkg.isEmpty() ? curPkg : "*");
        etPkg.setSingleLine(true);

        EditText etLib = new EditText(requireContext());
        etLib.setHint("Library (e.g. libgame.so or libil2cpp.so)");
        etLib.setText(defLib);
        etLib.setSingleLine(true);

        EditText etOff = new EditText(requireContext());
        etOff.setHint("Hex Offset (0x4D1A84) OR Symbol Name");
        etOff.setText(defOff);
        etOff.setSingleLine(true);

        EditText etHex = new EditText(requireContext());
        etHex.setHint("ARM64 Hex (e.g. 1F 20 03 D5 = NOP, C0 03 5F D6 = RET)");
        etHex.setText(defHex);
        etHex.setSingleLine(true);

        box.addView(etName);
        box.addView(etPkg);
        box.addView(etLib);
        box.addView(etOff);
        box.addView(etHex);

        new AlertDialog.Builder(requireContext())
                .setTitle("Save Permanent Custom ARM64 Hook")
                .setView(box)
                .setPositiveButton("Save Hook", (d, w) -> {
                    String name = etName.getText().toString().trim();
                    if (name.isEmpty()) name = "Custom Hook";
                    String pkg = etPkg.getText().toString().trim();
                    String lib = etLib.getText().toString().trim();
                    String off = etOff.getText().toString().trim();
                    String hex = etHex.getText().toString().trim();
                    if (off.isEmpty() || ElfArm64Patcher.parseHexBytes(hex) == null) {
                        Toast.makeText(getContext(), "Valid Offset/Symbol aur ARM64 Hex bytes zaroori hain", Toast.LENGTH_LONG).show();
                        return;
                    }
                    CustomHookStore.SavedCustomHook h = new CustomHookStore.SavedCustomHook(
                            "cust_" + System.currentTimeMillis(), name, pkg, lib, off, hex, true);
                    CustomHookStore.addOrUpdateHook(requireContext(), h);
                    appendConsole("[CustomHook] Saved permanently: " + h.displayLine());
                    Toast.makeText(getContext(), "Custom Hook Saved!", Toast.LENGTH_SHORT).show();
                    lastAutoNativeReport = null;
                    if (SharedApkState.getCurrentApkFile() != null) {
                        runUniversalAutoNativeDiscovery(false);
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openCustomHookManagerDialog() {
        List<CustomHookStore.SavedCustomHook> saved = CustomHookStore.loadAll(requireContext());
        String[] rows = new String[saved.size() + 3];
        rows[0] = "+ Add New Custom ARM64 Hook";
        rows[1] = "Export My Hook Pack (.json -> Downloads)";
        rows[2] = "Import Hook Pack (.json)";
        for (int i = 0; i < saved.size(); i++) {
            rows[i + 3] = "Delete -> " + saved.get(i).displayLine();
        }

        new AlertDialog.Builder(requireContext())
                .setTitle("My Custom Hooks & JSON Packs (" + saved.size() + " saved)")
                .setItems(rows, (d, which) -> {
                    if (which == 0) {
                        openAddCustomHookDialog();
                    } else if (which == 1) {
                        exportHookPackToDownloads();
                    } else if (which == 2) {
                        hookPackImportPicker.launch(new String[]{"application/json", "text/*", "*/*"});
                    } else {
                        CustomHookStore.SavedCustomHook targetHook = saved.get(which - 3);
                        CustomHookStore.deleteById(requireContext(), targetHook.id);
                        lastAutoNativeReport = null;
                        Toast.makeText(getContext(), "Deleted: " + targetHook.name, Toast.LENGTH_SHORT).show();
                        appendConsole("[CustomHook] Deleted: " + targetHook.name);
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void exportHookPackToDownloads() {
        executor.execute(() -> {
            try {
                String json = CustomHookStore.exportPackJson(requireContext());
                String saved = FileHelper.saveTextToDownloads(requireContext(), json, "DetorLab_HookPack.json", "HookPacks");
                runOnUi(() -> {
                    appendConsole("[HookPack] Exported -> " + saved);
                    Toast.makeText(getContext(), "Exported: " + saved, Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                runOnUi(() -> Toast.makeText(getContext(), "Export error: " + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        });
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    // ==================== v5.0 PRO: 1-TAP CLONE PRESETS ====================
    private void applyQuickClonePreset(int cloneNum) {
        String basePkg = SharedApkState.getCurrentPackageName();
        if (basePkg == null || basePkg.trim().isEmpty()) {
            basePkg = "com.app.target";
        }
        String cleanBase = basePkg.replaceAll("\\.detor\\d+$", "").replaceAll("\\.detormod$", "");
        etNewPackageName.setText(cleanBase + ".detor" + cloneNum);
        String curName = etNewAppName.getText().toString().trim();
        if (curName.isEmpty()) {
            String apkLabel = SharedApkState.getCurrentApkName() != null
                    ? SharedApkState.getCurrentApkName().replace(".apk", "").replace(".apks", "").replace("_", " ")
                    : "App";
            if (apkLabel.length() > 18) apkLabel = apkLabel.substring(0, 18).trim();
            etNewAppName.setText(apkLabel + " C" + cloneNum);
        }
        Toast.makeText(getContext(), "Clone " + cloneNum + " preset applied! (Authorities & permissions auto-renamed)", Toast.LENGTH_SHORT).show();
    }

    // ==================== v5.0 PRO: MANUAL AD SDK & CUSTOM HOST PICKER ====================
    private void openManualAdConfigDialog() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        appendConsole("[AdConfig] Scanning present Ad SDKs in APK...");
        executor.execute(() -> {
            Set<String> present = DexBrowserEngine.detectPresentAdSdkLabels(
                    requireContext(), target, SharedApkState.getCurrentSplitFiles());
            runOnUi(() -> showManualAdConfigSheet(present));
        });
    }

    private void showManualAdConfigSheet(Set<String> presentLabels) {
        String[] labels = new String[DexAdPatcher.AD_SDK_GROUPS.length];
        boolean[] checked = new boolean[DexAdPatcher.AD_SDK_GROUPS.length];
        for (int i = 0; i < DexAdPatcher.AD_SDK_GROUPS.length; i++) {
            String name = DexAdPatcher.AD_SDK_GROUPS[i][0];
            String firstPrefix = DexAdPatcher.AD_SDK_GROUPS[i][1].split(",")[0].trim();
            labels[i] = (presentLabels.contains(name) ? "[FOUND] " : "") + name;
            checked[i] = !excludedAdSdkPrefixes.contains(firstPrefix);
        }

        new AlertDialog.Builder(requireContext())
                .setTitle("Manual Ad SDK Blocker (Checked = Block)")
                .setMultiChoiceItems(labels, checked, (d, which, isChecked) -> checked[which] = isChecked)
                .setPositiveButton("Apply SDKs", (d, w) -> {
                    excludedAdSdkPrefixes.clear();
                    int blockedCount = 0;
                    for (int i = 0; i < DexAdPatcher.AD_SDK_GROUPS.length; i++) {
                        if (checked[i]) {
                            blockedCount++;
                        } else {
                            for (String p : DexAdPatcher.AD_SDK_GROUPS[i][1].split(",")) {
                                excludedAdSdkPrefixes.add(p.trim());
                            }
                        }
                    }
                    appendConsole("[AdConfig] Blocking " + blockedCount + "/" + DexAdPatcher.AD_SDK_GROUPS.length
                            + " Ad SDK groups | Custom Hosts: " + customBlockedAdHosts.size());
                    Toast.makeText(getContext(), "Ad SDK rules updated!", Toast.LENGTH_SHORT).show();
                })
                .setNeutralButton("Custom Domains (" + customBlockedAdHosts.size() + ")", (d, w) -> openCustomAdHostsDialog())
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openCustomAdHostsDialog() {
        EditText et = new EditText(requireContext());
        et.setHint("e.g. ads.mygame.com, track.sdk.io (comma-separated)");
        StringBuilder existing = new StringBuilder();
        for (String h : customBlockedAdHosts) {
            if (existing.length() > 0) existing.append(", ");
            existing.append(h);
        }
        et.setText(existing.toString());
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(requireContext())
                .setTitle("Custom Blocked Ad / Tracking Domains")
                .setView(box)
                .setPositiveButton("Save Domains", (d, w) -> {
                    customBlockedAdHosts.clear();
                    for (String part : et.getText().toString().split("[,\\n]")) {
                        String clean = part.trim();
                        if (!clean.isEmpty()) customBlockedAdHosts.add(clean);
                    }
                    appendConsole("[AdConfig] Custom blocked domains: " + customBlockedAdHosts.size());
                    Toast.makeText(getContext(), "Saved " + customBlockedAdHosts.size() + " custom domain(s)", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ==================== v5.0 PRO: MANUAL DEX METHOD SEARCH & CUSTOM RETURN EDITOR ====================
    private void openManualDexBrowserDialog() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 20, 48, 8);

        TextView tvInfo = new TextView(requireContext());
        tvInfo.setText("Active manual method overrides: " + manualDexMethodMods.size()
                + "\nSearch any class or method across all DEX files (e.g. coin, gem, vip, isPro, showAd):");
        tvInfo.setTextSize(11.5f);
        box.addView(tvInfo);

        EditText etQuery = new EditText(requireContext());
        etQuery.setHint("Keyword (e.g. getCoins, isPremium, loadAd)");
        etQuery.setSingleLine(true);
        box.addView(etQuery, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(requireContext())
                .setTitle("Manual DEX Method Browser")
                .setView(box)
                .setPositiveButton("Search DEX", (d, w) -> {
                    String q = etQuery.getText().toString().trim();
                    if (q.length() < 2) {
                        Toast.makeText(getContext(), "Kam se kam 2 letters daalein", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    appendConsole("[DexBrowser] Searching all DEX methods for '" + q + "'...");
                    executor.execute(() -> {
                        try {
                            List<DexBrowserEngine.DexMethodEntry> results = DexBrowserEngine.searchMethods(
                                    requireContext(), target, SharedApkState.getCurrentSplitFiles(), q, 300);
                            runOnUi(() -> showDexSearchResultsDialog(q, results));
                        } catch (Exception e) {
                            runOnUi(() -> Toast.makeText(getContext(), "Search error: " + e.getMessage(), Toast.LENGTH_LONG).show());
                        }
                    });
                })
                .setNeutralButton("Active (" + manualDexMethodMods.size() + ")", (d, w) -> showActiveManualDexOverrides())
                .setNegativeButton("Close", null)
                .show();
    }

    private void showDexSearchResultsDialog(String query, List<DexBrowserEngine.DexMethodEntry> results) {
        if (results.isEmpty()) {
            Toast.makeText(getContext(), "No DEX methods matched: " + query, Toast.LENGTH_SHORT).show();
            return;
        }
        String[] rows = new String[results.size()];
        for (int i = 0; i < results.size(); i++) {
            DexBrowserEngine.DexMethodEntry e = results.get(i);
            String curAct = manualDexMethodMods.get(e.methodKey);
            String badge = curAct != null ? ("[" + curAct + "] ") : "";
            rows[i] = badge + e.displayTitle() + "\n" + e.displaySubtitle();
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("DEX Results (" + results.size() + ") — Tap To Hook")
                .setItems(rows, (d, which) -> openChooseMethodOverrideDialog(results.get(which)))
                .setNegativeButton("Close", null)
                .show();
    }

    private void openChooseMethodOverrideDialog(DexBrowserEngine.DexMethodEntry entry) {
        List<String> labels = new ArrayList<>();
        List<String> actions = new ArrayList<>();
        String rt = entry.returnType;

        if ("Z".equals(rt)) {
            labels.add("Return TRUE (1)"); actions.add(DexAdPatcher.MOD_RETURN_TRUE);
            labels.add("Return FALSE (0)"); actions.add(DexAdPatcher.MOD_RETURN_FALSE);
        } else if ("I".equals(rt) || "J".equals(rt) || "F".equals(rt) || "D".equals(rt)) {
            labels.add("Return Custom Number (enter exact value)"); actions.add(DexAdPatcher.MOD_CUSTOM_NUMBER);
            labels.add("One-Shot Currency Grant (grants once, no loop)"); actions.add(DexAdPatcher.MOD_ONESHOT_CURRENCY);
            labels.add("Max Coins Value (" + etCustomCoinsVal.getText().toString().trim() + ")"); actions.add(DexAdPatcher.MOD_MAX_CURRENCY);
        } else if ("V".equals(rt)) {
            labels.add("Disable Method (RETURN_VOID / NOP)"); actions.add(DexAdPatcher.MOD_RETURN_VOID);
            if (entry.paramCount == 1) {
                labels.add("Free Shop Purchase Hook (if String SKU)"); actions.add(DexAdPatcher.MOD_FREE_SHOP_PURCHASE);
            }
        }
        if (manualDexMethodMods.containsKey(entry.methodKey)) {
            labels.add("Remove Override"); actions.add("REMOVE");
        }
        if (labels.isEmpty()) {
            Toast.makeText(getContext(), "Return type " + rt + " cannot be stubbed safely with primitive value", Toast.LENGTH_LONG).show();
            return;
        }

        new AlertDialog.Builder(requireContext())
                .setTitle(entry.displayTitle())
                .setItems(labels.toArray(new String[0]), (d, which) -> {
                    String act = actions.get(which);
                    if ("REMOVE".equals(act)) {
                        manualDexMethodMods.remove(entry.methodKey);
                        manualDexMethodValues.remove(entry.methodKey);
                        appendConsole("[DexManual] Removed: " + entry.displayTitle());
                    } else if (DexAdPatcher.MOD_CUSTOM_NUMBER.equals(act)) {
                        promptCustomMethodNumber(entry);
                    } else {
                        manualDexMethodMods.put(entry.methodKey, act);
                        userCustomizedManualHooks = true;
                        appendConsole("[DexManual+] " + act + " -> " + entry.displayTitle());
                        Toast.makeText(getContext(), "Hooked: " + entry.methodName + " -> " + act, Toast.LENGTH_SHORT).show();
                    }
                })
                .show();
    }

    private void promptCustomMethodNumber(DexBrowserEngine.DexMethodEntry entry) {
        EditText et = new EditText(requireContext());
        et.setHint("Exact number (e.g. 9999999 or 999.5 or 0)");
        et.setText("9999999");
        et.setSingleLine(true);
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(requireContext())
                .setTitle("Custom Return Value (" + DexBrowserEngine.prettyType(entry.returnType) + ")")
                .setView(box)
                .setPositiveButton("Set Return", (d, w) -> {
                    String v = et.getText().toString().trim();
                    if (v.isEmpty()) return;
                    manualDexMethodMods.put(entry.methodKey, DexAdPatcher.MOD_CUSTOM_NUMBER);
                    manualDexMethodValues.put(entry.methodKey, v);
                    userCustomizedManualHooks = true;
                    appendConsole("[DexManual+] Return " + v + " -> " + entry.displayTitle());
                    Toast.makeText(getContext(), "Set " + entry.methodName + "() => " + v, Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showActiveManualDexOverrides() {
        if (manualDexMethodMods.isEmpty()) {
            Toast.makeText(getContext(), "Koi manual DEX override active nahi hai", Toast.LENGTH_SHORT).show();
            return;
        }
        List<String> keys = new ArrayList<>(manualDexMethodMods.keySet());
        String[] rows = new String[keys.size()];
        for (int i = 0; i < keys.size(); i++) {
            String k = keys.get(i);
            String a = manualDexMethodMods.get(k);
            String v = manualDexMethodValues.get(k);
            rows[i] = "[" + a + (v != null ? "=" + v : "") + "] " + k;
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("Active Manual DEX Hooks (Tap To Remove)")
                .setItems(rows, (d, which) -> {
                    String k = keys.get(which);
                    manualDexMethodMods.remove(k);
                    manualDexMethodValues.remove(k);
                    appendConsole("[DexManual] Removed: " + k);
                    Toast.makeText(getContext(), "Removed override", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Close", null)
                .show();
    }

    // ==================== v5.0 PRO: ARM64 SMART ASM BUILDER ====================
    private void openArm64AsmBuilderDialog() {
        String[] modes = {
                "Return Custom Int32 (MOVZ/MOVK W0 + RET)",
                "Return Custom Float (FMOV S0, W0 + RET)",
                "Unconditional Branch (B targetOffset)",
                "NOP Slide (N x 1F 20 03 D5)"
        };
        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64 Smart ASM Hex Builder")
                .setItems(modes, (d, which) -> {
                    if (which == 0) promptAsmInt32();
                    else if (which == 1) promptAsmFloat();
                    else if (which == 2) promptAsmBranch();
                    else promptAsmNopSlide();
                })
                .show();
    }

    private void promptAsmInt32() {
        EditText et = new EditText(requireContext());
        et.setHint("Integer value (e.g. 9999999 or 1 or 0)");
        et.setText("9999999");
        et.setSingleLine(true);
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64: Return Int32")
                .setView(box)
                .setPositiveButton("Generate Hex", (d, w) -> {
                    try {
                        int val = Integer.parseInt(et.getText().toString().trim());
                        byte[] code = ElfArm64Patcher.encodeReturnInt32(val);
                        String hex = ElfArm64Patcher.bytesToHex(code);
                        etNativeCustomHex.setText(hex);
                        selectedArm64PresetKey = "RET_INT_" + val;
                        btnPickArm64Preset.setText("ASM: Return " + val + " (Int32)");
                        appendConsole("[ASM] Return Int32(" + val + ") => " + hex);
                    } catch (Exception e) {
                        Toast.makeText(getContext(), "Invalid integer", Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void promptAsmFloat() {
        EditText et = new EditText(requireContext());
        et.setHint("Float value (e.g. 999.0 or 50000.0)");
        et.setText("9999.0");
        et.setSingleLine(true);
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64: Return Float (S0)")
                .setView(box)
                .setPositiveButton("Generate Hex", (d, w) -> {
                    try {
                        float val = Float.parseFloat(et.getText().toString().trim());
                        byte[] code = ElfArm64Patcher.encodeReturnFloat(val);
                        String hex = ElfArm64Patcher.bytesToHex(code);
                        etNativeCustomHex.setText(hex);
                        selectedArm64PresetKey = "RET_FLOAT_" + val;
                        btnPickArm64Preset.setText("ASM: Return " + val + "f");
                        appendConsole("[ASM] Return Float(" + val + "f) => " + hex);
                    } catch (Exception e) {
                        Toast.makeText(getContext(), "Invalid float", Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void promptAsmBranch() {
        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 20, 48, 8);
        EditText etFrom = new EditText(requireContext());
        etFrom.setHint("From Offset (e.g. 0x628A24)");
        etFrom.setText(etNativeOffset.getText().toString().trim());
        etFrom.setSingleLine(true);
        EditText etTo = new EditText(requireContext());
        etTo.setHint("Target Offset (e.g. 0x628A80)");
        etTo.setSingleLine(true);
        box.addView(etFrom);
        box.addView(etTo);
        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64: Branch (B Target)")
                .setView(box)
                .setPositiveButton("Generate B Hex", (d, w) -> {
                    long from = ElfArm64Patcher.parseHexOffset(etFrom.getText().toString());
                    long to = ElfArm64Patcher.parseHexOffset(etTo.getText().toString());
                    byte[] code = (from >= 0 && to >= 0) ? ElfArm64Patcher.encodeBranch(from, to) : null;
                    if (code == null) {
                        Toast.makeText(getContext(), "Offsets must be 4-byte aligned & within +-128MB", Toast.LENGTH_LONG).show();
                        return;
                    }
                    String hex = ElfArm64Patcher.bytesToHex(code);
                    etNativeOffset.setText(String.format(Locale.US, "0x%X", from));
                    etNativeCustomHex.setText(hex);
                    selectedArm64PresetKey = String.format(Locale.US, "B_0x%X", to);
                    btnPickArm64Preset.setText(String.format(Locale.US, "ASM: B 0x%X", to));
                    appendConsole(String.format(Locale.US, "[ASM] 0x%X -> B 0x%X => %s", from, to, hex));
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void promptAsmNopSlide() {
        EditText et = new EditText(requireContext());
        et.setHint("Number of NOP instructions (1 to 16)");
        et.setText("2");
        et.setSingleLine(true);
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64: NOP Slide")
                .setView(box)
                .setPositiveButton("Generate NOPs", (d, w) -> {
                    int cnt = parsePositiveInt(et.getText().toString(), 1);
                    byte[] code = ElfArm64Patcher.encodeNopSlide(cnt);
                    String hex = ElfArm64Patcher.bytesToHex(code);
                    etNativeCustomHex.setText(hex);
                    selectedArm64PresetKey = "NOP_X" + cnt;
                    btnPickArm64Preset.setText("ASM: NOP x" + cnt);
                    appendConsole("[ASM] NOP x" + cnt + " => " + hex);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ==================== v5.0 PRO: UNITY IL2CPP dump.cs IMPORTER ====================
    private void openImportDumpCsPrompt() {
        if (!loadedDumpMethods.isEmpty()) {
            new AlertDialog.Builder(requireContext())
                    .setTitle("Unity dump.cs (" + loadedDumpMethods.size() + " methods loaded)")
                    .setItems(new String[]{"Search Loaded dump.cs", "Pick New dump.cs File", "Load Local Path (/sdcard/...)"}, (d, which) -> {
                        if (which == 0) openDumpCsSearchDialog();
                        else if (which == 1) dumpCsPicker.launch(new String[]{"*/*"});
                        else promptLocalDumpCsPath();
                    })
                    .show();
        } else {
            new AlertDialog.Builder(requireContext())
                    .setTitle("Import Unity Il2CppDumper dump.cs")
                    .setMessage("Il2CppDumper se banaya hua dump.cs select karein — uske saare C# methods ke exact libil2cpp.so offsets searchable ban jayenge.")
                    .setPositiveButton("Pick dump.cs", (d, w) -> dumpCsPicker.launch(new String[]{"*/*"}))
                    .setNeutralButton("Local Path", (d, w) -> promptLocalDumpCsPath())
                    .setNegativeButton("Cancel", null)
                    .show();
        }
    }

    private void promptLocalDumpCsPath() {
        EditText et = new EditText(requireContext());
        et.setHint("/sdcard/Download/dump.cs");
        et.setSingleLine(true);
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(requireContext())
                .setTitle("Local dump.cs Path")
                .setView(box)
                .setPositiveButton("Load", (d, w) -> {
                    String p = et.getText().toString().trim();
                    if (p.isEmpty()) return;
                    executor.execute(() -> {
                        try {
                            String txt = new String(readFileAllBytes(new File(p)), StandardCharsets.UTF_8);
                            List<Il2cppDumpParser.DumpMethod> parsed = Il2cppDumpParser.parse(txt);
                            runOnUi(() -> {
                                loadedDumpMethods = parsed;
                                appendConsole("[dump.cs] Loaded " + parsed.size() + " method(s) from " + p);
                                openDumpCsSearchDialog();
                            });
                        } catch (Exception e) {
                            runOnUi(() -> Toast.makeText(getContext(), "Read error: " + e.getMessage(), Toast.LENGTH_LONG).show());
                        }
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openDumpCsSearchDialog() {
        EditText et = new EditText(requireContext());
        et.setHint("Search class/method (e.g. Coins, Gems, IsVip, Damage, Speed)");
        et.setSingleLine(true);
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(requireContext())
                .setTitle("Search dump.cs (" + loadedDumpMethods.size() + " methods)")
                .setView(box)
                .setPositiveButton("Search", (d, w) -> {
                    String q = et.getText().toString().trim();
                    List<Il2cppDumpParser.DumpMethod> hits = Il2cppDumpParser.filter(loadedDumpMethods, q, 250);
                    if (hits.isEmpty()) {
                        Toast.makeText(getContext(), "No dump.cs match for: " + q, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String[] rows = new String[hits.size()];
                    for (int i = 0; i < hits.size(); i++) rows[i] = hits.get(i).displayLine();
                    new AlertDialog.Builder(requireContext())
                            .setTitle("Select Unity Method (" + hits.size() + ")")
                            .setItems(rows, (d2, which) -> {
                                Il2cppDumpParser.DumpMethod m = hits.get(which);
                                selectedNativeLibPath = "lib/arm64-v8a/libil2cpp.so";
                                btnPickNativeLib.setText("Lib: libil2cpp.so");
                                etNativeOffset.setText(String.format(Locale.US, "0x%X", m.fileOffset));
                                appendConsole("[dump.cs] Selected " + m.displayLine());
                                Toast.makeText(getContext(), "Loaded 0x" + Long.toHexString(m.fileOffset) + " into patcher!", Toast.LENGTH_SHORT).show();
                            })
                            .show();
                })
                .setNegativeButton("Close", null)
                .show();
    }

    // ==================== v5.0 PRO: INTERACTIVE QUEUE MANAGER ====================
    private void openManageQueueDialog() {
        List<String> labels = new ArrayList<>();
        List<Integer> types = new ArrayList<>();
        List<Object> payloads = new ArrayList<>();

        for (int i = 0; i < nativePatchQueue.size(); i++) {
            ElfArm64Patcher.NativePatchRule r = nativePatchQueue.get(i);
            labels.add("[.SO] " + r.summary());
            types.add(0);
            payloads.add(i);
        }
        for (Map.Entry<String, byte[]> e : customAssetQueue.entrySet()) {
            labels.add("[ASSET] " + e.getKey() + " (" + FileHelper.formatSize(e.getValue().length) + ")");
            types.add(1);
            payloads.add(e.getKey());
        }
        for (Map.Entry<String, byte[]> e : SharedApkState.getPendingFileOverrides().entrySet()) {
            labels.add("[EXPLORER EDIT] " + e.getKey() + " (" + FileHelper.formatSize(e.getValue().length) + ")");
            types.add(2);
            payloads.add(e.getKey());
        }
        for (String del : SharedApkState.getPendingFileDeletes()) {
            labels.add("[EXPLORER DEL] " + del);
            types.add(3);
            payloads.add(del);
        }

        if (labels.isEmpty()) {
            Toast.makeText(getContext(), "Queue khali hai!", Toast.LENGTH_SHORT).show();
            return;
        }

        new AlertDialog.Builder(requireContext())
                .setTitle("Manage Patch & File Queue (" + labels.size() + ")")
                .setItems(labels.toArray(new String[0]), (d, which) -> {
                    int t = types.get(which);
                    Object p = payloads.get(which);
                    if (t == 0) {
                        int idx = (Integer) p;
                        ElfArm64Patcher.NativePatchRule rule = nativePatchQueue.get(idx);
                        new AlertDialog.Builder(requireContext())
                                .setTitle(rule.summary())
                                .setItems(new String[]{"Load Into Editor (Edit Offset/Hex)", "Delete From Queue"}, (d2, act) -> {
                                    if (act == 0) {
                                        selectedNativeLibPath = rule.libPath;
                                        String shortLib = rule.libPath.contains("/") ? rule.libPath.substring(rule.libPath.lastIndexOf('/') + 1) : rule.libPath;
                                        btnPickNativeLib.setText("Lib: " + shortLib);
                                        etNativeOffset.setText(String.format(Locale.US, "0x%X", rule.fileOffset));
                                        etNativeCustomHex.setText(ElfArm64Patcher.bytesToHex(rule.patchBytes));
                                        nativePatchQueue.remove(idx);
                                        refreshNativeQueueUi();
                                        Toast.makeText(getContext(), "Loaded into editor — modify & re-add!", Toast.LENGTH_SHORT).show();
                                    } else {
                                        nativePatchQueue.remove(idx);
                                        refreshNativeQueueUi();
                                    }
                                })
                                .show();
                    } else if (t == 1) {
                        customAssetQueue.remove((String) p);
                        refreshNativeQueueUi();
                        Toast.makeText(getContext(), "Removed asset: " + p, Toast.LENGTH_SHORT).show();
                    } else if (t == 2) {
                        SharedApkState.removePendingFileOverride((String) p);
                        refreshNativeQueueUi();
                        Toast.makeText(getContext(), "Removed explorer edit: " + p, Toast.LENGTH_SHORT).show();
                    } else if (t == 3) {
                        SharedApkState.unmarkPendingFileDelete((String) p);
                        refreshNativeQueueUi();
                        Toast.makeText(getContext(), "Undid delete: " + p, Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }


    // ==================== v6.0 ULTRA: CATEGORIZED GAME OFFSET DUMPER ====================
    private void runCategorizedOffsetDumper() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        progressModScan.setVisibility(View.VISIBLE);
        appendConsole("[OffsetDumper v6.0] Scanning .so for Player/Location, Gun, Health, Vehicle & Skins offsets...");
        executor.execute(() -> {
            try {
                if (lastNativeScan == null) {
                    lastNativeScan = ElfArm64Patcher.scanNativeAndAssets(
                            requireContext(), target, SharedApkState.getCurrentSplitFiles());
                }
                if (lastNativeScan.arm64Libs.isEmpty()) {
                    runOnUi(() -> {
                        progressModScan.setVisibility(View.GONE);
                        Toast.makeText(getContext(), "Is APK mein koi ARM64 .so library nahi mili", Toast.LENGTH_LONG).show();
                    });
                    return;
                }
                if (selectedNativeLibPath == null || selectedNativeLibPath.isEmpty()) {
                    selectedNativeLibPath = lastNativeScan.arm64Libs.get(0);
                }
                final String libPath = selectedNativeLibPath;
                byte[] soData = ElfArm64Patcher.readEntryFromBundle(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(), libPath);
                Map<String, List<ElfArm64Patcher.CategorizedOffsetHit>> grouped =
                        ElfArm64Patcher.scanCategorizedOffsets(libPath, soData, lastNativeScan.symbols);
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    showCategorizedOffsetPicker(libPath, grouped);
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    appendConsole("[OffsetDumper ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Dump error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void showCategorizedOffsetPicker(
            String libPath, Map<String, List<ElfArm64Patcher.CategorizedOffsetHit>> grouped
    ) {
        List<String> catNames = new ArrayList<>(grouped.keySet());
        String[] labels = new String[catNames.size()];
        int totalHits = 0;
        for (int i = 0; i < catNames.size(); i++) {
            String c = catNames.get(i);
            int cnt = grouped.get(c) != null ? grouped.get(c).size() : 0;
            totalHits += cnt;
            labels[i] = c + " (" + cnt + " offsets)";
        }
        String shortLib = libPath.contains("/") ? libPath.substring(libPath.lastIndexOf('/') + 1) : libPath;
        appendConsole("[OffsetDumper] " + shortLib + " -> Total " + totalHits + " categorized offsets found!");

        new AlertDialog.Builder(requireContext())
                .setTitle("Game Offsets: " + shortLib + " (" + totalHits + ")")
                .setItems(labels, (d, which) -> {
                    String cat = catNames.get(which);
                    List<ElfArm64Patcher.CategorizedOffsetHit> hits = grouped.get(cat);
                    if (hits == null || hits.isEmpty()) {
                        Toast.makeText(getContext(), "No offsets in " + cat, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String[] rows = new String[hits.size()];
                    for (int i = 0; i < hits.size(); i++) rows[i] = hits.get(i).displayLine();
                    new AlertDialog.Builder(requireContext())
                            .setTitle(cat + " (" + hits.size() + ") — Tap To Load / Disasm")
                            .setItems(rows, (d2, idx) -> {
                                ElfArm64Patcher.CategorizedOffsetHit h = hits.get(idx);
                                selectedNativeLibPath = h.libPath;
                                btnPickNativeLib.setText("Lib: " + shortLib);
                                etNativeOffset.setText(String.format(Locale.US, "0x%X", h.fileOffset));
                                appendConsole("[OffsetSelected] " + h.displayLine());
                                openDisasmCurrentOffset();
                            })
                            .setNeutralButton("Export Dump", (d2, w2) -> exportCategorizedDump(shortLib, grouped))
                            .setNegativeButton("Back", null)
                            .show();
                })
                .setNeutralButton("Export All (.txt)", (d, w) -> exportCategorizedDump(shortLib, grouped))
                .setNegativeButton("Close", null)
                .show();
    }

    private void exportCategorizedDump(
            String shortLib, Map<String, List<ElfArm64Patcher.CategorizedOffsetHit>> grouped
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== Detor APK Tool v6.0 Categorized Offset Dump: ").append(shortLib).append(" ===\n\n");
        for (Map.Entry<String, List<ElfArm64Patcher.CategorizedOffsetHit>> e : grouped.entrySet()) {
            sb.append("## ").append(e.getKey()).append(" (").append(e.getValue().size()).append(")\n");
            for (ElfArm64Patcher.CategorizedOffsetHit h : e.getValue()) {
                sb.append("  ").append(h.displayLine()).append("\n");
            }
            sb.append("\n");
        }
        executor.execute(() -> {
            try {
                String saved = FileHelper.saveTextToDownloads(requireContext(), sb.toString(), shortLib + "_offsets.txt", "Dumps");
                runOnUi(() -> Toast.makeText(getContext(), "Saved: " + saved, Toast.LENGTH_LONG).show());
            } catch (Exception ex) {
                runOnUi(() -> Toast.makeText(getContext(), "Save error: " + ex.getMessage(), Toast.LENGTH_SHORT).show());
            }
        });
    }

    // ==================== v6.0 ULTRA: UNITY global-metadata.dat READER ====================
    private void runUnityMetadataParser() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        progressModScan.setVisibility(View.VISIBLE);
        appendConsole("[UnityMetadata] Reading global-metadata.dat directly from APK...");
        executor.execute(() -> {
            try {
                UnityMetadataParser.MetadataReport rep = UnityMetadataParser.parseFromApk(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles());
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    if (rep == null) {
                        Toast.makeText(getContext(), "global-metadata.dat not found (not a Unity IL2CPP game)", Toast.LENGTH_LONG).show();
                        return;
                    }
                    appendConsole("[UnityMetadata] Version v" + rep.version + " | Size: "
                            + FileHelper.formatSize(rep.totalBytes) + " | Identifiers: " + rep.allIdentifiers.size());
                    showUnityMetadataDialog(rep);
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    appendConsole("[UnityMetadata ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Metadata error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void showUnityMetadataDialog(UnityMetadataParser.MetadataReport rep) {
        List<String> cats = new ArrayList<>(rep.categorized.keySet());
        String[] labels = new String[cats.size() + 1];
        labels[0] = "Live Search All (" + rep.allIdentifiers.size() + " symbols)";
        for (int i = 0; i < cats.size(); i++) {
            String c = cats.get(i);
            labels[i + 1] = c + " (" + rep.categorized.get(c).size() + ")";
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("Unity global-metadata.dat (v" + rep.version + ")")
                .setItems(labels, (d, which) -> {
                    if (which == 0) {
                        promptSearchUnityMetadata(rep);
                    } else {
                        String c = cats.get(which - 1);
                        List<String> list = rep.categorized.get(c);
                        if (list == null || list.isEmpty()) {
                            Toast.makeText(getContext(), "No matches in " + c, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        new AlertDialog.Builder(requireContext())
                                .setTitle(c + " (" + list.size() + ") — Tap To XREF Scan")
                                .setItems(list.toArray(new String[0]), (d2, idx) -> {
                                    String sym = list.get(idx);
                                    appendConsole("[UnityMeta] Searching XREF for: " + sym);
                                    runArm64XrefScan(sym);
                                })
                                .setNegativeButton("Close", null)
                                .show();
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void promptSearchUnityMetadata(UnityMetadataParser.MetadataReport rep) {
        EditText et = new EditText(requireContext());
        et.setHint("Search Unity class/method (e.g. Health, Ammo, Skin, Speed)");
        et.setSingleLine(true);
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(requireContext())
                .setTitle("Search Unity Metadata")
                .setView(box)
                .setPositiveButton("Search", (d, w) -> {
                    String q = et.getText().toString().trim().toLowerCase(Locale.US);
                    if (q.isEmpty()) return;
                    List<String> hits = new ArrayList<>();
                    for (String id : rep.allIdentifiers) {
                        if (id.toLowerCase(Locale.US).contains(q)) {
                            hits.add(id);
                            if (hits.size() >= 250) break;
                        }
                    }
                    if (hits.isEmpty()) {
                        Toast.makeText(getContext(), "No metadata hits for: " + q, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    new AlertDialog.Builder(requireContext())
                            .setTitle("Metadata Hits (" + hits.size() + ") — Tap To XREF Scan")
                            .setItems(hits.toArray(new String[0]), (d2, idx) -> runArm64XrefScan(hits.get(idx)))
                            .setNegativeButton("Close", null)
                            .show();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ==================== v6.0 ULTRA: AOB HEX PATTERN SCANNER ====================
    private void openAobPatternPrompt() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        EditText et = new EditText(requireContext());
        et.setHint("Hex AOB with ?? wildcards (e.g. F4 4F BE A9 ?? ?? ?? 91)");
        et.setSingleLine(true);
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64 AOB Byte Pattern Scanner")
                .setView(box)
                .setPositiveButton("Scan AOB", (d, w) -> {
                    String pat = et.getText().toString().trim();
                    if (pat.length() < 4) return;
                    progressModScan.setVisibility(View.VISIBLE);
                    appendConsole("[AOB] Scanning pattern: " + pat);
                    executor.execute(() -> {
                        try {
                            if (lastNativeScan == null) {
                                lastNativeScan = ElfArm64Patcher.scanNativeAndAssets(
                                        requireContext(), target, SharedApkState.getCurrentSplitFiles());
                            }
                            if (selectedNativeLibPath == null && !lastNativeScan.arm64Libs.isEmpty()) {
                                selectedNativeLibPath = lastNativeScan.arm64Libs.get(0);
                            }
                            if (selectedNativeLibPath == null) throw new Exception("No ARM64 .so found");
                            byte[] so = ElfArm64Patcher.readEntryFromBundle(
                                    requireContext(), target, SharedApkState.getCurrentSplitFiles(), selectedNativeLibPath);
                            List<ElfArm64Patcher.AobHit> hits = ElfArm64Patcher.scanAobPattern(selectedNativeLibPath, so, pat, 150);
                            runOnUi(() -> {
                                progressModScan.setVisibility(View.GONE);
                                if (hits.isEmpty()) {
                                    Toast.makeText(getContext(), "AOB pattern not found!", Toast.LENGTH_SHORT).show();
                                    return;
                                }
                                String[] rows = new String[hits.size()];
                                for (int i = 0; i < hits.size(); i++) rows[i] = hits.get(i).displayLine();
                                new AlertDialog.Builder(requireContext())
                                        .setTitle("AOB Matches (" + hits.size() + ") — Tap To Patch")
                                        .setItems(rows, (d2, idx) -> {
                                            ElfArm64Patcher.AobHit h = hits.get(idx);
                                            etNativeOffset.setText(String.format(Locale.US, "0x%X", h.fileOffset));
                                            appendConsole("[AOB] Loaded offset 0x" + Long.toHexString(h.fileOffset));
                                            openDisasmCurrentOffset();
                                        })
                                        .setNegativeButton("Close", null)
                                        .show();
                            });
                        } catch (Exception e) {
                            runOnUi(() -> {
                                progressModScan.setVisibility(View.GONE);
                                Toast.makeText(getContext(), "AOB error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                            });
                        }
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ==================== v6.0 ULTRA: SAFE OFFSET PATCHER (ZERO EXTRA CHANGES) ====================
    private void openSafePatchOffsetsOnlyFlow() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        if (nativePatchQueue.isEmpty()) {
            Toast.makeText(getContext(), "Pehle kam se kam 1 offset 'Add To Patch Queue' karein", Toast.LENGTH_LONG).show();
            return;
        }
        progressModScan.setVisibility(View.VISIBLE);
        appendConsole("[SafePatcher] Verifying " + nativePatchQueue.size() + " offset(s) (Before vs After ARM64 Disasm)...");
        executor.execute(() -> {
            try {
                final String preview = ElfArm64Patcher.buildSafePatchPreviewReport(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(), nativePatchQueue);
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    ScrollView sv = new ScrollView(requireContext());
                    TextView tv = new TextView(requireContext());
                    tv.setTypeface(android.graphics.Typeface.MONOSPACE);
                    tv.setTextSize(10.5f);
                    tv.setPadding(36, 20, 36, 16);
                    tv.setTextIsSelectable(true);
                    tv.setText(preview);
                    sv.addView(tv);

                    new AlertDialog.Builder(requireContext())
                            .setTitle("Safe Offset Patcher — Pre-Patch Verify")
                            .setView(sv)
                            .setPositiveButton("Safe Patch & Repack APK", (d, w) -> executeSafeOffsetOnlyBuild())
                            .setNeutralButton("Export .so Only", (d, w) -> exportPatchedStandaloneSo())
                            .setNegativeButton("Cancel", null)
                            .show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "Verify error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void executeSafeOffsetOnlyBuild() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) return;
        final boolean quickClone = cbNativeQuickClone != null && cbNativeQuickClone.isChecked();
        final boolean injectMem = cbInjectMemScanner != null && cbInjectMemScanner.isChecked();

        btnBuildNativeApk.setEnabled(false);
        progressModScan.setVisibility(View.VISIBLE);
        layoutModOutput.setVisibility(View.GONE);
        tvModConsole.setText("[SafePatcher v6.0] Patching ONLY " + nativePatchQueue.size()
                + " .so offset(s) (DEX, Manifest & Assets untouched)...");

        executor.execute(() -> {
            try {
                DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
                opts.mergeUniversalApk = true;
                opts.killSignature = true;
                opts.stubAdSdks = false;
                opts.neutralizeAdUrls = false;
                opts.disableManifestAds = false;
                opts.removeTelegramPopups = false;
                opts.bypassRootCheck = false;
                opts.disableForceUpdate = false;
                opts.zeroAssetPrices = false;
                opts.boostAssetRewards = false;
                opts.boostPlayerAssetHealth = false;
                opts.alignAndSign = true;
                opts.injectMemScanner = injectMem;
                opts.nativePatches.addAll(nativePatchQueue);

                if (quickClone) {
                    String basePkg = SharedApkState.getCurrentPackageName();
                    if (basePkg != null && !basePkg.isEmpty() && !basePkg.endsWith(".detormod")) {
                        opts.newPackageName = basePkg + ".detormod";
                    }
                }

                File out = ApkRepackerSigner.mergeAndPatchToUniversalApk(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentApkName(), opts,
                        quickClone ? "_safe_offset_clone" : "_safe_offset_mod",
                        line -> runOnUi(() -> appendConsole(line)));
                lastBuiltApk = out;
                String saved = FileHelper.saveToDownloads(requireContext(), out, out.getName(), "SafePatched");
                runOnUi(() -> {
                    appendConsole("[SafePatcher DONE] " + saved);
                    progressModScan.setVisibility(View.GONE);
                    btnBuildNativeApk.setEnabled(true);
                    layoutModOutput.setVisibility(View.VISIBLE);
                    tvModSuccessInfo.setText("Safe Offset APK Ready -> " + saved);
                    btnModUninstallOrig.setVisibility(quickClone ? View.GONE : View.VISIBLE);
                    Toast.makeText(getContext(), "Safe Offset APK Built!", Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    btnBuildNativeApk.setEnabled(true);
                    appendConsole("[SafePatcher ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Safe Patch failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void exportPatchedStandaloneSo() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists() || nativePatchQueue.isEmpty()) {
            Toast.makeText(getContext(), "Select APK & add at least 1 offset to queue first", Toast.LENGTH_SHORT).show();
            return;
        }
        final String libPath = nativePatchQueue.get(0).libPath;
        progressModScan.setVisibility(View.VISIBLE);
        executor.execute(() -> {
            try {
                byte[] soBytes = ElfArm64Patcher.readEntryFromBundle(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(), libPath);
                if (soBytes == null) throw new Exception("Library not found: " + libPath);
                List<ElfArm64Patcher.NativePatchRule> matching = new ArrayList<>();
                for (ElfArm64Patcher.NativePatchRule r : nativePatchQueue) {
                    if (libPath.equals(r.libPath)) matching.add(r);
                }
                List<String> logs = new ArrayList<>();
                int applied = ElfArm64Patcher.applyNativePatchesWithLog(soBytes, matching, logs);
                String shortLib = libPath.contains("/") ? libPath.substring(libPath.lastIndexOf('/') + 1) : libPath;
                File tmp = new File(requireContext().getCacheDir(), "patched_" + shortLib);
                try (java.io.FileOutputStream fos = new java.io.FileOutputStream(tmp)) {
                    fos.write(soBytes);
                }
                String saved = FileHelper.saveToDownloads(requireContext(), tmp, shortLib, "PatchedSO");
                tmp.delete();
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    for (String l : logs) appendConsole("[PatchedSO] " + l);
                    appendConsole("[Saved .so] " + saved + " (" + applied + " patch(es))");
                    Toast.makeText(getContext(), "Saved patched .so: " + saved, Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "Export .so failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    // ==================== v6.0 ULTRA: DIRECT GAME LAUNCHER + FLOATING WINDOW ====================
    private void launchGameWithFloatingOverlay() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !Settings.canDrawOverlays(requireContext())) {
            Toast.makeText(getContext(), "Allow 'Display over other apps' permission for Floating Window", Toast.LENGTH_LONG).show();
            Intent perm = new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                    Uri.parse("package:" + requireContext().getPackageName()));
            startActivity(perm);
            return;
        }
        String pkg = SharedApkState.getCurrentPackageName();
        String name = SharedApkState.getCurrentApkName() != null ? SharedApkState.getCurrentApkName() : "Game";

        Intent svc = new Intent(requireContext(), FloatingToolService.class);
        svc.putExtra(FloatingToolService.EXTRA_TARGET_PKG, pkg != null ? pkg : "");
        svc.putExtra(FloatingToolService.EXTRA_TARGET_NAME, name);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            requireContext().startForegroundService(svc);
        } else {
            requireContext().startService(svc);
        }

        if (pkg != null && !pkg.isEmpty()) {
            Intent launch = requireContext().getPackageManager().getLaunchIntentForPackage(pkg);
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(launch);
                Toast.makeText(getContext(), "Launched " + name + " with Floating Tool!", Toast.LENGTH_SHORT).show();
                return;
            }
        }
        Toast.makeText(getContext(), "Floating Detor Bubble Started! Now open any game.", Toast.LENGTH_LONG).show();
    }


    // ==================== v6.1 ULTRA: 1-TAP FLOATING MOD MENU BUILDER ====================
    private void buildFloatingModMenuApkFlow() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya installed game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        if (cbInjectMemScanner != null) cbInjectMemScanner.setChecked(true);
        final boolean include1Click = cbNativeInclude1Click != null && cbNativeInclude1Click.isChecked();
        final boolean quickClone = cbNativeQuickClone != null && cbNativeQuickClone.isChecked();
        String titleInput = etModMenuTitle != null ? etModMenuTitle.getText().toString().trim() : "";
        final String menuTitle = titleInput.isEmpty()
                ? ((SharedApkState.getCurrentApkName() != null ? SharedApkState.getCurrentApkName().replace(".apk", "") : "Game")
                + " Mod Menu • @DetorLab")
                : titleInput;

        btnBuildNativeApk.setEnabled(false);
        progressModScan.setVisibility(View.VISIBLE);
        layoutModOutput.setVisibility(View.GONE);
        tvModConsole.setText("[ModMenu Builder v6.1] Building Floating Mod Menu APK (" + menuTitle + ")...");

        executor.execute(() -> {
            try {
                // If user hasn't manually queued offsets yet, auto-discover important native .so hooks for this game!
                List<ElfArm64Patcher.NativePatchRule> menuRules = new ArrayList<>(nativePatchQueue);
                if (menuRules.isEmpty()) {
                    runOnUi(() -> appendConsole("[ModMenu] Auto-discovering game .so offsets for ON/OFF toggles..."));
                    if (lastAutoNativeReport == null || !target.equals(lastAutoNativeFile)) {
                        lastAutoNativeReport = NativeAutoHookEngine.autoDiscoverHooks(
                                requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                                SharedApkState.getCurrentPackageName(), lastNativeScan);
                        lastAutoNativeFile = target;
                        runOnUi(this::updateAutoNativeSummaryUi);
                    }
                    if (lastAutoNativeReport != null) {
                        for (NativeAutoHookEngine.AutoNativeHook ah : lastAutoNativeReport.hooks) {
                            if (ah.selected) menuRules.add(ah.toPatchRule());
                        }
                    }
                }

                DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
                opts.mergeUniversalApk = true;
                opts.killSignature = true;
                opts.alignAndSign = true;
                opts.injectMemScanner = true;
                opts.buildFloatingModMenu = true;
                opts.modMenuTitle = menuTitle;
                opts.nativePatches.addAll(menuRules);
                opts.customAssetOverrides.putAll(customAssetQueue);
                opts.customAssetOverrides.putAll(SharedApkState.getPendingFileOverrides());
                opts.deletedEntryPaths.addAll(SharedApkState.getPendingFileDeletes());

                if (include1Click) {
                    opts.stubAdSdks = modNoAds;
                    opts.neutralizeAdUrls = modNoAds;
                    opts.disableManifestAds = modNoAds;
                    opts.removeTelegramPopups = modNoAds;
                    opts.bypassRootCheck = modBypass;
                    opts.disableForceUpdate = modBypass;
                    opts.zeroAssetPrices = modCoins;
                    opts.boostAssetRewards = modCoins;
                    opts.boostPlayerAssetHealth = modGod;
                    opts.customCoinValue = parsePositiveInt(etCustomCoinsVal.getText().toString(), 9999999);
                    opts.customHealthValue = parsePositiveInt(etCustomHpVal.getText().toString(), 999999);
                    opts.excludedAdSdkPrefixes.addAll(excludedAdSdkPrefixes);
                    opts.customBlockedAdHosts.addAll(customBlockedAdHosts);
                    opts.customMethodMods.putAll(manualDexMethodMods);
                    opts.customMethodReturnValues.putAll(manualDexMethodValues);
                    if (modCoins || modGod || modPro || modAmmoFuel) {
                        if (lastModScan == null || !target.equals(lastScannedFile)) {
                            lastModScan = SmartModScanner.scan(requireContext(), target, SharedApkState.getCurrentSplitFiles());
                            lastScannedFile = target;
                            applyToggleCategoriesToScan(lastModScan);
                        }
                        if (lastModScan != null) {
                            for (SmartModScanner.ModCandidate c : lastModScan.dexCandidates) {
                                if (c.selected) opts.customMethodMods.put(c.methodKey, c.modAction);
                            }
                            for (SmartModScanner.ModCandidate ic : lastModScan.iapCandidates) {
                                if (ic.selected) opts.customMethodMods.put(ic.methodKey, ic.modAction);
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
                    }
                }

                File out = ApkRepackerSigner.mergeAndPatchToUniversalApk(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentApkName(), opts,
                        quickClone ? "_modmenu_clone" : "_modmenu",
                        line -> runOnUi(() -> appendConsole(line)));
                lastBuiltApk = out;
                String saved = FileHelper.saveToDownloads(requireContext(), out, out.getName(), "ModMenu");
                final int toggleCount = menuRules.size();
                runOnUi(() -> {
                    appendConsole("[ModMenu DONE] " + toggleCount + " live ON/OFF toggle(s) + RAM Scanner -> " + saved);
                    progressModScan.setVisibility(View.GONE);
                    btnBuildNativeApk.setEnabled(true);
                    layoutModOutput.setVisibility(View.VISIBLE);
                    tvModSuccessInfo.setText("Mod Menu APK (" + toggleCount + " switches) -> " + saved);
                    btnModUninstallOrig.setVisibility(quickClone ? View.GONE : View.VISIBLE);
                    Toast.makeText(getContext(), "Floating Mod Menu APK Built (" + toggleCount + " switches)!", Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    progressModScan.setVisibility(View.GONE);
                    btnBuildNativeApk.setEnabled(true);
                    appendConsole("[ModMenu ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Mod Menu build failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

}
