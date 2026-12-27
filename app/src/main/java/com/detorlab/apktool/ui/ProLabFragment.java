package com.detorlab.apktool.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.detorlab.apktool.MainActivity;
import com.detorlab.apktool.R;
import com.detorlab.apktool.SharedApkState;
import com.detorlab.apktool.engine.ApkRepackerSigner;
import com.detorlab.apktool.engine.CustomHookStore;
import com.detorlab.apktool.engine.DexAdPatcher;
import com.detorlab.apktool.engine.ElfArm64Patcher;
import com.detorlab.apktool.engine.FloatingToolService;
import com.detorlab.apktool.engine.GameProtectionAnalyzer;
import com.detorlab.apktool.engine.Il2cppDumpParser;
import com.detorlab.apktool.engine.NativeAutoHookEngine;
import com.detorlab.apktool.engine.UnityMetadataParser;
import com.detorlab.apktool.util.FileHelper;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.tabs.TabLayout;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Detor APK Tool v7.0 Ultra — Dedicated Pro Reverse-Engineering & Mod Studio.
 * 4 Clean Separate Sections:
 *   0: Dumper   (Engine/Anti-Cheat Guard, .so Libs, Auto-Hooks, Categorized Dumper, Unity Metadata, dump.cs, XREF, AOB, .h/.txt Export)
 *   1: Patcher  (ARM64 ASM Builder, Disasm, Batch Offset Importer, Safe Orig-Bytes Guard, Safe Patch Offsets Only, Export .so)
 *   2: Mod Menu (Themed Floating Mod Menu Builder Studio, Live ON/OFF + Auto-Apply toggles, Author Credit)
 *   3: RAM Lab  (No-Root Floating RAM Scanner Injector, Direct Game Launcher + Floating Bubble, Live Offset Calculator)
 */
public class ProLabFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private TabLayout plTabs;
    private LinearLayout plPanelDumper, plPanelPatcher, plPanelModMenu, plPanelRamLab, plLayoutOutput;
    private TextView plTvTarget, plTvProtectionBanner, plTvDumperStats, plTvQueueSummary,
            plTvMenuSwitchesPreview, plTvCalcResult, plTvSuccessInfo, plTvConsole;
    private ProgressBar plProgress;
    private MaterialButton plBtnPickLibDump, plBtnPickLibPatch, plBtnPickSymbol, plBtnArm64Preset,
            plBtnMenuTheme, plBtnUninstallOrig;
    private EditText plEtOffset, plEtPatchLabel, plEtPatchHex, plEtMenuTitle, plEtMenuAuthor,
            plEtCalcBase, plEtCalcAddr;
    private CheckBox plCbOrigGuard, plCbAntiDebugBypass, plCbPatchClone,
            plCbMenuIncludeRam, plCbMenuNoAds, plCbMenuClone, plCbRamClone;

    private String selectedPresetKey = ElfArm64Patcher.PRESET_RET_TRUE;
    private List<Il2cppDumpParser.DumpMethod> loadedDumpMethods = new ArrayList<>();
    private Map<String, List<ElfArm64Patcher.CategorizedOffsetHit>> lastCategorizedDump = null;
    private String lastDumpLibShort = "libgame.so";
    private long lastCalculatedOffset = -1L;
    private File lastBuiltApk = null;

    private static final String[] THEME_NAMES = {"Emerald", "Cyan", "Purple", "Amber", "Crimson"};
    private static final String[] THEME_HEXES = {"#10B981", "#06B6D4", "#A855F7", "#F59E0B", "#EF4444"};

    private final ActivityResultLauncher<String[]> apkPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                plProgress.setVisibility(View.VISIBLE);
                executor.execute(() -> {
                    try {
                        String name = FileHelper.getFileName(requireContext(), uri);
                        File copied = FileHelper.copyUriToCache(requireContext(), uri, name);
                        SharedApkState.setCurrentApk(copied, name);
                        runOnUi(() -> {
                            plProgress.setVisibility(View.GONE);
                            refreshTargetAndAnalyze(true);
                        });
                    } catch (Exception e) {
                        runOnUi(() -> {
                            plProgress.setVisibility(View.GONE);
                            Toast.makeText(getContext(), "APK load failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                        });
                    }
                });
            });

    private final ActivityResultLauncher<String[]> dumpCsPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                try {
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    try (InputStream is = requireContext().getContentResolver().openInputStream(uri)) {
                        if (is == null) throw new java.io.IOException("Cannot open dump.cs");
                        byte[] buf = new byte[65536];
                        int len;
                        while ((len = is.read(buf)) > 0) bos.write(buf, 0, len);
                    }
                    final String txt = new String(bos.toByteArray(), StandardCharsets.UTF_8);
                    executor.execute(() -> {
                        List<Il2cppDumpParser.DumpMethod> parsed = Il2cppDumpParser.parse(txt);
                        runOnUi(() -> {
                            loadedDumpMethods = parsed;
                            appendConsole("[dump.cs] Parsed " + parsed.size() + " Unity IL2CPP method offset(s).");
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

    private final ActivityResultLauncher<String[]> hookPackImportPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                executor.execute(() -> {
                    try {
                        File copied = FileHelper.copyUriToCache(requireContext(), uri, "hookpack.json");
                        String json = new String(readAllBytes(copied), StandardCharsets.UTF_8);
                        int count = CustomHookStore.importPackJson(requireContext(), json);
                        runOnUi(() -> {
                            SharedApkState.setLastAutoNativeReport(null);
                            appendConsole("[HookPack] Imported " + count + " hook(s)!");
                            Toast.makeText(getContext(), "Imported " + count + " hook(s)!", Toast.LENGTH_LONG).show();
                        });
                    } catch (Exception e) {
                        runOnUi(() -> Toast.makeText(getContext(), "Import error: " + e.getMessage(), Toast.LENGTH_LONG).show());
                    }
                });
            });

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.fragment_prolab, container, false);

        plTabs = v.findViewById(R.id.plTabs);
        plPanelDumper = v.findViewById(R.id.plPanelDumper);
        plPanelPatcher = v.findViewById(R.id.plPanelPatcher);
        plPanelModMenu = v.findViewById(R.id.plPanelModMenu);
        plPanelRamLab = v.findViewById(R.id.plPanelRamLab);
        plLayoutOutput = v.findViewById(R.id.plLayoutOutput);

        plTvTarget = v.findViewById(R.id.plTvTarget);
        plTvProtectionBanner = v.findViewById(R.id.plTvProtectionBanner);
        plTvDumperStats = v.findViewById(R.id.plTvDumperStats);
        plTvQueueSummary = v.findViewById(R.id.plTvQueueSummary);
        plTvMenuSwitchesPreview = v.findViewById(R.id.plTvMenuSwitchesPreview);
        plTvCalcResult = v.findViewById(R.id.plTvCalcResult);
        plTvSuccessInfo = v.findViewById(R.id.plTvSuccessInfo);
        plTvConsole = v.findViewById(R.id.plTvConsole);
        plProgress = v.findViewById(R.id.plProgress);

        plBtnPickLibDump = v.findViewById(R.id.plBtnPickLibDump);
        plBtnPickLibPatch = v.findViewById(R.id.plBtnPickLibPatch);
        plBtnPickSymbol = v.findViewById(R.id.plBtnPickSymbol);
        plBtnArm64Preset = v.findViewById(R.id.plBtnArm64Preset);
        plBtnMenuTheme = v.findViewById(R.id.plBtnMenuTheme);
        plBtnUninstallOrig = v.findViewById(R.id.plBtnUninstallOrig);

        plEtOffset = v.findViewById(R.id.plEtOffset);
        plEtPatchLabel = v.findViewById(R.id.plEtPatchLabel);
        plEtPatchHex = v.findViewById(R.id.plEtPatchHex);
        plEtMenuTitle = v.findViewById(R.id.plEtMenuTitle);
        plEtMenuAuthor = v.findViewById(R.id.plEtMenuAuthor);
        plEtCalcBase = v.findViewById(R.id.plEtCalcBase);
        plEtCalcAddr = v.findViewById(R.id.plEtCalcAddr);

        plCbOrigGuard = v.findViewById(R.id.plCbOrigGuard);
        plCbAntiDebugBypass = v.findViewById(R.id.plCbAntiDebugBypass);
        plCbPatchClone = v.findViewById(R.id.plCbPatchClone);
        plCbMenuIncludeRam = v.findViewById(R.id.plCbMenuIncludeRam);
        plCbMenuNoAds = v.findViewById(R.id.plCbMenuNoAds);
        plCbMenuClone = v.findViewById(R.id.plCbMenuClone);
        plCbRamClone = v.findViewById(R.id.plCbRamClone);

        plTabs.addTab(plTabs.newTab().setText("Dumper"));
        plTabs.addTab(plTabs.newTab().setText("Patcher"));
        plTabs.addTab(plTabs.newTab().setText("Mod Menu"));
        plTabs.addTab(plTabs.newTab().setText("RAM Lab"));

        plTabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override
            public void onTabSelected(TabLayout.Tab tab) {
                int pos = tab.getPosition();
                plPanelDumper.setVisibility(pos == 0 ? View.VISIBLE : View.GONE);
                plPanelPatcher.setVisibility(pos == 1 ? View.VISIBLE : View.GONE);
                plPanelModMenu.setVisibility(pos == 2 ? View.VISIBLE : View.GONE);
                plPanelRamLab.setVisibility(pos == 3 ? View.VISIBLE : View.GONE);
                refreshAllSummaries();
            }
            @Override public void onTabUnselected(TabLayout.Tab tab) {}
            @Override public void onTabReselected(TabLayout.Tab tab) {}
        });

        // Target Picker
        v.findViewById(R.id.plBtnPickApk).setOnClickListener(view -> apkPicker.launch(new String[]{"*/*"}));
        plTvProtectionBanner.setOnClickListener(view -> openDeepProtectionReportDialog());

        // Tab 1: Dumper Listeners
        v.findViewById(R.id.plBtnScanLibs).setOnClickListener(view -> runNativeSoScan());
        plBtnPickLibDump.setOnClickListener(view -> openPickNativeLibDialog());
        v.findViewById(R.id.plBtnAutoDiscover).setOnClickListener(view -> runAutoHookDiscovery(true));
        v.findViewById(R.id.plBtnCategoryDump).setOnClickListener(view -> runCategorizedOffsetDumper());
        v.findViewById(R.id.plBtnUnityMeta).setOnClickListener(view -> runUnityMetadataParser());
        v.findViewById(R.id.plBtnImportDumpCs).setOnClickListener(view -> openImportDumpCsPrompt());
        plBtnPickSymbol.setOnClickListener(view -> openPickNativeSymbolDialog());
        v.findViewById(R.id.plBtnXrefScan).setOnClickListener(view -> openArm64XrefPrompt());
        v.findViewById(R.id.plBtnAobScan).setOnClickListener(view -> openAobPatternPrompt());
        v.findViewById(R.id.plBtnExportCppHeader).setOnClickListener(view -> openExportDumpsMenu());

        // Tab 2: Patcher Listeners
        plBtnPickLibPatch.setOnClickListener(view -> openPickNativeLibDialog());
        plBtnArm64Preset.setOnClickListener(view -> openArm64PresetDialog());
        v.findViewById(R.id.plBtnAsmBuilder).setOnClickListener(view -> openArm64AsmBuilderDialog());
        v.findViewById(R.id.plBtnDisasm).setOnClickListener(view -> openDisasmCurrentOffset());
        v.findViewById(R.id.plBtnAddQueue).setOnClickListener(view -> addOffsetToQueue());
        v.findViewById(R.id.plBtnBatchImport).setOnClickListener(view -> openBatchImportDialog());
        v.findViewById(R.id.plBtnClearQueue).setOnClickListener(view -> {
            SharedApkState.clearNativePatchQueue();
            refreshAllSummaries();
            appendConsole("[Queue] Cleared all queued offsets.");
        });
        v.findViewById(R.id.plBtnManageQueue).setOnClickListener(view -> openManageQueueDialog());
        plTvQueueSummary.setOnClickListener(view -> openManageQueueDialog());
        v.findViewById(R.id.plBtnSaveHook).setOnClickListener(view -> saveCurrentOffsetToCustomStore());
        v.findViewById(R.id.plBtnHookPacks).setOnClickListener(view -> openHookPackManagerDialog());
        v.findViewById(R.id.plBtnSafePatchOnly).setOnClickListener(view -> openSafePatchPreviewFlow());
        v.findViewById(R.id.plBtnExportSo).setOnClickListener(view -> exportPatchedStandaloneSo());
        v.findViewById(R.id.plBtnClassicPatcher).setOnClickListener(view -> {
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).openClassicPatcher();
            }
        });

        // Tab 3: Mod Menu Listeners
        plBtnMenuTheme.setOnClickListener(view -> openThemePickerDialog());
        v.findViewById(R.id.plBtnMenuAutoFill).setOnClickListener(view -> runAutoHookDiscovery(false));
        v.findViewById(R.id.plBtnMenuManage).setOnClickListener(view -> openManageMenuSwitchesDialog());
        plTvMenuSwitchesPreview.setOnClickListener(view -> openManageMenuSwitchesDialog());
        v.findViewById(R.id.plBtnBuildModMenu).setOnClickListener(view -> buildFloatingModMenuApk());

        // Tab 4: RAM Lab Listeners
        v.findViewById(R.id.plBtnInjectRamOnly).setOnClickListener(view -> buildRamScannerOnlyApk());
        v.findViewById(R.id.plBtnLaunchFloat).setOnClickListener(view -> launchGameWithFloatingOverlay());
        v.findViewById(R.id.plBtnCalcOffset).setOnClickListener(view -> calculateRuntimeOffset());
        v.findViewById(R.id.plBtnSendCalcToPatcher).setOnClickListener(view -> {
            if (lastCalculatedOffset < 0) calculateRuntimeOffset();
            if (lastCalculatedOffset >= 0) {
                plEtOffset.setText(String.format(Locale.US, "0x%X", lastCalculatedOffset));
                switchProLabTab(1);
                Toast.makeText(getContext(), "Sent 0x" + Long.toHexString(lastCalculatedOffset).toUpperCase(Locale.US) + " to Patcher!", Toast.LENGTH_SHORT).show();
            }
        });

        // Output Buttons
        v.findViewById(R.id.plBtnInstallOut).setOnClickListener(view -> {
            if (lastBuiltApk != null && lastBuiltApk.exists()) {
                FileHelper.installSingleApk(requireContext(), lastBuiltApk);
            }
        });
        v.findViewById(R.id.plBtnShareOut).setOnClickListener(view -> {
            if (lastBuiltApk != null && lastBuiltApk.exists()) {
                FileHelper.shareFile(requireContext(), lastBuiltApk);
            }
        });
        plBtnUninstallOrig.setOnClickListener(view -> {
            String pkg = SharedApkState.getCurrentPackageName();
            if (pkg != null && !pkg.isEmpty()) {
                FileHelper.uninstallPackage(requireContext(), pkg);
            }
        });

        if (!SharedApkState.getModMenuTitle().isEmpty()) {
            plEtMenuTitle.setText(SharedApkState.getModMenuTitle());
        }
        plEtMenuAuthor.setText(SharedApkState.getModMenuAuthor());
        updateThemeButtonLabel();

        refreshTargetAndAnalyze(false);
        return v;
    }

    @Override
    public void onResume() {
        super.onResume();
        refreshTargetAndAnalyze(false);
    }

    private void switchProLabTab(int index) {
        if (plTabs != null && index >= 0 && index < plTabs.getTabCount()) {
            TabLayout.Tab t = plTabs.getTabAt(index);
            if (t != null) t.select();
        }
    }

    private void refreshTargetAndAnalyze(boolean forceReanalyze) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            plTvTarget.setText("Target: Koi APK select nahi hai (Pick APK / Apps tab)");
            plTvProtectionBanner.setText("Engine & Anti-Cheat Guard: Select any APK or installed game.");
            plTvProtectionBanner.setTextColor(ContextCompat.getColor(requireContext(), R.color.text_secondary));
            refreshAllSummaries();
            return;
        }
        String name = SharedApkState.getCurrentApkName();
        String splitTag = SharedApkState.isSplitTarget() ? " [Split]" : "";
        plTvTarget.setText("Target: " + (name != null ? name : target.getName()) + splitTag
                + " (" + FileHelper.formatSize(SharedApkState.getTotalTargetBytes()) + ")");

        GameProtectionAnalyzer.AnalysisReport cached = SharedApkState.getLastProtectionReport();
        if (cached != null && !forceReanalyze) {
            renderProtectionBanner(cached);
            refreshAllSummaries();
            return;
        }

        plTvProtectionBanner.setText("Analyzing Engine, ABIs & Anti-Cheat Protections...");
        executor.execute(() -> {
            try {
                GameProtectionAnalyzer.AnalysisReport rep = GameProtectionAnalyzer.analyze(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles());
                SharedApkState.setLastProtectionReport(rep);
                if (SharedApkState.getSelectedNativeLibPath() == null && !rep.primarySoLibs.isEmpty()) {
                    SharedApkState.setSelectedNativeLibPath(rep.primarySoLibs.get(0));
                }
                runOnUi(() -> {
                    renderProtectionBanner(rep);
                    refreshAllSummaries();
                });
            } catch (Exception e) {
                runOnUi(() -> plTvProtectionBanner.setText("Analyzer note: " + e.getMessage()));
            }
        });
    }

    private void renderProtectionBanner(GameProtectionAnalyzer.AnalysisReport rep) {
        if (getContext() == null) return;
        plTvProtectionBanner.setText(rep.compactBanner());
        int colorRes = R.color.accent_emerald;
        if ("HIGH RISK".equals(rep.riskLevel)) colorRes = R.color.accent_red;
        else if ("CAUTION".equals(rep.riskLevel)) colorRes = R.color.accent_amber;
        plTvProtectionBanner.setTextColor(ContextCompat.getColor(requireContext(), colorRes));
    }

    private void refreshAllSummaries() {
        String lib = SharedApkState.getSelectedNativeLibPath();
        String shortLib = (lib != null && !lib.isEmpty())
                ? (lib.contains("/") ? lib.substring(lib.lastIndexOf('/') + 1) : lib)
                : "Auto";
        plBtnPickLibDump.setText("Lib: " + shortLib);
        plBtnPickLibPatch.setText("Lib: " + shortLib);

        ElfArm64Patcher.NativeScanResult scan = SharedApkState.getLastNativeScan();
        plBtnPickSymbol.setText("ELF Symbols (" + (scan != null ? scan.symbols.size() : 0) + ")");

        List<ElfArm64Patcher.NativePatchRule> q = SharedApkState.getNativePatchQueue();
        StringBuilder sb = new StringBuilder();
        sb.append("Queued .so Offsets: ").append(q.size())
                .append(" | File Edits: ").append(SharedApkState.getPendingEditCount())
                .append(" (Tap to Manage)");
        for (int i = 0; i < q.size(); i++) {
            sb.append("\n  ").append(i + 1).append(". ").append(q.get(i).summary());
        }
        plTvQueueSummary.setText(sb.toString());

        StringBuilder msb = new StringBuilder();
        msb.append("Floating Mod Menu Switches: ").append(q.size()).append(" (Tap to Edit / Auto-Apply)");
        if (q.isEmpty()) {
            msb.append("\n  No switches yet — tap '+ Auto Switches' or add offsets from Dumper/Patcher.");
        } else {
            for (int i = 0; i < q.size(); i++) {
                ElfArm64Patcher.NativePatchRule r = q.get(i);
                msb.append("\n  ").append(i + 1).append(". [")
                        .append(r.autoApply ? "AUTO-ON" : "TOGGLE")
                        .append("] ").append(r.label)
                        .append(" @ 0x").append(Long.toHexString(r.fileOffset).toUpperCase(Locale.US));
            }
        }
        plTvMenuSwitchesPreview.setText(msb.toString());
    }

    // ==================== TAB 1: DUMPER ====================

    private void runNativeSoScan() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        plProgress.setVisibility(View.VISIBLE);
        appendConsole("[Dumper] Scanning ELF64 ARM64 .so libraries & symbols...");
        executor.execute(() -> {
            try {
                ElfArm64Patcher.NativeScanResult res = ElfArm64Patcher.scanNativeAndAssets(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles());
                SharedApkState.setLastNativeScan(res);
                if (!res.arm64Libs.isEmpty()) {
                    String curLib = SharedApkState.getSelectedNativeLibPath();
                    if (curLib == null || !res.arm64Libs.contains(curLib) || ElfArm64Patcher.isSdkOrUtilityLib(curLib)) {
                        SharedApkState.setSelectedNativeLibPath(res.arm64Libs.get(0));
                    }
                }
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    plTvDumperStats.setText("ARM64 .so Libs: " + res.arm64Libs.size()
                            + " | Exported Symbols: " + res.symbols.size()
                            + " | Editable Assets: " + res.editableAssets.size());
                    appendConsole("[Dumper] Found " + res.arm64Libs.size() + " ARM64 .so, " + res.symbols.size() + " symbols.");
                    refreshAllSummaries();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    appendConsole("[Dumper ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Scan failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void openPickNativeLibDialog() {
        ElfArm64Patcher.NativeScanResult scan = SharedApkState.getLastNativeScan();
        if (scan == null || scan.arm64Libs.isEmpty()) {
            runNativeSoScan();
            return;
        }
        String[] libs = scan.arm64Libs.toArray(new String[0]);
        String[] displayLabels = new String[libs.length];
        for (int i = 0; i < libs.length; i++) {
            String lp = libs[i];
            String shortName = lp.contains("/") ? lp.substring(lp.lastIndexOf('/') + 1) : lp;
            long sz = scan.arm64LibSizes.containsKey(lp) ? scan.arm64LibSizes.get(lp) : 0L;
            String tag = (i == 0 && !ElfArm64Patcher.isSdkOrUtilityLib(shortName)) ? " [MAIN]"
                    : (ElfArm64Patcher.isSdkOrUtilityLib(shortName) ? " [SDK/UTIL]" : "");
            displayLabels[i] = shortName + " (" + FileHelper.formatSize(sz) + ")" + tag;
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("Select Target ARM64 .so (" + libs.length + " ranked)")
                .setItems(displayLabels, (d, which) -> {
                    SharedApkState.setSelectedNativeLibPath(libs[which]);
                    refreshAllSummaries();
                    appendConsole("[Lib] Selected: " + displayLabels[which]);
                })
                .show();
    }

    private void runAutoHookDiscovery(boolean openPickerDialog) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        plProgress.setVisibility(View.VISIBLE);
        appendConsole("[AutoHooks] Discovering verified profiles, XREF guards & saved custom hooks...");
        executor.execute(() -> {
            try {
                NativeAutoHookEngine.AutoScanReport rep = NativeAutoHookEngine.autoDiscoverHooks(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentPackageName(), SharedApkState.getLastNativeScan());
                SharedApkState.setLastAutoNativeReport(rep);
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    appendConsole("[AutoHooks] Found " + rep.hooks.size() + " hook(s) (Profile:" + rep.verifiedProfileHits
                            + ", XREF:" + rep.xrefAutoHits + ", Sym:" + rep.symbolAutoHits + ", Custom:" + rep.customCount + ")");
                    if (rep.hooks.isEmpty()) {
                        Toast.makeText(getContext(), "No auto-hooks found — try 'Dump Game Offsets' or 'Unity Metadata'", Toast.LENGTH_LONG).show();
                        return;
                    }
                    if (openPickerDialog) {
                        showAutoHookPicker(rep);
                    } else {
                        int added = 0;
                        for (NativeAutoHookEngine.AutoNativeHook h : rep.hooks) {
                            if (h.selected) {
                                SharedApkState.addOrReplaceNativeRule(h.toPatchRule());
                                added++;
                            }
                        }
                        refreshAllSummaries();
                        Toast.makeText(getContext(), "Added " + added + " auto-discovered switch(es)!", Toast.LENGTH_SHORT).show();
                    }
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "Auto-Find error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void showAutoHookPicker(NativeAutoHookEngine.AutoScanReport rep) {
        List<HookPickerDialog.HookItem> items = new ArrayList<>();
        for (NativeAutoHookEngine.AutoNativeHook h : rep.hooks) {
            String tag = NativeAutoHookEngine.CAT_IMPORTANT.equals(h.category) ? "AUTO"
                    : (NativeAutoHookEngine.CAT_CUSTOM.equals(h.category) ? "CUSTOM" : "EXTRA");
            String shortLib = h.libPath.contains("/") ? h.libPath.substring(h.libPath.lastIndexOf('/') + 1) : h.libPath;
            String header = shortLib + " @ 0x" + Long.toHexString(h.fileOffset).toUpperCase(Locale.US);
            items.add(new HookPickerDialog.HookItem(tag, header, h.title, h.detail, h.selected, h));
        }
        HookPickerDialog.show(
                requireContext(),
                "Auto-Discovered .so Hooks (" + rep.hooks.size() + ")",
                "Selected hooks will be added to Patcher & Mod Menu queue.",
                items,
                "Auto Only",
                (dlg, all, refresh) -> {
                    for (HookPickerDialog.HookItem hi : all) {
                        NativeAutoHookEngine.AutoNativeHook h = (NativeAutoHookEngine.AutoNativeHook) hi.payload;
                        hi.selected = NativeAutoHookEngine.CAT_IMPORTANT.equals(h.category)
                                || NativeAutoHookEngine.CAT_CUSTOM.equals(h.category);
                    }
                    refresh.run();
                },
                "Select All",
                (dlg, all, refresh) -> {
                    for (HookPickerDialog.HookItem hi : all) hi.selected = true;
                    refresh.run();
                },
                (dlg, all, refresh) -> {
                    int cnt = 0;
                    for (HookPickerDialog.HookItem hi : all) {
                        NativeAutoHookEngine.AutoNativeHook h = (NativeAutoHookEngine.AutoNativeHook) hi.payload;
                        h.selected = hi.selected;
                        if (h.selected) {
                            SharedApkState.addOrReplaceNativeRule(h.toPatchRule());
                            cnt++;
                        }
                    }
                    refreshAllSummaries();
                    appendConsole("[Queue+] Synced " + cnt + " auto-hook(s) to Patcher & Mod Menu queue.");
                    Toast.makeText(getContext(), "Added " + cnt + " hook(s) to queue!", Toast.LENGTH_SHORT).show();
                }
        );
    }

    private void runCategorizedOffsetDumper() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        plProgress.setVisibility(View.VISIBLE);
        appendConsole("[Dumper] Categorized offset dump (Player/Gun/Health/Car/Skins/Anti-Cheat)...");
        executor.execute(() -> {
            try {
                ElfArm64Patcher.NativeScanResult scan = SharedApkState.getLastNativeScan();
                if (scan == null) {
                    scan = ElfArm64Patcher.scanNativeAndAssets(requireContext(), target, SharedApkState.getCurrentSplitFiles());
                    SharedApkState.setLastNativeScan(scan);
                }
                if (scan.arm64Libs.isEmpty()) throw new Exception("No ARM64 .so library found in APK");
                String lib = SharedApkState.getSelectedNativeLibPath();
                if (lib == null || !scan.arm64Libs.contains(lib)) {
                    lib = scan.arm64Libs.get(0);
                    SharedApkState.setSelectedNativeLibPath(lib);
                }
                final String libPath = lib;
                byte[] soData = ElfArm64Patcher.readEntryFromBundle(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(), libPath);
                Map<String, List<ElfArm64Patcher.CategorizedOffsetHit>> grouped =
                        ElfArm64Patcher.scanCategorizedOffsets(libPath, soData, scan.symbols);
                String lowerLib = libPath.toLowerCase(Locale.US);
                if (lowerLib.contains("libue4.so") || lowerLib.contains("libunreal.so")) {
                    List<ElfArm64Patcher.CategorizedOffsetHit> ue4Hits =
                            ElfArm64Patcher.scanUe4StaticAnchors(libPath, soData);
                    grouped.put("UE4 Globals (GWorld/GNames)", ue4Hits);
                }
                lastCategorizedDump = grouped;
                lastDumpLibShort = libPath.contains("/") ? libPath.substring(libPath.lastIndexOf('/') + 1) : libPath;
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    refreshAllSummaries();
                    showCategorizedOffsetDialog(libPath, grouped);
                });
            } catch (OutOfMemoryError oom) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    appendConsole("[Dumper OOM] Library too large for device RAM — try AOB Pattern or Custom XREF.");
                    Toast.makeText(getContext(), "Library too big for phone RAM — try smaller .so or AOB scan", Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    appendConsole("[Dumper ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Dump error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void showCategorizedOffsetDialog(
            String libPath, Map<String, List<ElfArm64Patcher.CategorizedOffsetHit>> grouped
    ) {
        List<String> cats = new ArrayList<>(grouped.keySet());
        String[] labels = new String[cats.size()];
        int total = 0;
        for (int i = 0; i < cats.size(); i++) {
            int cnt = grouped.get(cats.get(i)).size();
            total += cnt;
            labels[i] = cats.get(i) + " (" + cnt + ")";
        }
        plTvDumperStats.setText("Dumped " + total + " categorized offsets from " + lastDumpLibShort);
        appendConsole("[Dumper] " + lastDumpLibShort + " -> " + total + " categorized offsets across " + cats.size() + " categories.");

        new AlertDialog.Builder(requireContext())
                .setTitle("Categorized Offsets: " + lastDumpLibShort + " (" + total + ")")
                .setItems(labels, (d, which) -> {
                    String cat = cats.get(which);
                    List<ElfArm64Patcher.CategorizedOffsetHit> hits = grouped.get(cat);
                    if (hits == null || hits.isEmpty()) {
                        Toast.makeText(getContext(), "No offsets in " + cat, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String[] rows = new String[hits.size()];
                    for (int i = 0; i < hits.size(); i++) rows[i] = hits.get(i).displayLine();
                    new AlertDialog.Builder(requireContext())
                            .setTitle(cat + " (" + hits.size() + ") — Tap To Inspect / Patch")
                            .setItems(rows, (d2, idx) -> {
                                ElfArm64Patcher.CategorizedOffsetHit h = hits.get(idx);
                                openPickXrefOrFuncOffset(h.libPath, h.fileOffset, h.funcStartOffset, h.name.replace("\"", ""));
                            })
                            .setNegativeButton("Back", null)
                            .show();
                })
                .setNeutralButton("Export .h / .txt", (d, w) -> openExportDumpsMenu())
                .setNegativeButton("Close", null)
                .show();
    }

    private void openExportDumpsMenu() {
        if (lastCategorizedDump == null) {
            Toast.makeText(getContext(), "Pehle 'Dump Game Offsets' run karein", Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("Export Offset Dump (" + lastDumpLibShort + ")")
                .setItems(new String[]{"Export as C++ Header (.h)", "Export as Readable Report (.txt)"}, (d, which) -> {
                    String content;
                    String fileName;
                    if (which == 0) {
                        content = ElfArm64Patcher.exportOffsetsAsCppHeader(lastDumpLibShort, lastCategorizedDump);
                        fileName = lastDumpLibShort.replace(".so", "") + "_offsets.h";
                    } else {
                        StringBuilder sb = new StringBuilder();
                        sb.append("=== Detor APK Tool v7.2 Offset Dump: ").append(lastDumpLibShort).append(" ===\n\n");
                        for (Map.Entry<String, List<ElfArm64Patcher.CategorizedOffsetHit>> e : lastCategorizedDump.entrySet()) {
                            sb.append("## ").append(e.getKey()).append(" (").append(e.getValue().size()).append(")\n");
                            for (ElfArm64Patcher.CategorizedOffsetHit h : e.getValue()) {
                                sb.append("  ").append(h.displayLine()).append("\n");
                            }
                            sb.append("\n");
                        }
                        content = sb.toString();
                        fileName = lastDumpLibShort.replace(".so", "") + "_offsets.txt";
                    }
                    final String fContent = content;
                    final String fName = fileName;
                    executor.execute(() -> {
                        try {
                            String saved = FileHelper.saveTextToDownloads(requireContext(), fContent, fName, "Dumps");
                            runOnUi(() -> {
                                appendConsole("[Export] Saved: " + saved);
                                Toast.makeText(getContext(), "Saved: " + saved, Toast.LENGTH_LONG).show();
                            });
                        } catch (Exception e) {
                            runOnUi(() -> Toast.makeText(getContext(), "Save error: " + e.getMessage(), Toast.LENGTH_SHORT).show());
                        }
                    });
                })
                .show();
    }

    private void runUnityMetadataParser() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        plProgress.setVisibility(View.VISIBLE);
        appendConsole("[UnityMeta] Parsing global-metadata.dat...");
        executor.execute(() -> {
            try {
                UnityMetadataParser.MetadataReport rep = UnityMetadataParser.parseFromApk(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles());
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    if (rep == null) {
                        Toast.makeText(getContext(), "global-metadata.dat not found (not Unity IL2CPP)", Toast.LENGTH_LONG).show();
                        return;
                    }
                    appendConsole("[UnityMeta] v" + rep.version + " | " + rep.allIdentifiers.size() + " C# identifiers extracted.");
                    showUnityMetadataDialog(rep);
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "Metadata error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void showUnityMetadataDialog(UnityMetadataParser.MetadataReport rep) {
        List<String> cats = new ArrayList<>(rep.categorized.keySet());
        String[] labels = new String[cats.size() + 1];
        labels[0] = "Live Search All (" + rep.allIdentifiers.size() + " C# symbols)";
        for (int i = 0; i < cats.size(); i++) {
            labels[i + 1] = cats.get(i) + " (" + rep.categorized.get(cats.get(i)).size() + ")";
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("Unity global-metadata.dat (v" + rep.version + ")")
                .setItems(labels, (d, which) -> {
                    if (which == 0) {
                        EditText et = new EditText(requireContext());
                        et.setHint("Keyword (e.g. Coins, Health, Ammo, Skin, Speed)");
                        et.setSingleLine(true);
                        LinearLayout box = wrapInput(et);
                        new AlertDialog.Builder(requireContext())
                                .setTitle("Search Unity Metadata")
                                .setView(box)
                                .setPositiveButton("Search", (d2, w2) -> {
                                    String q = et.getText().toString().trim().toLowerCase(Locale.US);
                                    List<String> hits = new ArrayList<>();
                                    for (String id : rep.allIdentifiers) {
                                        if (id.toLowerCase(Locale.US).contains(q)) {
                                            hits.add(id);
                                            if (hits.size() >= 250) break;
                                        }
                                    }
                                    if (hits.isEmpty()) {
                                        Toast.makeText(getContext(), "No hits for: " + q, Toast.LENGTH_SHORT).show();
                                        return;
                                    }
                                    new AlertDialog.Builder(requireContext())
                                            .setTitle("Unity Hits (" + hits.size() + ") — Tap To XREF")
                                            .setItems(hits.toArray(new String[0]), (d3, idx) -> runArm64XrefScan(hits.get(idx)))
                                            .show();
                                })
                                .setNegativeButton("Cancel", null)
                                .show();
                    } else {
                        List<String> list = rep.categorized.get(cats.get(which - 1));
                        if (list == null || list.isEmpty()) return;
                        new AlertDialog.Builder(requireContext())
                                .setTitle(cats.get(which - 1) + " — Tap To XREF")
                                .setItems(list.toArray(new String[0]), (d2, idx) -> runArm64XrefScan(list.get(idx)))
                                .show();
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void openImportDumpCsPrompt() {
        if (!loadedDumpMethods.isEmpty()) {
            new AlertDialog.Builder(requireContext())
                    .setTitle("Unity dump.cs (" + loadedDumpMethods.size() + " methods)")
                    .setItems(new String[]{"Search Loaded dump.cs", "Pick New dump.cs", "Load Local Path (/sdcard/...)"}, (d, w) -> {
                        if (w == 0) openDumpCsSearchDialog();
                        else if (w == 1) dumpCsPicker.launch(new String[]{"*/*"});
                        else promptLocalDumpCs();
                    })
                    .show();
        } else {
            new AlertDialog.Builder(requireContext())
                    .setTitle("Import Unity dump.cs")
                    .setMessage("Il2CppDumper ka dump.cs select karein — saare C# methods ke exact libil2cpp.so offsets searchable ho jayenge.")
                    .setPositiveButton("Pick File", (d, w) -> dumpCsPicker.launch(new String[]{"*/*"}))
                    .setNeutralButton("Local Path", (d, w) -> promptLocalDumpCs())
                    .setNegativeButton("Cancel", null)
                    .show();
        }
    }

    private void promptLocalDumpCs() {
        EditText et = new EditText(requireContext());
        et.setHint("/sdcard/Download/dump.cs");
        et.setSingleLine(true);
        new AlertDialog.Builder(requireContext())
                .setTitle("Local dump.cs Path")
                .setView(wrapInput(et))
                .setPositiveButton("Load", (d, w) -> {
                    String p = et.getText().toString().trim();
                    if (p.isEmpty()) return;
                    executor.execute(() -> {
                        try {
                            String txt = new String(readAllBytes(new File(p)), StandardCharsets.UTF_8);
                            List<Il2cppDumpParser.DumpMethod> parsed = Il2cppDumpParser.parse(txt);
                            runOnUi(() -> {
                                loadedDumpMethods = parsed;
                                appendConsole("[dump.cs] Loaded " + parsed.size() + " method(s).");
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
        et.setHint("Search class/method (e.g. Coins, Gems, Damage, Health)");
        et.setSingleLine(true);
        new AlertDialog.Builder(requireContext())
                .setTitle("Search dump.cs (" + loadedDumpMethods.size() + ")")
                .setView(wrapInput(et))
                .setPositiveButton("Search", (d, w) -> {
                    List<Il2cppDumpParser.DumpMethod> hits = Il2cppDumpParser.filter(loadedDumpMethods, et.getText().toString(), 250);
                    if (hits.isEmpty()) {
                        Toast.makeText(getContext(), "No matches found", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String[] rows = new String[hits.size()];
                    for (int i = 0; i < hits.size(); i++) rows[i] = hits.get(i).displayLine();
                    new AlertDialog.Builder(requireContext())
                            .setTitle("Select Unity Method (" + hits.size() + ")")
                            .setItems(rows, (d2, idx) -> {
                                Il2cppDumpParser.DumpMethod m = hits.get(idx);
                                loadOffsetIntoPatcher("lib/arm64-v8a/libil2cpp.so", m.fileOffset, m.className + "." + m.signature, false);
                                switchProLabTab(1);
                            })
                            .show();
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void openPickNativeSymbolDialog() {
        ElfArm64Patcher.NativeScanResult scan = SharedApkState.getLastNativeScan();
        if (scan == null || scan.symbols.isEmpty()) {
            Toast.makeText(getContext(), "Pehle 'Scan .so Libs' tap karein (stripped libs mein 'String XREF' ya 'Dump Game Offsets' use karein)", Toast.LENGTH_LONG).show();
            return;
        }
        EditText et = new EditText(requireContext());
        et.setHint("Filter symbol (blank = show all)");
        et.setSingleLine(true);
        new AlertDialog.Builder(requireContext())
                .setTitle("ELF64 Symbols (" + scan.symbols.size() + ")")
                .setView(wrapInput(et))
                .setPositiveButton("Show", (d, w) -> {
                    String q = et.getText().toString().trim().toLowerCase(Locale.US);
                    List<ElfArm64Patcher.ElfSymbol> filtered = new ArrayList<>();
                    for (ElfArm64Patcher.ElfSymbol s : scan.symbols) {
                        if (q.isEmpty() || s.name.toLowerCase(Locale.US).contains(q)) {
                            filtered.add(s);
                            if (filtered.size() >= 250) break;
                        }
                    }
                    if (filtered.isEmpty()) {
                        Toast.makeText(getContext(), "No matching symbols", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String[] rows = new String[filtered.size()];
                    for (int i = 0; i < filtered.size(); i++) rows[i] = filtered.get(i).displayLine();
                    new AlertDialog.Builder(requireContext())
                            .setTitle("Pick Symbol (" + filtered.size() + ")")
                            .setItems(rows, (d2, idx) -> {
                                ElfArm64Patcher.ElfSymbol sym = filtered.get(idx);
                                loadOffsetIntoPatcher(sym.libPath, sym.fileOffset, sym.name, true);
                            })
                            .show();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openArm64XrefPrompt() {
        EditText et = new EditText(requireContext());
        et.setHint("Keywords CSV (e.g. coin,gem,fuel,health,adfree,vip)");
        et.setText("coin,gem,fuel,health,vip,pro");
        et.setSingleLine(true);
        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64 String XREF Scanner")
                .setView(wrapInput(et))
                .setPositiveButton("Scan XREF", (d, w) -> runArm64XrefScan(et.getText().toString().trim()))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void runArm64XrefScan(String keywordCsv) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists() || keywordCsv.isEmpty()) return;
        plProgress.setVisibility(View.VISIBLE);
        appendConsole("[XREF] Scanning ARM64 ADRP+ADD references for: " + keywordCsv);
        executor.execute(() -> {
            try {
                ElfArm64Patcher.NativeScanResult scan = SharedApkState.getLastNativeScan();
                if (scan == null) {
                    scan = ElfArm64Patcher.scanNativeAndAssets(requireContext(), target, SharedApkState.getCurrentSplitFiles());
                    SharedApkState.setLastNativeScan(scan);
                }
                String lib = SharedApkState.getSelectedNativeLibPath();
                if (lib == null && !scan.arm64Libs.isEmpty()) {
                    lib = scan.arm64Libs.get(0);
                    SharedApkState.setSelectedNativeLibPath(lib);
                }
                if (lib == null) throw new Exception("No ARM64 .so library found");
                final String libPath = lib;
                byte[] soData = ElfArm64Patcher.readEntryFromBundle(requireContext(), target, SharedApkState.getCurrentSplitFiles(), libPath);
                List<ElfArm64Patcher.StringXrefHit> hits = ElfArm64Patcher.scanStringXrefs(libPath, soData, keywordCsv);
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    if (hits.isEmpty()) {
                        Toast.makeText(getContext(), "No XREF hits for: " + keywordCsv, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String[] rows = new String[hits.size()];
                    for (int i = 0; i < hits.size(); i++) rows[i] = hits.get(i).displayLine();
                    new AlertDialog.Builder(requireContext())
                            .setTitle("XREF Hits (" + hits.size() + ") — Tap To Disasm")
                            .setItems(rows, (d, idx) -> {
                                ElfArm64Patcher.StringXrefHit h = hits.get(idx);
                                openPickXrefOrFuncOffset(h.libPath, h.codeFileOffset, h.funcStartOffset, h.matchedString);
                            })
                            .setNegativeButton("Close", null)
                            .show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "XREF error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void openAobPatternPrompt() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        EditText et = new EditText(requireContext());
        et.setHint("Hex AOB with ?? wildcards (e.g. F4 4F BE A9 ?? ?? ?? 91)");
        et.setSingleLine(true);
        new AlertDialog.Builder(requireContext())
                .setTitle("AOB Hex Pattern Scanner")
                .setView(wrapInput(et))
                .setPositiveButton("Scan AOB", (d, w) -> {
                    String pat = et.getText().toString().trim();
                    if (pat.length() < 4) return;
                    plProgress.setVisibility(View.VISIBLE);
                    executor.execute(() -> {
                        try {
                            ElfArm64Patcher.NativeScanResult scan = SharedApkState.getLastNativeScan();
                            if (scan == null) {
                                scan = ElfArm64Patcher.scanNativeAndAssets(requireContext(), target, SharedApkState.getCurrentSplitFiles());
                                SharedApkState.setLastNativeScan(scan);
                            }
                            String lib = SharedApkState.getSelectedNativeLibPath();
                            if (lib == null && !scan.arm64Libs.isEmpty()) {
                                lib = scan.arm64Libs.get(0);
                                SharedApkState.setSelectedNativeLibPath(lib);
                            }
                            if (lib == null) throw new Exception("No ARM64 .so found");
                            final String libPath = lib;
                            byte[] so = ElfArm64Patcher.readEntryFromBundle(requireContext(), target, SharedApkState.getCurrentSplitFiles(), libPath);
                            List<ElfArm64Patcher.AobHit> hits = ElfArm64Patcher.scanAobPattern(libPath, so, pat, 150);
                            runOnUi(() -> {
                                plProgress.setVisibility(View.GONE);
                                if (hits.isEmpty()) {
                                    Toast.makeText(getContext(), "Pattern not found", Toast.LENGTH_SHORT).show();
                                    return;
                                }
                                String[] rows = new String[hits.size()];
                                for (int i = 0; i < hits.size(); i++) rows[i] = hits.get(i).displayLine();
                                new AlertDialog.Builder(requireContext())
                                        .setTitle("AOB Matches (" + hits.size() + ")")
                                        .setItems(rows, (d2, idx) -> {
                                            ElfArm64Patcher.AobHit h = hits.get(idx);
                                            loadOffsetIntoPatcher(h.libPath, h.fileOffset, "AOB_0x" + Long.toHexString(h.fileOffset).toUpperCase(Locale.US), true);
                                        })
                                        .show();
                            });
                        } catch (Exception e) {
                            runOnUi(() -> {
                                plProgress.setVisibility(View.GONE);
                                Toast.makeText(getContext(), "AOB error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                            });
                        }
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openPickXrefOrFuncOffset(String libPath, long xrefOffset, long funcStartOffset, String label) {
        if (funcStartOffset >= 0 && funcStartOffset != xrefOffset) {
            String[] opts = {
                    String.format(Locale.US, "Load Function Start (0x%X) — Best for Hook/Return Patch", funcStartOffset),
                    String.format(Locale.US, "Load Exact XREF Line (0x%X) — Best for Branch/NOP Patch", xrefOffset)
            };
            new AlertDialog.Builder(requireContext())
                    .setTitle(label)
                    .setItems(opts, (d, which) -> {
                        long chosen = (which == 0) ? funcStartOffset : xrefOffset;
                        loadOffsetIntoPatcher(libPath, chosen, label, true);
                    })
                    .show();
        } else {
            loadOffsetIntoPatcher(libPath, xrefOffset, label, true);
        }
    }

    private void loadOffsetIntoPatcher(String libPath, long fileOffset, String label, boolean openDisasm) {
        SharedApkState.setSelectedNativeLibPath(libPath);
        plEtOffset.setText(String.format(Locale.US, "0x%X", fileOffset));
        if (label != null && !label.trim().isEmpty()) {
            String clean = label.trim();
            if (clean.length() > 38) clean = clean.substring(0, 38);
            plEtPatchLabel.setText(clean);
        }
        refreshAllSummaries();
        appendConsole(String.format(Locale.US, "[Selected] 0x%X (%s)", fileOffset, label));
        if (openDisasm) {
            openDisasmCurrentOffset();
        }
    }

    // ==================== TAB 2: SAFE OFFSET PATCHER ====================

    private void openDisasmCurrentOffset() {
        File target = SharedApkState.getCurrentApkFile();
        String lib = SharedApkState.getSelectedNativeLibPath();
        long off = ElfArm64Patcher.parseHexOffset(plEtOffset.getText().toString());
        if (target == null || lib == null || off < 0) {
            Toast.makeText(getContext(), "Valid APK, .so lib aur hex offset daalein", Toast.LENGTH_SHORT).show();
            return;
        }
        plProgress.setVisibility(View.VISIBLE);
        executor.execute(() -> {
            try {
                byte[] so = ElfArm64Patcher.readEntryFromBundle(requireContext(), target, SharedApkState.getCurrentSplitFiles(), lib);
                if (so == null) throw new Exception("Library not found: " + lib);
                List<ElfArm64Patcher.DisasmLine> lines = ElfArm64Patcher.disassembleWindow(so, off, 8, 18);
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    if (lines.isEmpty()) {
                        Toast.makeText(getContext(), "Offset out of bounds", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String[] rows = new String[lines.size()];
                    for (int i = 0; i < lines.size(); i++) {
                        ElfArm64Patcher.DisasmLine dl = lines.get(i);
                        rows[i] = (dl.fileOffset == (off & ~3L) ? ">> " : "   ") + dl.displayLine(off & ~3L);
                    }
                    new AlertDialog.Builder(requireContext())
                            .setTitle("ARM64 Disasm @ 0x" + Long.toHexString(off).toUpperCase(Locale.US))
                            .setItems(rows, (d, which) -> {
                                ElfArm64Patcher.DisasmLine picked = lines.get(which);
                                plEtOffset.setText(String.format(Locale.US, "0x%X", picked.fileOffset));
                                switchProLabTab(1);
                                Toast.makeText(getContext(), "Loaded 0x" + Long.toHexString(picked.fileOffset).toUpperCase(Locale.US) + " into Patcher!", Toast.LENGTH_SHORT).show();
                            })
                            .setNeutralButton("Open Patcher Tab", (d, w) -> switchProLabTab(1))
                            .setNegativeButton("Close", null)
                            .show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "Disasm error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void openArm64PresetDialog() {
        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64 Patch Presets")
                .setItems(ElfArm64Patcher.PRESET_LABELS, (d, which) -> {
                    selectedPresetKey = ElfArm64Patcher.PRESET_KEYS[which];
                    plBtnArm64Preset.setText("Preset: " + selectedPresetKey);
                    byte[] preset = ElfArm64Patcher.getPresetBytes(selectedPresetKey);
                    if (preset != null) {
                        plEtPatchHex.setText(ElfArm64Patcher.bytesToHex(preset));
                    } else {
                        plEtPatchHex.setText("");
                        plEtPatchHex.requestFocus();
                    }
                })
                .show();
    }

    private void openArm64AsmBuilderDialog() {
        String[] modes = {
                "Return Custom Int32 (MOVZ/MOVK W0 + RET)",
                "Return Custom Float (FMOV S0, W0 + RET)",
                "Unconditional Branch (B targetOffset)",
                "NOP Slide (N x 1F 20 03 D5)"
        };
        new AlertDialog.Builder(requireContext())
                .setTitle("ARM64 Smart ASM Builder")
                .setItems(modes, (d, which) -> {
                    if (which == 0) {
                        EditText et = new EditText(requireContext());
                        et.setHint("Integer (e.g. 9999999)"); et.setText("9999999"); et.setSingleLine(true);
                        new AlertDialog.Builder(requireContext()).setTitle("Return Int32").setView(wrapInput(et))
                                .setPositiveButton("Build Hex", (d2, w2) -> {
                                    try {
                                        int val = Integer.parseInt(et.getText().toString().trim());
                                        String hex = ElfArm64Patcher.bytesToHex(ElfArm64Patcher.encodeReturnInt32(val));
                                        plEtPatchHex.setText(hex);
                                        selectedPresetKey = "RET_INT_" + val;
                                        plBtnArm64Preset.setText("ASM: " + val);
                                    } catch (Exception e) { Toast.makeText(getContext(), "Invalid int", Toast.LENGTH_SHORT).show(); }
                                }).setNegativeButton("Cancel", null).show();
                    } else if (which == 1) {
                        EditText et = new EditText(requireContext());
                        et.setHint("Float (e.g. 9999.0)"); et.setText("9999.0"); et.setSingleLine(true);
                        new AlertDialog.Builder(requireContext()).setTitle("Return Float (S0)").setView(wrapInput(et))
                                .setPositiveButton("Build Hex", (d2, w2) -> {
                                    try {
                                        float val = Float.parseFloat(et.getText().toString().trim());
                                        String hex = ElfArm64Patcher.bytesToHex(ElfArm64Patcher.encodeReturnFloat(val));
                                        plEtPatchHex.setText(hex);
                                        selectedPresetKey = "RET_FLT_" + val;
                                        plBtnArm64Preset.setText("ASM: " + val + "f");
                                    } catch (Exception e) { Toast.makeText(getContext(), "Invalid float", Toast.LENGTH_SHORT).show(); }
                                }).setNegativeButton("Cancel", null).show();
                    } else if (which == 2) {
                        LinearLayout box = new LinearLayout(requireContext());
                        box.setOrientation(LinearLayout.VERTICAL);
                        box.setPadding(48, 18, 48, 8);
                        EditText etFrom = new EditText(requireContext());
                        etFrom.setHint("From Offset (0x...)"); etFrom.setText(plEtOffset.getText().toString().trim()); etFrom.setSingleLine(true);
                        EditText etTo = new EditText(requireContext());
                        etTo.setHint("Target Offset (0x...)"); etTo.setSingleLine(true);
                        box.addView(etFrom); box.addView(etTo);
                        new AlertDialog.Builder(requireContext()).setTitle("Branch B Target").setView(box)
                                .setPositiveButton("Build B", (d2, w2) -> {
                                    long f = ElfArm64Patcher.parseHexOffset(etFrom.getText().toString());
                                    long t = ElfArm64Patcher.parseHexOffset(etTo.getText().toString());
                                    byte[] code = (f >= 0 && t >= 0) ? ElfArm64Patcher.encodeBranch(f, t) : null;
                                    if (code == null) { Toast.makeText(getContext(), "4-byte aligned offsets required", Toast.LENGTH_LONG).show(); return; }
                                    plEtOffset.setText(String.format(Locale.US, "0x%X", f));
                                    plEtPatchHex.setText(ElfArm64Patcher.bytesToHex(code));
                                    selectedPresetKey = String.format(Locale.US, "B_0x%X", t);
                                    plBtnArm64Preset.setText(selectedPresetKey);
                                }).setNegativeButton("Cancel", null).show();
                    } else {
                        EditText et = new EditText(requireContext());
                        et.setHint("NOP count (1..16)"); et.setText("2"); et.setSingleLine(true);
                        new AlertDialog.Builder(requireContext()).setTitle("NOP Slide").setView(wrapInput(et))
                                .setPositiveButton("Build NOPs", (d2, w2) -> {
                                    int n = 1;
                                    try { n = Integer.parseInt(et.getText().toString().trim()); } catch (Exception ignored) {}
                                    plEtPatchHex.setText(ElfArm64Patcher.bytesToHex(ElfArm64Patcher.encodeNopSlide(n)));
                                    selectedPresetKey = "NOP_X" + n;
                                    plBtnArm64Preset.setText("NOP x" + n);
                                }).setNegativeButton("Cancel", null).show();
                    }
                })
                .show();
    }

    private void addOffsetToQueue() {
        File target = SharedApkState.getCurrentApkFile();
        String lib = SharedApkState.getSelectedNativeLibPath();
        if (lib == null || lib.isEmpty()) {
            Toast.makeText(getContext(), "Pehle Dumper mein 'Scan .so Libs' karke library select karein", Toast.LENGTH_LONG).show();
            return;
        }
        long off = ElfArm64Patcher.parseHexOffset(plEtOffset.getText().toString());
        if (off < 64) {
            Toast.makeText(getContext(), "Valid hex offset daalein (e.g. 0x4D1A84)", Toast.LENGTH_SHORT).show();
            return;
        }
        byte[] patchBytes = ElfArm64Patcher.parseHexBytes(plEtPatchHex.getText().toString());
        if (patchBytes == null || patchBytes.length == 0) {
            Toast.makeText(getContext(), "Valid ARM64 hex bytes daalein", Toast.LENGTH_SHORT).show();
            return;
        }
        String label = plEtPatchLabel.getText().toString().trim();
        if (label.isEmpty()) label = selectedPresetKey + " @ 0x" + Long.toHexString(off).toUpperCase(Locale.US);
        boolean wantGuard = plCbOrigGuard != null && plCbOrigGuard.isChecked();

        if (wantGuard && target != null && target.exists()) {
            final String fLabel = label;
            executor.execute(() -> {
                byte[] origGuard = null;
                try {
                    byte[] so = ElfArm64Patcher.readEntryFromBundle(requireContext(), target, SharedApkState.getCurrentSplitFiles(), lib);
                    if (so != null && off + patchBytes.length <= so.length) {
                        origGuard = new byte[patchBytes.length];
                        System.arraycopy(so, (int) off, origGuard, 0, origGuard.length);
                    }
                } catch (Throwable ignored) {}
                ElfArm64Patcher.NativePatchRule rule = new ElfArm64Patcher.NativePatchRule(lib, off, patchBytes, fLabel, origGuard, false);
                SharedApkState.addOrReplaceNativeRule(rule);
                runOnUi(() -> {
                    refreshAllSummaries();
                    appendConsole("[Queue+] " + rule.summary());
                    Toast.makeText(getContext(), "Added with Safe Original-Bytes Guard!", Toast.LENGTH_SHORT).show();
                });
            });
        } else {
            ElfArm64Patcher.NativePatchRule rule = new ElfArm64Patcher.NativePatchRule(lib, off, patchBytes, label, null, false);
            SharedApkState.addOrReplaceNativeRule(rule);
            refreshAllSummaries();
            appendConsole("[Queue+] " + rule.summary());
            Toast.makeText(getContext(), "Added to queue!", Toast.LENGTH_SHORT).show();
        }
    }

    private void openBatchImportDialog() {
        EditText et = new EditText(requireContext());
        et.setTypeface(Typeface.MONOSPACE);
        et.setTextSize(11f);
        et.setGravity(Gravity.TOP | Gravity.START);
        et.setMinLines(6);
        et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        et.setHint("0x4D1A84 = 1F 20 03 D5 // Unlimited Fuel\n0x3F7024 = 35 00 00 14 // Free Gems");
        new AlertDialog.Builder(requireContext())
                .setTitle("Batch Import Offsets (Multi-Line)")
                .setView(wrapInput(et))
                .setPositiveButton("Import All", (d, w) -> {
                    String txt = et.getText().toString();
                    File target = SharedApkState.getCurrentApkFile();
                    String defLib = SharedApkState.getSelectedNativeLibPath();
                    if (defLib == null) defLib = "lib/arm64-v8a/libgame.so";
                    final String fLib = defLib;
                    boolean wantGuard = plCbOrigGuard != null && plCbOrigGuard.isChecked();
                    executor.execute(() -> {
                        byte[] so = null;
                        if (wantGuard && target != null && target.exists()) {
                            try {
                                so = ElfArm64Patcher.readEntryFromBundle(requireContext(), target, SharedApkState.getCurrentSplitFiles(), fLib);
                            } catch (Throwable ignored) {}
                        }
                        List<ElfArm64Patcher.NativePatchRule> parsed = ElfArm64Patcher.parseBatchOffsetScript(txt, fLib, so);
                        for (ElfArm64Patcher.NativePatchRule r : parsed) {
                            SharedApkState.addOrReplaceNativeRule(r);
                        }
                        runOnUi(() -> {
                            refreshAllSummaries();
                            appendConsole("[BatchImport] Added " + parsed.size() + " offset rule(s).");
                            Toast.makeText(getContext(), "Imported " + parsed.size() + " offset(s)!", Toast.LENGTH_SHORT).show();
                        });
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openManageQueueDialog() {
        List<ElfArm64Patcher.NativePatchRule> q = SharedApkState.getNativePatchQueue();
        if (q.isEmpty()) {
            Toast.makeText(getContext(), "Queue khali hai!", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] rows = new String[q.size()];
        for (int i = 0; i < q.size(); i++) rows[i] = (i + 1) + ". " + q.get(i).summary();
        new AlertDialog.Builder(requireContext())
                .setTitle("Manage Queued Offsets (" + q.size() + ")")
                .setItems(rows, (d, idx) -> {
                    ElfArm64Patcher.NativePatchRule r = q.get(idx);
                    new AlertDialog.Builder(requireContext())
                            .setTitle(r.label)
                            .setItems(new String[]{"Load Into Editor", "Rename Label", "Delete From Queue"}, (d2, act) -> {
                                if (act == 0) {
                                    SharedApkState.setSelectedNativeLibPath(r.libPath);
                                    plEtOffset.setText(String.format(Locale.US, "0x%X", r.fileOffset));
                                    plEtPatchLabel.setText(r.label);
                                    plEtPatchHex.setText(ElfArm64Patcher.bytesToHex(r.patchBytes));
                                    q.remove(idx);
                                    refreshAllSummaries();
                                } else if (act == 1) {
                                    promptRenameRule(r);
                                } else {
                                    q.remove(idx);
                                    refreshAllSummaries();
                                }
                            })
                            .show();
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void promptRenameRule(ElfArm64Patcher.NativePatchRule r) {
        EditText et = new EditText(requireContext());
        et.setText(r.label);
        et.setSingleLine(true);
        new AlertDialog.Builder(requireContext())
                .setTitle("Rename Patch / Switch")
                .setView(wrapInput(et))
                .setPositiveButton("Save", (d, w) -> {
                    String n = et.getText().toString().trim();
                    if (!n.isEmpty()) {
                        r.label = n;
                        refreshAllSummaries();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void saveCurrentOffsetToCustomStore() {
        String lib = SharedApkState.getSelectedNativeLibPath();
        String offStr = plEtOffset.getText().toString().trim();
        String hex = plEtPatchHex.getText().toString().trim();
        String name = plEtPatchLabel.getText().toString().trim();
        if (lib == null || offStr.isEmpty() || hex.isEmpty()) {
            Toast.makeText(getContext(), "Lib, offset aur hex daalein", Toast.LENGTH_SHORT).show();
            return;
        }
        if (name.isEmpty()) name = "Hook @ " + offStr;
        String pkg = SharedApkState.getCurrentPackageName();
        if (pkg == null || pkg.isEmpty()) pkg = "*";
        String shortLib = lib.contains("/") ? lib.substring(lib.lastIndexOf('/') + 1) : lib;
        CustomHookStore.SavedCustomHook h = new CustomHookStore.SavedCustomHook(
                "hook_" + System.currentTimeMillis(), name, pkg, shortLib, offStr, hex, true);
        CustomHookStore.addOrUpdateHook(requireContext(), h);
        SharedApkState.setLastAutoNativeReport(null);
        appendConsole("[CustomStore] Saved permanent hook: " + h.displayLine());
        Toast.makeText(getContext(), "Saved to permanent Hook Packs!", Toast.LENGTH_SHORT).show();
    }

    private void openHookPackManagerDialog() {
        List<CustomHookStore.SavedCustomHook> all = CustomHookStore.loadAll(requireContext());
        new AlertDialog.Builder(requireContext())
                .setTitle("Permanent Hook Packs (" + all.size() + " saved)")
                .setItems(new String[]{"Load Saved Hooks Into Queue", "Import Hook Pack (.json)", "Export Hook Pack (.json)"}, (d, w) -> {
                    if (w == 0) {
                        if (all.isEmpty()) { Toast.makeText(getContext(), "No saved hooks yet", Toast.LENGTH_SHORT).show(); return; }
                        int added = 0;
                        ElfArm64Patcher.NativeScanResult scan = SharedApkState.getLastNativeScan();
                        List<String> libs = scan != null ? scan.arm64Libs : new ArrayList<>();
                        for (CustomHookStore.SavedCustomHook h : all) {
                            long off = ElfArm64Patcher.parseHexOffset(h.offsetOrSymbol);
                            byte[] pb = ElfArm64Patcher.parseHexBytes(h.patchHex);
                            if (off >= 64 && pb != null) {
                                String lp = CustomHookStore.normalizeLibPath(h.libName, libs);
                                SharedApkState.addOrReplaceNativeRule(new ElfArm64Patcher.NativePatchRule(lp, off, pb, h.name));
                                added++;
                            }
                        }
                        refreshAllSummaries();
                        Toast.makeText(getContext(), "Loaded " + added + " hook(s) into queue!", Toast.LENGTH_SHORT).show();
                    } else if (w == 1) {
                        hookPackImportPicker.launch(new String[]{"*/*"});
                    } else {
                        executor.execute(() -> {
                            try {
                                String json = CustomHookStore.exportPackJson(requireContext());
                                String saved = FileHelper.saveTextToDownloads(requireContext(), json, "detor_hookpack.json", "HookPacks");
                                runOnUi(() -> Toast.makeText(getContext(), "Exported: " + saved, Toast.LENGTH_LONG).show());
                            } catch (Exception e) {
                                runOnUi(() -> Toast.makeText(getContext(), "Export error: " + e.getMessage(), Toast.LENGTH_SHORT).show());
                            }
                        });
                    }
                })
                .show();
    }

    private void openSafePatchPreviewFlow() {
        File target = SharedApkState.getCurrentApkFile();
        List<ElfArm64Patcher.NativePatchRule> q = SharedApkState.getNativePatchQueue();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        if (q.isEmpty()) {
            Toast.makeText(getContext(), "Pehle kam se kam 1 offset queue mein add karein", Toast.LENGTH_LONG).show();
            return;
        }
        plProgress.setVisibility(View.VISIBLE);
        executor.execute(() -> {
            try {
                final String report = ElfArm64Patcher.buildSafePatchPreviewReport(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(), q);
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    ScrollView sv = new ScrollView(requireContext());
                    TextView tv = new TextView(requireContext());
                    tv.setTypeface(Typeface.MONOSPACE);
                    tv.setTextSize(10.5f);
                    tv.setPadding(36, 20, 36, 16);
                    tv.setTextIsSelectable(true);
                    tv.setText(report);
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
                    plProgress.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "Verify error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void executeSafeOffsetOnlyBuild() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) return;
        boolean quickClone = plCbPatchClone != null && plCbPatchClone.isChecked();
        boolean antiDebug = plCbAntiDebugBypass != null && plCbAntiDebugBypass.isChecked();

        plProgress.setVisibility(View.VISIBLE);
        plLayoutOutput.setVisibility(View.GONE);
        plTvConsole.setText("[SafePatcher v7.2] Patching ONLY queued .so offsets...");

        executor.execute(() -> {
            try {
                DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
                opts.mergeUniversalApk = true;
                opts.killSignature = true;
                opts.stubAdSdks = false;
                opts.neutralizeAdUrls = false;
                opts.disableManifestAds = false;
                opts.removeTelegramPopups = false;
                opts.bypassRootCheck = antiDebug;
                opts.bypassAntiDebug = antiDebug;
                opts.alignAndSign = true;
                opts.nativePatches.addAll(SharedApkState.getNativePatchQueue());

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
                    plProgress.setVisibility(View.GONE);
                    plLayoutOutput.setVisibility(View.VISIBLE);
                    plTvSuccessInfo.setText("Safe Offset APK Ready -> " + saved);
                    plBtnUninstallOrig.setVisibility(quickClone ? View.GONE : View.VISIBLE);
                    appendConsole("[DONE] " + saved);
                    Toast.makeText(getContext(), "Safe Offset APK Built!", Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    appendConsole("[ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Build failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void exportPatchedStandaloneSo() {
        File target = SharedApkState.getCurrentApkFile();
        List<ElfArm64Patcher.NativePatchRule> q = SharedApkState.getNativePatchQueue();
        if (target == null || !target.exists() || q.isEmpty()) {
            Toast.makeText(getContext(), "Select APK & add at least 1 offset first", Toast.LENGTH_SHORT).show();
            return;
        }
        final String libPath = q.get(0).libPath;
        plProgress.setVisibility(View.VISIBLE);
        executor.execute(() -> {
            try {
                byte[] soBytes = ElfArm64Patcher.readEntryFromBundle(requireContext(), target, SharedApkState.getCurrentSplitFiles(), libPath);
                if (soBytes == null) throw new Exception("Library not found: " + libPath);
                List<ElfArm64Patcher.NativePatchRule> matching = new ArrayList<>();
                for (ElfArm64Patcher.NativePatchRule r : q) if (libPath.equals(r.libPath)) matching.add(r);
                List<String> logs = new ArrayList<>();
                int applied = ElfArm64Patcher.applyNativePatchesWithLog(soBytes, matching, logs);
                String shortLib = libPath.contains("/") ? libPath.substring(libPath.lastIndexOf('/') + 1) : libPath;
                File tmp = new File(requireContext().getCacheDir(), "patched_" + shortLib);
                try (FileOutputStream fos = new FileOutputStream(tmp)) { fos.write(soBytes); }
                String saved = FileHelper.saveToDownloads(requireContext(), tmp, shortLib, "PatchedSO");
                tmp.delete();
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    for (String l : logs) appendConsole("[PatchedSO] " + l);
                    appendConsole("[Saved .so] " + saved + " (" + applied + " patch(es))");
                    Toast.makeText(getContext(), "Exported .so: " + saved, Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    Toast.makeText(getContext(), "Export failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    // ==================== TAB 3: FLOATING MOD MENU BUILDER ====================

    private void openThemePickerDialog() {
        new AlertDialog.Builder(requireContext())
                .setTitle("Select Mod Menu Accent Theme")
                .setItems(THEME_NAMES, (d, which) -> {
                    SharedApkState.setModMenuAccentHex(THEME_HEXES[which]);
                    updateThemeButtonLabel();
                    Toast.makeText(getContext(), "Theme: " + THEME_NAMES[which], Toast.LENGTH_SHORT).show();
                })
                .show();
    }

    private void updateThemeButtonLabel() {
        String hex = SharedApkState.getModMenuAccentHex();
        String label = "Emerald";
        for (int i = 0; i < THEME_HEXES.length; i++) {
            if (THEME_HEXES[i].equalsIgnoreCase(hex)) { label = THEME_NAMES[i]; break; }
        }
        plBtnMenuTheme.setText("Theme: " + label);
    }

    private void openManageMenuSwitchesDialog() {
        List<ElfArm64Patcher.NativePatchRule> q = SharedApkState.getNativePatchQueue();
        if (q.isEmpty()) {
            Toast.makeText(getContext(), "No switches yet — tap '+ Auto Switches' first!", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] rows = new String[q.size()];
        for (int i = 0; i < q.size(); i++) {
            ElfArm64Patcher.NativePatchRule r = q.get(i);
            rows[i] = "[" + (r.autoApply ? "AUTO-ON" : "MANUAL") + "] " + r.label
                    + " (0x" + Long.toHexString(r.fileOffset).toUpperCase(Locale.US) + ")";
        }
        new AlertDialog.Builder(requireContext())
                .setTitle("Edit Mod Menu Switches (" + q.size() + ")")
                .setItems(rows, (d, idx) -> {
                    ElfArm64Patcher.NativePatchRule r = q.get(idx);
                    new AlertDialog.Builder(requireContext())
                            .setTitle(r.label)
                            .setItems(new String[]{
                                    r.autoApply ? "Disable Auto-Apply On Launch" : "Enable Auto-Apply On Launch",
                                    "Rename Switch",
                                    "Remove Switch"
                            }, (d2, act) -> {
                                if (act == 0) {
                                    r.autoApply = !r.autoApply;
                                    refreshAllSummaries();
                                } else if (act == 1) {
                                    promptRenameRule(r);
                                } else {
                                    q.remove(idx);
                                    refreshAllSummaries();
                                }
                            })
                            .show();
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void buildFloatingModMenuApk() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        String titleInput = plEtMenuTitle.getText().toString().trim();
        String authorInput = plEtMenuAuthor.getText().toString().trim();
        SharedApkState.setModMenuTitle(titleInput);
        SharedApkState.setModMenuAuthor(authorInput);

        final String menuTitle = titleInput.isEmpty()
                ? ((SharedApkState.getCurrentApkName() != null ? SharedApkState.getCurrentApkName().replace(".apk", "") : "Game") + " Mod Menu")
                : titleInput;
        final String menuAuthor = SharedApkState.getModMenuAuthor();
        final String accentHex = SharedApkState.getModMenuAccentHex();
        final boolean includeRam = plCbMenuIncludeRam.isChecked();
        final boolean noAds = plCbMenuNoAds.isChecked();
        final boolean quickClone = plCbMenuClone.isChecked();

        plProgress.setVisibility(View.VISIBLE);
        plLayoutOutput.setVisibility(View.GONE);
        plTvConsole.setText("[ModMenu Studio v7.2] Building Floating Mod Menu (" + menuTitle + ")...");

        executor.execute(() -> {
            try {
                List<ElfArm64Patcher.NativePatchRule> rules = new ArrayList<>(SharedApkState.getNativePatchQueue());
                if (rules.isEmpty()) {
                    runOnUi(() -> appendConsole("[ModMenu] Auto-discovering game .so switches..."));
                    NativeAutoHookEngine.AutoScanReport rep = NativeAutoHookEngine.autoDiscoverHooks(
                            requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                            SharedApkState.getCurrentPackageName(), SharedApkState.getLastNativeScan());
                    SharedApkState.setLastAutoNativeReport(rep);
                    for (NativeAutoHookEngine.AutoNativeHook ah : rep.hooks) {
                        if (ah.selected) rules.add(ah.toPatchRule());
                    }
                }

                DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
                opts.mergeUniversalApk = true;
                opts.killSignature = true;
                opts.alignAndSign = true;
                opts.injectMemScanner = true;
                opts.buildFloatingModMenu = true;
                opts.modMenuTitle = menuTitle;
                opts.modMenuAuthor = menuAuthor;
                opts.modMenuAccentHex = accentHex;
                opts.modMenuIncludeRamScanner = includeRam;
                opts.stubAdSdks = noAds;
                opts.neutralizeAdUrls = noAds;
                opts.disableManifestAds = noAds;
                opts.removeTelegramPopups = noAds;
                opts.nativePatches.addAll(rules);
                opts.customAssetOverrides.putAll(SharedApkState.getPendingFileOverrides());
                opts.deletedEntryPaths.addAll(SharedApkState.getPendingFileDeletes());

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
                final int cnt = rules.size();
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    plLayoutOutput.setVisibility(View.VISIBLE);
                    plTvSuccessInfo.setText("Mod Menu APK (" + cnt + " switches) -> " + saved);
                    plBtnUninstallOrig.setVisibility(quickClone ? View.GONE : View.VISIBLE);
                    appendConsole("[ModMenu DONE] " + saved);
                    Toast.makeText(getContext(), "Floating Mod Menu Built (" + cnt + " switches)!", Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    appendConsole("[ModMenu ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Build failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    // ==================== TAB 4: RAM LAB ====================

    private void buildRamScannerOnlyApk() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya game select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        boolean quickClone = plCbRamClone != null && plCbRamClone.isChecked();
        plProgress.setVisibility(View.VISIBLE);
        plLayoutOutput.setVisibility(View.GONE);
        plTvConsole.setText("[RAM Lab v7.2] Injecting No-Root libdetormem.so RAM Scanner...");

        executor.execute(() -> {
            try {
                DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
                opts.mergeUniversalApk = true;
                opts.killSignature = true;
                opts.stubAdSdks = false;
                opts.neutralizeAdUrls = false;
                opts.disableManifestAds = false;
                opts.removeTelegramPopups = false;
                opts.alignAndSign = true;
                opts.injectMemScanner = true;
                opts.buildFloatingModMenu = false;

                if (quickClone) {
                    String basePkg = SharedApkState.getCurrentPackageName();
                    if (basePkg != null && !basePkg.isEmpty() && !basePkg.endsWith(".detormod")) {
                        opts.newPackageName = basePkg + ".detormod";
                    }
                }

                File out = ApkRepackerSigner.mergeAndPatchToUniversalApk(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentApkName(), opts,
                        quickClone ? "_ramscan_clone" : "_ramscan",
                        line -> runOnUi(() -> appendConsole(line)));
                lastBuiltApk = out;
                String saved = FileHelper.saveToDownloads(requireContext(), out, out.getName(), "RAMScanner");
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    plLayoutOutput.setVisibility(View.VISIBLE);
                    plTvSuccessInfo.setText("RAM Scanner APK Ready -> " + saved);
                    plBtnUninstallOrig.setVisibility(quickClone ? View.GONE : View.VISIBLE);
                    appendConsole("[RAM Lab DONE] " + saved);
                    Toast.makeText(getContext(), "No-Root RAM Scanner APK Built!", Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    plProgress.setVisibility(View.GONE);
                    appendConsole("[RAM Lab ERROR] " + e.getMessage());
                    Toast.makeText(getContext(), "Build failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void launchGameWithFloatingOverlay() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !Settings.canDrawOverlays(requireContext())) {
            Toast.makeText(getContext(), "Allow 'Display over other apps' permission", Toast.LENGTH_LONG).show();
            startActivity(new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                    Uri.parse("package:" + requireContext().getPackageName())));
            return;
        }
        String pkg = SharedApkState.getCurrentPackageName();
        String name = SharedApkState.getCurrentApkName() != null ? SharedApkState.getCurrentApkName() : "Game";
        Intent svc = new Intent(requireContext(), FloatingToolService.class);
        svc.putExtra(FloatingToolService.EXTRA_TARGET_PKG, pkg != null ? pkg : "");
        svc.putExtra(FloatingToolService.EXTRA_TARGET_NAME, name);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) requireContext().startForegroundService(svc);
        else requireContext().startService(svc);

        if (pkg != null && !pkg.isEmpty()) {
            Intent launch = requireContext().getPackageManager().getLaunchIntentForPackage(pkg);
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(launch);
                Toast.makeText(getContext(), "Launched " + name + " with Floating Bubble!", Toast.LENGTH_SHORT).show();
                return;
            }
        }
        Toast.makeText(getContext(), "Floating Bubble Started! Open any game.", Toast.LENGTH_LONG).show();
    }

    private void calculateRuntimeOffset() {
        long base = ElfArm64Patcher.parseHexOffset(plEtCalcBase.getText().toString());
        long addr = ElfArm64Patcher.parseHexOffset(plEtCalcAddr.getText().toString());
        if (base < 0 || addr < base) {
            plTvCalcResult.setText("Result: Enter valid hex (Addr >= LibBase)");
            lastCalculatedOffset = -1L;
            return;
        }
        lastCalculatedOffset = addr - base;
        String hex = String.format(Locale.US, "0x%X", lastCalculatedOffset);
        plTvCalcResult.setText("Result: " + hex + " (Copied!)");
        try {
            ClipboardManager cm = (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("DetorOffset", hex));
        } catch (Throwable ignored) {}
    }

    // ==================== HELPERS ====================

    private LinearLayout wrapInput(View child) {
        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 20, 48, 8);
        box.addView(child, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        return box;
    }

    private void appendConsole(String line) {
        if (plTvConsole == null) return;
        String cur = plTvConsole.getText().toString();
        if (cur.length() > 8000) cur = cur.substring(cur.length() - 6000);
        plTvConsole.setText(cur + "\n" + line);
    }

    private void runOnUi(Runnable action) {
        if (getActivity() != null && isAdded()) {
            getActivity().runOnUiThread(action);
        }
    }

    private static byte[] readAllBytes(File f) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[32768];
            int len;
            while ((len = fis.read(buf)) > 0) bos.write(buf, 0, len);
        }
        return bos.toByteArray();
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    private void openDeepProtectionReportDialog() {
        GameProtectionAnalyzer.AnalysisReport rep = SharedApkState.getLastProtectionReport();
        if (rep == null) {
            Toast.makeText(getContext(), "Pehle koi APK select karein taaki Deep Protection scan chale", Toast.LENGTH_SHORT).show();
            return;
        }
        ScrollView sv = new ScrollView(requireContext());
        TextView tv = new TextView(requireContext());
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(10.5f);
        tv.setPadding(36, 20, 36, 16);
        tv.setTextIsSelectable(true);
        tv.setText(rep.detailedReport());
        sv.addView(tv);
        new AlertDialog.Builder(requireContext())
                .setTitle("Anti-Cheat & Protection Analyzer (" + rep.riskLevel + ")")
                .setView(sv)
                .setPositiveButton("Close", null)
                .setNeutralButton("Copy Report", (d, w) -> {
                    try {
                        ClipboardManager cm = (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
                        if (cm != null) {
                            cm.setPrimaryClip(ClipData.newPlainText("DetorProtectionReport", rep.detailedReport()));
                            Toast.makeText(getContext(), "Copied protection report!", Toast.LENGTH_SHORT).show();
                        }
                    } catch (Throwable ignored) {}
                })
                .show();
    }

}
