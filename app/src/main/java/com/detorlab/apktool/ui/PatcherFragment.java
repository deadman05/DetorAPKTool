package com.detorlab.apktool.ui;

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
import androidx.fragment.app.Fragment;

import com.detorlab.apktool.R;
import com.detorlab.apktool.SharedApkState;
import com.detorlab.apktool.engine.ApkRepackerSigner;
import com.detorlab.apktool.engine.DexAdPatcher;
import com.detorlab.apktool.engine.InstallResultReceiver;
import com.detorlab.apktool.engine.SplitApkInstaller;
import com.detorlab.apktool.util.FileHelper;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.switchmaterial.SwitchMaterial;

import java.io.File;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class PatcherFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private TextView tvPatchTarget, tvPatchLog, tvPatchSuccessInfo, tvPatchHint;
    private SwitchMaterial swMergeUniversal, swKillSignature, swAdSdks, swAdUrls, swManifestAds, swTelegramPopups;
    private SwitchMaterial swRootBypass, swNoForceUpdate, swSslBypass, swStripAbis, swFlagSecure, swAllowBackup, swDebuggable, swAlignSign;
    private MaterialButton btnRunPatch, btnAntiSplitOnly, btnUninstallOriginal;
    private ProgressBar progressPatch;
    private LinearLayout layoutPatchOutput;

    private File lastPatchedFile;

    private final ActivityResultLauncher<String[]> targetPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                executor.execute(() -> {
                    try {
                        File copied = FileHelper.copyUriToCache(requireContext(), uri, "target.apk");
                        SharedApkState.setCurrentApk(copied, copied.getName());
                        runOnUi(() -> {
                            updateTargetText();
                            appendLog("[Loaded] " + copied.getName() + " (" + FileHelper.formatSize(copied.length()) + ")");
                        });
                    } catch (Exception e) {
                        runOnUi(() -> Toast.makeText(getContext(), "File load error: " + e.getMessage(), Toast.LENGTH_LONG).show());
                    }
                });
            });

    private final ActivityResultLauncher<String[]> directApksInstallerPicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null) return;
                if (!SplitApkInstaller.ensureInstallPermission(requireContext())) {
                    Toast.makeText(getContext(), "Pehle 'Install unknown apps' allow karein, phir dobara tap karein.", Toast.LENGTH_LONG).show();
                    return;
                }
                progressPatch.setVisibility(View.VISIBLE);
                tvPatchLog.setText("[DetorInstaller] Copying selected file for installation...");
                executor.execute(() -> {
                    try {
                        File copied = FileHelper.copyUriToCache(requireContext(), uri, "bundle.apks");
                        SplitApkInstaller.installFile(requireContext(), copied, line -> runOnUi(() -> appendLog(line)));
                        runOnUi(() -> progressPatch.setVisibility(View.GONE));
                    } catch (Exception e) {
                        runOnUi(() -> {
                            progressPatch.setVisibility(View.GONE);
                            appendLog("[ERROR] " + e.getMessage());
                            Toast.makeText(getContext(), "Install failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                        });
                    }
                });
            });

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.fragment_patcher, container, false);

        tvPatchTarget = v.findViewById(R.id.tvPatchTarget);
        tvPatchLog = v.findViewById(R.id.tvPatchLog);
        tvPatchSuccessInfo = v.findViewById(R.id.tvPatchSuccessInfo);
        tvPatchHint = v.findViewById(R.id.tvPatchHint);

        swMergeUniversal = v.findViewById(R.id.swMergeUniversal);
        swKillSignature = v.findViewById(R.id.swKillSignature);
        swAdSdks = v.findViewById(R.id.swAdSdks);
        swAdUrls = v.findViewById(R.id.swAdUrls);
        swManifestAds = v.findViewById(R.id.swManifestAds);
        swTelegramPopups = v.findViewById(R.id.swTelegramPopups);
        swRootBypass = v.findViewById(R.id.swRootBypass);
        swNoForceUpdate = v.findViewById(R.id.swNoForceUpdate);
        swSslBypass = v.findViewById(R.id.swSslBypass);
        swStripAbis = v.findViewById(R.id.swStripAbis);
        swFlagSecure = v.findViewById(R.id.swFlagSecure);
        swAllowBackup = v.findViewById(R.id.swAllowBackup);
        swDebuggable = v.findViewById(R.id.swDebuggable);
        swAlignSign = v.findViewById(R.id.swAlignSign);

        btnRunPatch = v.findViewById(R.id.btnRunPatch);
        btnAntiSplitOnly = v.findViewById(R.id.btnAntiSplitOnly);
        btnUninstallOriginal = v.findViewById(R.id.btnUninstallOriginal);
        progressPatch = v.findViewById(R.id.progressPatch);
        layoutPatchOutput = v.findViewById(R.id.layoutPatchOutput);

        MaterialButton btnPatchPickApk = v.findViewById(R.id.btnPatchPickApk);
        MaterialButton btnDirectInstallApks = v.findViewById(R.id.btnDirectInstallApks);
        MaterialButton btnInstallPatched = v.findViewById(R.id.btnInstallPatched);
        MaterialButton btnSharePatched = v.findViewById(R.id.btnSharePatched);

        InstallResultReceiver.setStatusListener((success, message) ->
                runOnUi(() -> appendLog(message)));

        btnPatchPickApk.setOnClickListener(view -> targetPicker.launch(new String[]{"*/*"}));
        btnDirectInstallApks.setOnClickListener(view -> directApksInstallerPicker.launch(new String[]{"*/*"}));
        btnRunPatch.setOnClickListener(view -> startPipeline(false));
        btnAntiSplitOnly.setOnClickListener(view -> startPipeline(true));
        btnInstallPatched.setOnClickListener(view -> installLastPatched());

        btnSharePatched.setOnClickListener(view -> {
            if (lastPatchedFile != null && lastPatchedFile.exists()) {
                FileHelper.shareFile(requireContext(), lastPatchedFile);
            }
        });

        btnUninstallOriginal.setOnClickListener(view -> {
            String pkg = SharedApkState.getCurrentPackageName();
            if (pkg != null && !pkg.isEmpty()) {
                FileHelper.uninstallPackage(requireContext(), pkg);
            }
        });

        updateTargetText();
        return v;
    }

    private void updateTargetText() {
        File f = SharedApkState.getCurrentApkFile();
        if (f != null && f.exists()) {
            List<File> splits = SharedApkState.getCurrentSplitFiles();
            if (!splits.isEmpty()) {
                tvPatchTarget.setText("Target Split App: " + SharedApkState.getCurrentApkName()
                        + " (" + (splits.size() + 1) + " APKs • " + FileHelper.formatSize(SharedApkState.getTotalTargetBytes()) + ")");
            } else if (FileHelper.isBundleExtension(f.getName())) {
                tvPatchTarget.setText("Target Bundle: " + SharedApkState.getCurrentApkName()
                        + " (" + FileHelper.formatSize(f.length()) + ")");
            } else {
                tvPatchTarget.setText("Target APK: " + SharedApkState.getCurrentApkName()
                        + " (" + FileHelper.formatSize(f.length()) + ")");
            }
        } else {
            tvPatchTarget.setText("Target: Koi file selected nahi hai");
        }
    }

    private void startPipeline(boolean antiSplitOnly) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK ya Split App select karein", Toast.LENGTH_SHORT).show();
            return;
        }

        List<File> splits = SharedApkState.getCurrentSplitFiles();
        boolean isSplitTarget = !splits.isEmpty() || FileHelper.isBundleExtension(target.getName());

        DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
        if (antiSplitOnly) {
            opts.mergeUniversalApk = true;
            opts.killSignature = swKillSignature.isChecked();
            opts.stubAdSdks = false;
            opts.neutralizeAdUrls = false;
            opts.disableManifestAds = false;
            opts.removeTelegramPopups = false;
            opts.bypassRootCheck = false;
            opts.disableForceUpdate = false;
            opts.bypassSslPinning = false;
            opts.stripUnusedAbis = false;
            opts.bypassFlagSecure = false;
            opts.forceAllowBackup = false;
            opts.forceDebuggable = false;
            opts.alignAndSign = true;
        } else {
            opts.mergeUniversalApk = swMergeUniversal.isChecked();
            opts.killSignature = swKillSignature.isChecked();
            opts.stubAdSdks = swAdSdks.isChecked();
            opts.neutralizeAdUrls = swAdUrls.isChecked();
            opts.disableManifestAds = swManifestAds.isChecked();
            opts.removeTelegramPopups = swTelegramPopups.isChecked();
            opts.bypassRootCheck = swRootBypass.isChecked();
            opts.disableForceUpdate = swNoForceUpdate.isChecked();
            opts.bypassSslPinning = swSslBypass.isChecked();
            opts.stripUnusedAbis = swStripAbis.isChecked();
            opts.bypassFlagSecure = swFlagSecure.isChecked();
            opts.forceAllowBackup = swAllowBackup.isChecked();
            opts.forceDebuggable = swDebuggable.isChecked();
            opts.alignAndSign = swAlignSign.isChecked();
        }

        btnRunPatch.setEnabled(false);
        btnAntiSplitOnly.setEnabled(false);
        progressPatch.setVisibility(View.VISIBLE);
        layoutPatchOutput.setVisibility(View.GONE);
        tvPatchLog.setText("[DetorPatcher v4.3.2 Ultra] Starting "
                + (antiSplitOnly ? "Anti-Split Universal Merge..." : "Full Patch Pipeline..."));

        executor.execute(() -> {
            try {
                File outFile;
                String folder;
                if (isSplitTarget && !opts.mergeUniversalApk && !antiSplitOnly) {
                    outFile = ApkRepackerSigner.patchAndSignSplitBundle(
                            requireContext(), target, splits, SharedApkState.getCurrentApkName(),
                            opts, line -> runOnUi(() -> appendLog(line)));
                    folder = "Patched";
                } else {
                    String suffix = antiSplitOnly ? "_antisplit_universal" : "_detor_universal";
                    outFile = ApkRepackerSigner.mergeAndPatchToUniversalApk(
                            requireContext(), target, splits, SharedApkState.getCurrentApkName(),
                            opts, suffix, line -> runOnUi(() -> appendLog(line)));
                    folder = antiSplitOnly ? "Universal" : "Patched";
                }
                lastPatchedFile = outFile;

                String savedLoc = FileHelper.saveToDownloads(requireContext(), outFile, outFile.getName(), folder);
                String pkg = SharedApkState.getCurrentPackageName();
                boolean origInstalled = pkg != null && FileHelper.isPackageInstalled(requireContext(), pkg);
                boolean isSingleApk = outFile.getName().endsWith(".apk");

                runOnUi(() -> {
                    appendLog("[Saved] " + savedLoc);
                    progressPatch.setVisibility(View.GONE);
                    btnRunPatch.setEnabled(true);
                    btnAntiSplitOnly.setEnabled(true);
                    layoutPatchOutput.setVisibility(View.VISIBLE);
                    tvPatchSuccessInfo.setText("Saved -> " + savedLoc);
                    tvPatchHint.setText(isSingleApk
                            ? "Universal Standalone .APK ready! Ise kisi bhi doosre phone par bhej kar direct tap karke install kar sakte ho."
                            : "Split .APKS bundle ready. Direct install ke liye neeche Install button tap karein.");
                    btnUninstallOriginal.setVisibility(origInstalled ? View.VISIBLE : View.GONE);
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    appendLog("[ERROR] " + e.getMessage());
                    progressPatch.setVisibility(View.GONE);
                    btnRunPatch.setEnabled(true);
                    btnAntiSplitOnly.setEnabled(true);
                    Toast.makeText(getContext(), "Failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void installLastPatched() {
        if (lastPatchedFile == null || !lastPatchedFile.exists()) return;
        if (!SplitApkInstaller.ensureInstallPermission(requireContext())) {
            Toast.makeText(getContext(), "Pehle 'Install unknown apps' allow karein, phir dobara tap karein.", Toast.LENGTH_LONG).show();
            return;
        }

        if (FileHelper.isBundleExtension(lastPatchedFile.getName())) {
            progressPatch.setVisibility(View.VISIBLE);
            executor.execute(() -> {
                try {
                    SplitApkInstaller.installFile(requireContext(), lastPatchedFile, line -> runOnUi(() -> appendLog(line)));
                    runOnUi(() -> progressPatch.setVisibility(View.GONE));
                } catch (Exception e) {
                    runOnUi(() -> {
                        progressPatch.setVisibility(View.GONE);
                        appendLog("[Installer ERROR] " + e.getMessage());
                        Toast.makeText(getContext(), "Install error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                    });
                }
            });
        } else {
            FileHelper.installSingleApk(requireContext(), lastPatchedFile);
        }
    }

    private void appendLog(String line) {
        tvPatchLog.append("\n" + line);
    }

    private void runOnUi(Runnable action) {
        if (getActivity() != null && isAdded()) getActivity().runOnUiThread(action);
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        InstallResultReceiver.setStatusListener(null);
        executor.shutdownNow();
    }
}
