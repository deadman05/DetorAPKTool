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
import com.detorlab.apktool.util.FileHelper;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.switchmaterial.SwitchMaterial;

import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class PatcherFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private TextView tvPatchTarget, tvPatchLog, tvPatchSuccessInfo;
    private SwitchMaterial swAdSdks, swAdUrls, swTelegramPopups, swAlignSign;
    private MaterialButton btnRunPatch;
    private ProgressBar progressPatch;
    private LinearLayout layoutPatchOutput;

    private File lastPatchedFile;

    private final ActivityResultLauncher<String[]> apkPicker =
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

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.fragment_patcher, container, false);

        tvPatchTarget = v.findViewById(R.id.tvPatchTarget);
        tvPatchLog = v.findViewById(R.id.tvPatchLog);
        tvPatchSuccessInfo = v.findViewById(R.id.tvPatchSuccessInfo);
        swAdSdks = v.findViewById(R.id.swAdSdks);
        swAdUrls = v.findViewById(R.id.swAdUrls);
        swTelegramPopups = v.findViewById(R.id.swTelegramPopups);
        swAlignSign = v.findViewById(R.id.swAlignSign);
        btnRunPatch = v.findViewById(R.id.btnRunPatch);
        progressPatch = v.findViewById(R.id.progressPatch);
        layoutPatchOutput = v.findViewById(R.id.layoutPatchOutput);

        MaterialButton btnPatchPickApk = v.findViewById(R.id.btnPatchPickApk);
        MaterialButton btnInstallPatched = v.findViewById(R.id.btnInstallPatched);
        MaterialButton btnSharePatched = v.findViewById(R.id.btnSharePatched);

        btnPatchPickApk.setOnClickListener(view -> apkPicker.launch(new String[]{
                "application/vnd.android.package-archive", "application/octet-stream", "*/*"
        }));

        btnRunPatch.setOnClickListener(view -> startPatching());

        btnInstallPatched.setOnClickListener(view -> {
            if (lastPatchedFile != null && lastPatchedFile.exists()) {
                FileHelper.installApk(requireContext(), lastPatchedFile);
            }
        });

        btnSharePatched.setOnClickListener(view -> {
            if (lastPatchedFile != null && lastPatchedFile.exists()) {
                FileHelper.shareApk(requireContext(), lastPatchedFile);
            }
        });

        updateTargetText();
        return v;
    }

    private void updateTargetText() {
        File f = SharedApkState.getCurrentApkFile();
        if (f != null && f.exists()) {
            tvPatchTarget.setText("Target APK: " + SharedApkState.getCurrentApkName()
                    + " (" + FileHelper.formatSize(f.length()) + ")");
        } else {
            tvPatchTarget.setText("Target APK: Koi file selected nahi hai");
        }
    }

    private void startPatching() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }

        DexAdPatcher.PatchOptions opts = new DexAdPatcher.PatchOptions();
        opts.stubAdSdks = swAdSdks.isChecked();
        opts.neutralizeAdUrls = swAdUrls.isChecked();
        opts.removeTelegramPopups = swTelegramPopups.isChecked();
        opts.alignAndSign = swAlignSign.isChecked();

        btnRunPatch.setEnabled(false);
        progressPatch.setVisibility(View.VISIBLE);
        layoutPatchOutput.setVisibility(View.GONE);
        tvPatchLog.setText("[DetorPatcher v1.1] Starting patch pipeline...");

        executor.execute(() -> {
            try {
                File patched = ApkRepackerSigner.patchAndSignApk(
                        requireContext(), target, opts, line -> runOnUi(() -> appendLog(line)));
                lastPatchedFile = patched;

                String savedLoc = FileHelper.saveToDownloads(
                        requireContext(), patched, patched.getName(), "Patched");
                runOnUi(() -> {
                    appendLog("[Saved] " + savedLoc);
                    progressPatch.setVisibility(View.GONE);
                    btnRunPatch.setEnabled(true);
                    layoutPatchOutput.setVisibility(View.VISIBLE);
                    tvPatchSuccessInfo.setText("Patched APK Saved -> " + savedLoc);
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    appendLog("[ERROR] " + e.getMessage());
                    progressPatch.setVisibility(View.GONE);
                    btnRunPatch.setEnabled(true);
                    Toast.makeText(getContext(), "Patching failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void appendLog(String line) {
        tvPatchLog.append("\n" + line);
    }

    private void runOnUi(Runnable action) {
        if (getActivity() != null && isAdded()) {
            getActivity().runOnUiThread(action);
        }
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }
}
