package com.detorlab.apktool.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;

import com.detorlab.apktool.R;
import com.detorlab.apktool.SharedApkState;
import com.detorlab.apktool.engine.ApkRepackerSigner;
import com.detorlab.apktool.model.ApkEntryInfo;
import com.detorlab.apktool.model.ScanReport;
import com.detorlab.apktool.util.FileHelper;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.tabs.TabLayout;

import java.io.File;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class InspectorFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private TextView tvInspectorFile, tvInspectorOutput;
    private EditText etInspectorSearch;
    private TabLayout inspectorTabs;
    private String currentFullText = "";

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.fragment_inspector, container, false);

        tvInspectorFile = v.findViewById(R.id.tvInspectorFile);
        tvInspectorOutput = v.findViewById(R.id.tvInspectorOutput);
        etInspectorSearch = v.findViewById(R.id.etInspectorSearch);
        inspectorTabs = v.findViewById(R.id.inspectorTabs);
        MaterialButton btnCopyInspector = v.findViewById(R.id.btnCopyInspector);
        MaterialButton btnDumpInspector = v.findViewById(R.id.btnDumpInspector);
        MaterialButton btnQuickResign = v.findViewById(R.id.btnQuickResign);

        inspectorTabs.addTab(inspectorTabs.newTab().setText("Manifest"));
        inspectorTabs.addTab(inspectorTabs.newTab().setText("Files"));
        inspectorTabs.addTab(inspectorTabs.newTab().setText("URLs"));
        inspectorTabs.addTab(inspectorTabs.newTab().setText("DEX"));

        inspectorTabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override public void onTabSelected(TabLayout.Tab tab) { renderTab(tab.getPosition()); }
            @Override public void onTabUnselected(TabLayout.Tab tab) {}
            @Override public void onTabReselected(TabLayout.Tab tab) { renderTab(tab.getPosition()); }
        });

        etInspectorSearch.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                applyFilter(s.toString());
            }
            @Override public void afterTextChanged(Editable s) {}
        });

        btnCopyInspector.setOnClickListener(view -> {
            ClipboardManager cm = (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("DetorInspector", tvInspectorOutput.getText()));
                Toast.makeText(getContext(), "Copied to clipboard", Toast.LENGTH_SHORT).show();
            }
        });

        
        btnDumpInspector.setOnClickListener(view -> {
            String txt = tvInspectorOutput.getText().toString();
            if (txt.isEmpty()) return;
            int tabIdx = inspectorTabs.getSelectedTabPosition();
            String ext = (tabIdx == 0) ? "_AndroidManifest.xml" : (tabIdx == 1 ? "_files.txt" : (tabIdx == 2 ? "_urls.txt" : "_dex_classes.txt"));
            String base = SharedApkState.getCurrentApkName() != null ? SharedApkState.getCurrentApkName() : "apk";
            executor.execute(() -> {
                try {
                    String saved = FileHelper.saveTextToDownloads(requireContext(), txt, base + ext, "Dumps");
                    if (getActivity() != null) {
                        getActivity().runOnUiThread(() ->
                                Toast.makeText(getContext(), "Saved: " + saved, Toast.LENGTH_LONG).show());
                    }
                } catch (Exception e) {
                    if (getActivity() != null) {
                        getActivity().runOnUiThread(() ->
                                Toast.makeText(getContext(), "Save error: " + e.getMessage(), Toast.LENGTH_SHORT).show());
                    }
                }
            });
        });

        btnQuickResign.setOnClickListener(view -> resignCurrentApk());

        ScanReport report = SharedApkState.getLatestReport();
        if (report != null) {
            tvInspectorFile.setText("Inspecting: " + report.displayName);
            renderTab(0);
        }

        return v;
    }

    private void renderTab(int pos) {
        ScanReport r = SharedApkState.getLatestReport();
        if (r == null) return;

        if (pos == 0) {
            currentFullText = r.decodedManifest.isEmpty() ? "Manifest decode unavailable." : r.decodedManifest;
        } else if (pos == 1) {
            StringBuilder sb = new StringBuilder();
            sb.append("Total ZIP Entries: ").append(r.zipEntries.size())
                    .append(" (Sorted largest first)\n----------------------------------------\n");
            int limit = Math.min(r.zipEntries.size(), 500);
            for (int i = 0; i < limit; i++) {
                ApkEntryInfo e = r.zipEntries.get(i);
                sb.append(String.format(Locale.US, "%-10s %-7s %s\n",
                        FileHelper.formatSize(e.uncompressedSize),
                        e.stored ? "STORED" : "DEFLAT",
                        e.path));
            }
            if (r.zipEntries.size() > limit) {
                sb.append("\n... and ").append(r.zipEntries.size() - limit).append(" more files");
            }
            currentFullText = sb.toString();
        } else if (pos == 2) {
            StringBuilder sb = new StringBuilder();
            sb.append("Telegram Links (").append(r.telegramLinks.size()).append("):\n");
            for (String tg : r.telegramLinks) sb.append("  ").append(tg).append("\n");
            sb.append("\nExtracted HTTP/HTTPS Endpoints (").append(r.extractedUrls.size()).append("):\n");
            for (String u : r.extractedUrls) sb.append("  ").append(u).append("\n");
            currentFullText = sb.toString();
        } else {
            StringBuilder sb = new StringBuilder();
            sb.append("Indexed DEX Classes: ").append(r.dexClassNames.size())
                    .append(" (Use search box above to filter)\n----------------------------------------\n");
            for (String cls : r.dexClassNames) {
                sb.append(cls).append("\n");
            }
            currentFullText = sb.toString();
        }

        applyFilter(etInspectorSearch.getText().toString());
    }

    private void applyFilter(String query) {
        String q = query.trim().toLowerCase(Locale.US);
        if (q.isEmpty()) {
            tvInspectorOutput.setText(currentFullText);
            return;
        }
        StringBuilder filtered = new StringBuilder();
        int matches = 0;
        for (String line : currentFullText.split("\n")) {
            if (line.toLowerCase(Locale.US).contains(q)) {
                filtered.append(line).append("\n");
                matches++;
                if (matches >= 600) {
                    filtered.append("... (showing first 600 matching lines)");
                    break;
                }
            }
        }
        tvInspectorOutput.setText(matches == 0 ? "No matches for: " + query : filtered.toString().trim());
    }

    private void resignCurrentApk() {
        File file = SharedApkState.getCurrentApkFile();
        if (file == null || !file.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(getContext(), "Aligning & Re-signing APK...", Toast.LENGTH_SHORT).show();
        executor.execute(() -> {
            try {
                File signed = ApkRepackerSigner.quickResignOnly(requireContext(), file);
                String saved = FileHelper.saveToDownloads(requireContext(), signed, signed.getName(), "Resigned");
                if (getActivity() != null) {
                    getActivity().runOnUiThread(() ->
                            Toast.makeText(getContext(), "Saved: " + saved, Toast.LENGTH_LONG).show());
                }
            } catch (Exception e) {
                if (getActivity() != null) {
                    getActivity().runOnUiThread(() ->
                            Toast.makeText(getContext(), "Re-sign failed: " + e.getMessage(), Toast.LENGTH_LONG).show());
                }
            }
        });
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }
}
