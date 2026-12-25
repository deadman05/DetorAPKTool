package com.detorlab.apktool.ui;

import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.os.Bundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.detorlab.apktool.R;
import com.detorlab.apktool.SharedApkState;
import com.detorlab.apktool.engine.ApkRepackerSigner;
import com.detorlab.apktool.engine.DexAdPatcher;
import com.detorlab.apktool.engine.ElfArm64Patcher;
import com.detorlab.apktool.model.ApkEntryInfo;
import com.detorlab.apktool.model.ScanReport;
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
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class InspectorFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private TextView tvInspectorFile, tvInspectorOutput, tvExplorerHint;
    private EditText etInspectorSearch;
    private TabLayout inspectorTabs;
    private LinearLayout layoutExplorerBar;
    private ListView lvInspectorFiles;
    private ScrollView scrollInspectorText;
    private MaterialButton btnBuildExplorerEdits;

    private String currentFullText = "";
    private List<ApkEntryInfo> allEntries = new ArrayList<>();
    private final List<ApkEntryInfo> filteredEntries = new ArrayList<>();
    private File loadedEntriesApk = null;
    private String pendingReplacePath = null;

    private final ActivityResultLauncher<String[]> replaceFilePicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null || getContext() == null || pendingReplacePath == null) return;
                final String targetPath = pendingReplacePath;
                try {
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    try (InputStream is = requireContext().getContentResolver().openInputStream(uri)) {
                        if (is == null) throw new java.io.IOException("Cannot open file");
                        byte[] buf = new byte[32768];
                        int len;
                        while ((len = is.read(buf)) > 0) bos.write(buf, 0, len);
                    }
                    byte[] bytes = bos.toByteArray();
                    SharedApkState.putPendingFileOverride(targetPath, bytes);
                    refreshExplorerList();
                    Toast.makeText(getContext(), "Queued file: " + targetPath + " (" + FileHelper.formatSize(bytes.length) + ")", Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    Toast.makeText(getContext(), "Picker blocked — try Local Path option: " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            });

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.fragment_inspector, container, false);

        tvInspectorFile = v.findViewById(R.id.tvInspectorFile);
        tvInspectorOutput = v.findViewById(R.id.tvInspectorOutput);
        tvExplorerHint = v.findViewById(R.id.tvExplorerHint);
        etInspectorSearch = v.findViewById(R.id.etInspectorSearch);
        inspectorTabs = v.findViewById(R.id.inspectorTabs);
        layoutExplorerBar = v.findViewById(R.id.layoutExplorerBar);
        lvInspectorFiles = v.findViewById(R.id.lvInspectorFiles);
        scrollInspectorText = v.findViewById(R.id.scrollInspectorText);
        btnBuildExplorerEdits = v.findViewById(R.id.btnBuildExplorerEdits);

        MaterialButton btnCopyInspector = v.findViewById(R.id.btnCopyInspector);
        MaterialButton btnDumpInspector = v.findViewById(R.id.btnDumpInspector);
        MaterialButton btnQuickResign = v.findViewById(R.id.btnQuickResign);
        MaterialButton btnAddNewApkFile = v.findViewById(R.id.btnAddNewApkFile);

        inspectorTabs.addTab(inspectorTabs.newTab().setText("Files"));
        inspectorTabs.addTab(inspectorTabs.newTab().setText("Manifest"));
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
                if (inspectorTabs.getSelectedTabPosition() == 0) {
                    refreshExplorerList();
                } else {
                    applyFilter(s.toString());
                }
            }
            @Override public void afterTextChanged(Editable s) {}
        });

        lvInspectorFiles.setOnItemClickListener((parent, view, position, id) -> {
            if (position >= 0 && position < filteredEntries.size()) {
                openEntryActionsDialog(filteredEntries.get(position));
            }
        });

        btnAddNewApkFile.setOnClickListener(view -> openAddNewFileDialog());
        btnBuildExplorerEdits.setOnClickListener(view -> buildExplorerEditedApk());

        btnCopyInspector.setOnClickListener(view -> {
            ClipboardManager cm = (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("DetorInspector", tvInspectorOutput.getText()));
                Toast.makeText(getContext(), "Copied to clipboard", Toast.LENGTH_SHORT).show();
            }
        });

        btnDumpInspector.setOnClickListener(view -> {
            String txt = (inspectorTabs.getSelectedTabPosition() == 0)
                    ? buildFileListSummaryText()
                    : tvInspectorOutput.getText().toString();
            if (txt.isEmpty()) return;
            int tabIdx = inspectorTabs.getSelectedTabPosition();
            String ext = (tabIdx == 0) ? "_files.txt" : (tabIdx == 1 ? "_AndroidManifest.xml" : (tabIdx == 2 ? "_urls.txt" : "_dex_classes.txt"));
            String base = SharedApkState.getCurrentApkName() != null ? SharedApkState.getCurrentApkName() : "apk";
            executor.execute(() -> {
                try {
                    String saved = FileHelper.saveTextToDownloads(requireContext(), txt, base + ext, "Dumps");
                    runOnUi(() -> Toast.makeText(getContext(), "Saved: " + saved, Toast.LENGTH_LONG).show());
                } catch (Exception e) {
                    runOnUi(() -> Toast.makeText(getContext(), "Save error: " + e.getMessage(), Toast.LENGTH_SHORT).show());
                }
            });
        });

        btnQuickResign.setOnClickListener(view -> resignCurrentApk());

        updateHeaderAndLoad();
        return v;
    }

    @Override
    public void onResume() {
        super.onResume();
        updateHeaderAndLoad();
    }

    private void updateHeaderAndLoad() {
        File cur = SharedApkState.getCurrentApkFile();
        String name = SharedApkState.getCurrentApkName();
        if (cur != null && cur.exists()) {
            tvInspectorFile.setText("Explorer: " + (name != null ? name : cur.getName()));
        } else {
            tvInspectorFile.setText("APK Explorer: Select an APK first");
        }
        renderTab(inspectorTabs.getSelectedTabPosition());
    }

    private void renderTab(int pos) {
        boolean isFiles = (pos == 0);
        layoutExplorerBar.setVisibility(isFiles ? View.VISIBLE : View.GONE);
        lvInspectorFiles.setVisibility(isFiles ? View.VISIBLE : View.GONE);
        scrollInspectorText.setVisibility(isFiles ? View.GONE : View.VISIBLE);

        if (isFiles) {
            ensureEntriesLoaded();
            return;
        }

        ScanReport r = SharedApkState.getLatestReport();
        if (r == null) {
            currentFullText = "Manifest / URLs / DEX ke liye Scanner tab mein APK scan karein.\nFiles tab bina scan kiye bhi direct chalta hai!";
            tvInspectorOutput.setText(currentFullText);
            return;
        }

        if (pos == 1) {
            currentFullText = r.decodedManifest.isEmpty() ? "Manifest decode unavailable." : r.decodedManifest;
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

    private void ensureEntriesLoaded() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            allEntries = new ArrayList<>();
            refreshExplorerList();
            return;
        }
        if (target.equals(loadedEntriesApk) && !allEntries.isEmpty()) {
            refreshExplorerList();
            return;
        }
        tvExplorerHint.setText("Loading APK file tree...");
        executor.execute(() -> {
            try {
                List<ApkEntryInfo> entries = ElfArm64Patcher.listAllEntries(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles());
                runOnUi(() -> {
                    loadedEntriesApk = target;
                    allEntries = entries;
                    refreshExplorerList();
                });
            } catch (Exception e) {
                runOnUi(() -> tvExplorerHint.setText("Load error: " + e.getMessage()));
            }
        });
    }

    private void refreshExplorerList() {
        if (getContext() == null) return;
        Map<String, byte[]> overrides = SharedApkState.getPendingFileOverrides();
        Set<String> deletes = SharedApkState.getPendingFileDeletes();
        int pendingCount = SharedApkState.getPendingEditCount();
        btnBuildExplorerEdits.setText("Build Edits (" + pendingCount + ")");

        String q = etInspectorSearch.getText().toString().trim().toLowerCase(Locale.US);
        filteredEntries.clear();

        for (Map.Entry<String, byte[]> ov : overrides.entrySet()) {
            String p = ov.getKey();
            boolean existsInOrig = false;
            for (ApkEntryInfo e : allEntries) {
                if (e.path.equals(p)) { existsInOrig = true; break; }
            }
            if (!existsInOrig && (q.isEmpty() || p.toLowerCase(Locale.US).contains(q))) {
                filteredEntries.add(new ApkEntryInfo(p, ov.getValue().length, ov.getValue().length, false));
            }
        }

        int cap = 800;
        for (ApkEntryInfo e : allEntries) {
            if (q.isEmpty() || e.path.toLowerCase(Locale.US).contains(q)) {
                filteredEntries.add(e);
                if (filteredEntries.size() >= cap) break;
            }
        }

        tvExplorerHint.setText("Showing " + filteredEntries.size() + " / " + allEntries.size()
                + " files | Queued edits: " + overrides.size() + " | Deletes: " + deletes.size()
                + " (Tap any file to Edit / Hex / Replace / Delete)");

        ArrayAdapter<ApkEntryInfo> adapter = new ArrayAdapter<ApkEntryInfo>(
                requireContext(), android.R.layout.simple_list_item_2, android.R.id.text1, filteredEntries) {
            @NonNull
            @Override
            public View getView(int position, @Nullable View convertView, @NonNull ViewGroup parent) {
                View row = super.getView(position, convertView, parent);
                ApkEntryInfo item = filteredEntries.get(position);
                TextView t1 = row.findViewById(android.R.id.text1);
                TextView t2 = row.findViewById(android.R.id.text2);
                t1.setTypeface(Typeface.MONOSPACE);
                t1.setTextSize(11.5f);
                t2.setTypeface(Typeface.MONOSPACE);
                t2.setTextSize(10f);

                String badge = "";
                int color = ContextCompat.getColor(getContext(), R.color.text_primary);
                if (deletes.contains(item.path)) {
                    badge = "[DEL] ";
                    color = ContextCompat.getColor(getContext(), R.color.accent_red);
                } else if (overrides.containsKey(item.path)) {
                    badge = "[EDITED] ";
                    color = ContextCompat.getColor(getContext(), R.color.accent_emerald);
                } else if (isEditableTextFile(item.path)) {
                    badge = "[CODE] ";
                    color = ContextCompat.getColor(getContext(), R.color.accent_cyan);
                }
                t1.setText(badge + item.path);
                t1.setTextColor(color);
                long sz = overrides.containsKey(item.path) ? overrides.get(item.path).length : item.uncompressedSize;
                t2.setText(FileHelper.formatSize(sz) + (item.stored ? " • STORED" : " • DEFLATE"));
                t2.setTextColor(ContextCompat.getColor(getContext(), R.color.text_muted));
                return row;
            }
        };
        lvInspectorFiles.setAdapter(adapter);
    }

    private void openEntryActionsDialog(ApkEntryInfo item) {
        boolean isText = isEditableTextFile(item.path);
        boolean isDeleted = SharedApkState.getPendingFileDeletes().contains(item.path);
        boolean isEdited = SharedApkState.getPendingFileOverrides().containsKey(item.path);

        List<String> actions = new ArrayList<>();
        if (isText) actions.add("Edit Code / Text (Full-Screen)");
        actions.add("Hex Viewer (Binary Inspector)");
        actions.add("Replace File (Pick / Local Path)");
        actions.add("Extract File To Downloads");
        actions.add(isDeleted ? "Undo Delete" : "Delete File From APK");
        if (isEdited) actions.add("Undo Queued Edit");

        new AlertDialog.Builder(requireContext())
                .setTitle(item.path)
                .setItems(actions.toArray(new String[0]), (d, which) -> {
                    String act = actions.get(which);
                    if (act.startsWith("Edit Code")) {
                        openFullScreenTextEditor(item.path);
                    } else if (act.startsWith("Hex Viewer")) {
                        openHexViewer(item.path, 0);
                    } else if (act.startsWith("Replace File")) {
                        openReplaceEntryDialog(item.path);
                    } else if (act.startsWith("Extract File")) {
                        extractEntryToDownloads(item.path);
                    } else if (act.equals("Delete File From APK")) {
                        SharedApkState.markPendingFileDelete(item.path);
                        refreshExplorerList();
                        Toast.makeText(getContext(), "Marked for delete: " + item.path, Toast.LENGTH_SHORT).show();
                    } else if (act.equals("Undo Delete")) {
                        SharedApkState.unmarkPendingFileDelete(item.path);
                        refreshExplorerList();
                    } else if (act.equals("Undo Queued Edit")) {
                        SharedApkState.removePendingFileOverride(item.path);
                        refreshExplorerList();
                    }
                })
                .show();
    }

    private void openFullScreenTextEditor(String entryPath) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null) return;
        executor.execute(() -> {
            try {
                byte[] bytes = SharedApkState.getPendingFileOverrides().get(entryPath);
                if (bytes == null) {
                    bytes = ElfArm64Patcher.readEntryFromBundle(
                            requireContext(), target, SharedApkState.getCurrentSplitFiles(), entryPath);
                }
                if (bytes == null) throw new Exception("Entry not found");
                if (bytes.length > 2 * 1024 * 1024) {
                    runOnUi(() -> Toast.makeText(getContext(), "File > 2 MB — use Replace File or Hex Viewer", Toast.LENGTH_LONG).show());
                    return;
                }
                final String text = new String(bytes, StandardCharsets.UTF_8);
                runOnUi(() -> showCodeEditorDialog(entryPath, text));
            } catch (Exception e) {
                runOnUi(() -> Toast.makeText(getContext(), "Open error: " + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        });
    }

    private void showCodeEditorDialog(String entryPath, String initialText) {
        LinearLayout root = new LinearLayout(requireContext());
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 16, 24, 8);

        LinearLayout findRow = new LinearLayout(requireContext());
        findRow.setOrientation(LinearLayout.HORIZONTAL);
        EditText etFind = new EditText(requireContext());
        etFind.setHint("Find");
        etFind.setTextSize(12f);
        etFind.setSingleLine(true);
        EditText etRep = new EditText(requireContext());
        etRep.setHint("Replace");
        etRep.setTextSize(12f);
        etRep.setSingleLine(true);
        MaterialButton btnRepAll = new MaterialButton(requireContext());
        btnRepAll.setText("RepAll");
        btnRepAll.setTextSize(10f);

        findRow.addView(etFind, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        findRow.addView(etRep, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        findRow.addView(btnRepAll, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        root.addView(findRow);

        EditText etCode = new EditText(requireContext());
        etCode.setTypeface(Typeface.MONOSPACE);
        etCode.setTextSize(11f);
        etCode.setGravity(Gravity.TOP | Gravity.START);
        etCode.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        etCode.setText(initialText);
        etCode.setMinLines(14);
        etCode.setMaxLines(22);
        etCode.setHorizontallyScrolling(false);
        root.addView(etCode, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        btnRepAll.setOnClickListener(v -> {
            String f = etFind.getText().toString();
            String r = etRep.getText().toString();
            if (f.isEmpty()) return;
            String cur = etCode.getText().toString();
            if (!cur.contains(f)) {
                Toast.makeText(getContext(), "Not found: " + f, Toast.LENGTH_SHORT).show();
                return;
            }
            etCode.setText(cur.replace(f, r));
            Toast.makeText(getContext(), "Replaced all matches!", Toast.LENGTH_SHORT).show();
        });

        new AlertDialog.Builder(requireContext())
                .setTitle("Edit: " + entryPath)
                .setView(root)
                .setPositiveButton("Save To APK Queue", (d, w) -> {
                    byte[] updated = etCode.getText().toString().getBytes(StandardCharsets.UTF_8);
                    SharedApkState.putPendingFileOverride(entryPath, updated);
                    refreshExplorerList();
                    Toast.makeText(getContext(), "Saved edit: " + entryPath + " (" + FileHelper.formatSize(updated.length) + ")", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openHexViewer(String entryPath, int startOffset) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null) return;
        executor.execute(() -> {
            try {
                byte[] bytes = SharedApkState.getPendingFileOverrides().get(entryPath);
                if (bytes == null) {
                    bytes = ElfArm64Patcher.readEntryFromBundle(
                            requireContext(), target, SharedApkState.getCurrentSplitFiles(), entryPath);
                }
                if (bytes == null) throw new Exception("Entry not found");
                final String dump = ElfArm64Patcher.formatHexDump(bytes, startOffset, 4096);
                final int totalLen = bytes.length;
                runOnUi(() -> {
                    ScrollView sv = new ScrollView(requireContext());
                    TextView tv = new TextView(requireContext());
                    tv.setTypeface(Typeface.MONOSPACE);
                    tv.setTextSize(10f);
                    tv.setPadding(24, 16, 24, 16);
                    tv.setTextIsSelectable(true);
                    tv.setText(dump);
                    sv.addView(tv);

                    new AlertDialog.Builder(requireContext())
                            .setTitle("Hex: " + entryPath + " (" + FileHelper.formatSize(totalLen) + ")")
                            .setView(sv)
                            .setNeutralButton("Jump To Offset", (d, w) -> promptJumpHexOffset(entryPath))
                            .setPositiveButton("Close", null)
                            .show();
                });
            } catch (Exception e) {
                runOnUi(() -> Toast.makeText(getContext(), "Hex error: " + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        });
    }

    private void promptJumpHexOffset(String entryPath) {
        EditText et = new EditText(requireContext());
        et.setHint("Hex offset (e.g. 0x1000 or 4096)");
        et.setSingleLine(true);
        LinearLayout box = new LinearLayout(requireContext());
        box.setPadding(48, 20, 48, 8);
        box.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(requireContext())
                .setTitle("Jump To Hex Offset")
                .setView(box)
                .setPositiveButton("Go", (d, w) -> {
                    long off = ElfArm64Patcher.parseHexOffset(et.getText().toString());
                    openHexViewer(entryPath, (int) Math.max(0, off));
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openReplaceEntryDialog(String entryPath) {
        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 20, 48, 8);
        EditText etLocal = new EditText(requireContext());
        etLocal.setHint("Optional direct local path (/sdcard/Download/...)");
        etLocal.setSingleLine(true);
        box.addView(etLocal, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(requireContext())
                .setTitle("Replace: " + entryPath)
                .setView(box)
                .setPositiveButton("Pick File", (d, w) -> {
                    pendingReplacePath = entryPath;
                    replaceFilePicker.launch(new String[]{"*/*"});
                })
                .setNeutralButton("Load Local Path", (d, w) -> {
                    String lp = etLocal.getText().toString().trim();
                    if (lp.isEmpty()) return;
                    try {
                        byte[] data = readFileBytes(new File(lp));
                        SharedApkState.putPendingFileOverride(entryPath, data);
                        refreshExplorerList();
                        Toast.makeText(getContext(), "Loaded local file -> " + entryPath, Toast.LENGTH_SHORT).show();
                    } catch (Exception e) {
                        Toast.makeText(getContext(), "Read error: " + e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void openAddNewFileDialog() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        LinearLayout box = new LinearLayout(requireContext());
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 20, 48, 8);

        EditText etPath = new EditText(requireContext());
        etPath.setHint("Target APK path (e.g. assets/custom.json)");
        etPath.setSingleLine(true);
        box.addView(etPath, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        new AlertDialog.Builder(requireContext())
                .setTitle("Add New File Into APK")
                .setView(box)
                .setPositiveButton("Write Text/Code", (d, w) -> {
                    String p = etPath.getText().toString().trim();
                    if (p.isEmpty()) return;
                    showCodeEditorDialog(p, "");
                })
                .setNeutralButton("Pick From Storage", (d, w) -> {
                    String p = etPath.getText().toString().trim();
                    if (p.isEmpty()) return;
                    pendingReplacePath = p;
                    replaceFilePicker.launch(new String[]{"*/*"});
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void extractEntryToDownloads(String entryPath) {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null) return;
        executor.execute(() -> {
            try {
                byte[] bytes = SharedApkState.getPendingFileOverrides().get(entryPath);
                if (bytes == null) {
                    bytes = ElfArm64Patcher.readEntryFromBundle(
                            requireContext(), target, SharedApkState.getCurrentSplitFiles(), entryPath);
                }
                if (bytes == null) throw new Exception("Entry not found");
                String baseName = entryPath.contains("/") ? entryPath.substring(entryPath.lastIndexOf('/') + 1) : entryPath;
                File tmp = new File(requireContext().getCacheDir(), "ext_" + baseName);
                try (FileOutputStream fos = new FileOutputStream(tmp)) {
                    fos.write(bytes);
                }
                String saved = FileHelper.saveToDownloads(requireContext(), tmp, baseName, "Extracted");
                tmp.delete();
                runOnUi(() -> Toast.makeText(getContext(), "Extracted: " + saved, Toast.LENGTH_LONG).show());
            } catch (Exception e) {
                runOnUi(() -> Toast.makeText(getContext(), "Extract error: " + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        });
    }

    private void buildExplorerEditedApk() {
        File target = SharedApkState.getCurrentApkFile();
        if (target == null || !target.exists()) {
            Toast.makeText(getContext(), "Pehle koi APK select karein", Toast.LENGTH_SHORT).show();
            return;
        }
        if (SharedApkState.getPendingEditCount() == 0) {
            Toast.makeText(getContext(), "Koi file edit/add/delete queued nahi hai", Toast.LENGTH_SHORT).show();
            return;
        }
        btnBuildExplorerEdits.setEnabled(false);
        Toast.makeText(getContext(), "Building Universal APK with your file edits...", Toast.LENGTH_SHORT).show();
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
                opts.customAssetOverrides.putAll(SharedApkState.getPendingFileOverrides());
                opts.deletedEntryPaths.addAll(SharedApkState.getPendingFileDeletes());

                File out = ApkRepackerSigner.mergeAndPatchToUniversalApk(
                        requireContext(), target, SharedApkState.getCurrentSplitFiles(),
                        SharedApkState.getCurrentApkName(), opts, "_detor_files",
                        line -> {});
                String saved = FileHelper.saveToDownloads(requireContext(), out, out.getName(), "Edited");
                runOnUi(() -> {
                    btnBuildExplorerEdits.setEnabled(true);
                    new AlertDialog.Builder(requireContext())
                            .setTitle("APK Built Successfully!")
                            .setMessage("Saved to:\n" + saved + "\n\nInstall now?")
                            .setPositiveButton("Install APK", (d, w) -> FileHelper.installSingleApk(requireContext(), out))
                            .setNeutralButton("Share", (d, w) -> FileHelper.shareFile(requireContext(), out))
                            .setNegativeButton("Close", null)
                            .show();
                });
            } catch (Exception e) {
                runOnUi(() -> {
                    btnBuildExplorerEdits.setEnabled(true);
                    Toast.makeText(getContext(), "Build failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private String buildFileListSummaryText() {
        StringBuilder sb = new StringBuilder();
        sb.append("Total APK Entries: ").append(allEntries.size()).append("\n");
        for (ApkEntryInfo e : allEntries) {
            sb.append(String.format(Locale.US, "%-10s %-7s %s\n",
                    FileHelper.formatSize(e.uncompressedSize), e.stored ? "STORED" : "DEFLAT", e.path));
        }
        return sb.toString();
    }

    private static boolean isEditableTextFile(String path) {
        String l = path.toLowerCase(Locale.US);
        return l.endsWith(".json") || l.endsWith(".txt") || l.endsWith(".plist")
                || l.endsWith(".js") || l.endsWith(".html") || l.endsWith(".htm")
                || l.endsWith(".css") || l.endsWith(".cfg") || l.endsWith(".ini")
                || l.endsWith(".yaml") || l.endsWith(".yml") || l.endsWith(".csv")
                || l.endsWith(".properties") || l.endsWith(".md") || l.endsWith(".smali")
                || l.endsWith(".lua") || l.endsWith(".glsl") || l.endsWith(".fsh") || l.endsWith(".vsh")
                || (l.endsWith(".xml") && !l.equals("androidmanifest.xml") && !l.startsWith("res/"));
    }

    private static byte[] readFileBytes(File f) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[32768];
            int len;
            while ((len = fis.read(buf)) > 0) bos.write(buf, 0, len);
        }
        return bos.toByteArray();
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
                runOnUi(() -> Toast.makeText(getContext(), "Saved: " + saved, Toast.LENGTH_LONG).show());
            } catch (Exception e) {
                runOnUi(() -> Toast.makeText(getContext(), "Re-sign failed: " + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        });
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
