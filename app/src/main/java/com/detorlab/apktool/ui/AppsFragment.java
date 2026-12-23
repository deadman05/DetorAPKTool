package com.detorlab.apktool.ui;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.detorlab.apktool.MainActivity;
import com.detorlab.apktool.R;
import com.detorlab.apktool.SharedApkState;
import com.detorlab.apktool.model.InstalledAppInfo;
import com.detorlab.apktool.util.FileHelper;
import com.google.android.material.button.MaterialButton;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class AppsFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final List<InstalledAppInfo> allApps = new ArrayList<>();
    private final List<InstalledAppInfo> filteredApps = new ArrayList<>();

    private ProgressBar progressApps;
    private AppsAdapter adapter;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.fragment_apps, container, false);

        progressApps = v.findViewById(R.id.progressApps);
        EditText etSearchApps = v.findViewById(R.id.etSearchApps);
        RecyclerView rv = v.findViewById(R.id.rvInstalledApps);
        rv.setLayoutManager(new LinearLayoutManager(getContext()));
        adapter = new AppsAdapter();
        rv.setAdapter(adapter);

        etSearchApps.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                filter(s.toString());
            }
            @Override public void afterTextChanged(Editable s) {}
        });

        loadInstalledApps();
        return v;
    }

    private void loadInstalledApps() {
        executor.execute(() -> {
            if (getContext() == null) return;
            PackageManager pm = requireContext().getPackageManager();
            List<PackageInfo> packages = pm.getInstalledPackages(0);
            List<InstalledAppInfo> list = new ArrayList<>();

            for (PackageInfo pi : packages) {
                ApplicationInfo ai = pi.applicationInfo;
                if (ai == null || ai.sourceDir == null) continue;
                boolean isSys = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                if (isSys) continue;

                File apk = new File(ai.sourceDir);
                if (!apk.exists()) continue;

                InstalledAppInfo item = new InstalledAppInfo();
                item.appName = ai.loadLabel(pm).toString();
                item.packageName = pi.packageName;
                item.versionName = pi.versionName != null ? pi.versionName : "1.0";
                item.apkPath = ai.sourceDir;
                item.sizeBytes = apk.length();
                item.isSystemApp = false;
                item.isSplitApk = (ai.splitSourceDirs != null && ai.splitSourceDirs.length > 0);
                item.icon = ai.loadIcon(pm);
                list.add(item);
            }

            Collections.sort(list, (a, b) -> a.appName.compareToIgnoreCase(b.appName));

            if (getActivity() != null && isAdded()) {
                getActivity().runOnUiThread(() -> {
                    allApps.clear();
                    allApps.addAll(list);
                    filteredApps.clear();
                    filteredApps.addAll(list);
                    progressApps.setVisibility(View.GONE);
                    adapter.notifyDataSetChanged();
                });
            }
        });
    }

    private void filter(String query) {
        String q = query.trim().toLowerCase(Locale.US);
        filteredApps.clear();
        for (InstalledAppInfo app : allApps) {
            if (q.isEmpty()
                    || app.appName.toLowerCase(Locale.US).contains(q)
                    || app.packageName.toLowerCase(Locale.US).contains(q)) {
                filteredApps.add(app);
            }
        }
        adapter.notifyDataSetChanged();
    }

    private class AppsAdapter extends RecyclerView.Adapter<AppsAdapter.VH> {

        @NonNull
        @Override
        public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_installed_app, parent, false);
            return new VH(v);
        }

        @Override
        public void onBindViewHolder(@NonNull VH h, int position) {
            InstalledAppInfo app = filteredApps.get(position);
            h.ivIcon.setImageDrawable(app.icon);
            h.tvName.setText(app.appName + (app.isSplitApk ? " [Split]" : ""));
            h.tvPkg.setText(app.packageName + " • v" + app.versionName);
            h.tvSize.setText(FileHelper.formatSize(app.sizeBytes));

            h.btnScan.setOnClickListener(v -> {
                SharedApkState.setCurrentApk(new File(app.apkPath), app.appName + ".apk");
                SharedApkState.setLatestReport(null);
                if (getActivity() instanceof MainActivity) {
                    ((MainActivity) getActivity()).switchToTab(R.id.nav_scanner);
                }
            });

            h.btnPatch.setOnClickListener(v -> {
                SharedApkState.setCurrentApk(new File(app.apkPath), app.appName + ".apk");
                if (app.isSplitApk) {
                    Toast.makeText(getContext(), "Note: Yeh Split APK hai. Patch ke baad standalone install ke liye full merged APK use karein.", Toast.LENGTH_LONG).show();
                }
                if (getActivity() instanceof MainActivity) {
                    ((MainActivity) getActivity()).switchToTab(R.id.nav_patcher);
                }
            });

            h.btnExtract.setOnClickListener(v -> executor.execute(() -> {
                try {
                    String outName = app.appName + "_v" + app.versionName + ".apk";
                    String saved = FileHelper.saveToDownloads(requireContext(), new File(app.apkPath), outName, "Extracted");
                    if (getActivity() != null) {
                        getActivity().runOnUiThread(() ->
                                Toast.makeText(getContext(), "Extracted: " + saved, Toast.LENGTH_LONG).show());
                    }
                } catch (Exception e) {
                    if (getActivity() != null) {
                        getActivity().runOnUiThread(() ->
                                Toast.makeText(getContext(), "Extract failed: " + e.getMessage(), Toast.LENGTH_SHORT).show());
                    }
                }
            }));
        }

        @Override
        public int getItemCount() {
            return filteredApps.size();
        }

        class VH extends RecyclerView.ViewHolder {
            ImageView ivIcon;
            TextView tvName, tvPkg, tvSize;
            MaterialButton btnScan, btnPatch, btnExtract;

            VH(@NonNull View itemView) {
                super(itemView);
                ivIcon = itemView.findViewById(R.id.ivAppIcon);
                tvName = itemView.findViewById(R.id.tvItemAppName);
                tvPkg = itemView.findViewById(R.id.tvItemAppPkg);
                tvSize = itemView.findViewById(R.id.tvItemAppSize);
                btnScan = itemView.findViewById(R.id.btnItemScan);
                btnPatch = itemView.findViewById(R.id.btnItemPatch);
                btnExtract = itemView.findViewById(R.id.btnItemExtract);
            }
        }
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }
}
