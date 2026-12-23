package com.detorlab.apktool.ui;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageView;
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
import com.detorlab.apktool.engine.AdBlockVpnService;
import com.google.android.material.button.MaterialButton;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class AdShieldFragment extends Fragment {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    private ImageView ivVpnStatusIcon;
    private TextView tvVpnStatusTitle, tvBlockedCount, tvProtectedAppsCount, tvSelectedAppsSummary, tvVpnLiveLog;
    private MaterialButton btnToggleVpn;
    private EditText etCustomBlockDomain;

    private final ActivityResultLauncher<Intent> vpnConsentLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), res -> {
                if (res.getResultCode() == Activity.RESULT_OK) {
                    launchVpnService();
                } else {
                    Toast.makeText(getContext(), "VPN permission required for Local AdShield", Toast.LENGTH_SHORT).show();
                }
            });

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View v = inflater.inflate(R.layout.fragment_adshield, container, false);

        ivVpnStatusIcon = v.findViewById(R.id.ivVpnStatusIcon);
        tvVpnStatusTitle = v.findViewById(R.id.tvVpnStatusTitle);
        tvBlockedCount = v.findViewById(R.id.tvBlockedCount);
        tvProtectedAppsCount = v.findViewById(R.id.tvProtectedAppsCount);
        tvSelectedAppsSummary = v.findViewById(R.id.tvSelectedAppsSummary);
        tvVpnLiveLog = v.findViewById(R.id.tvVpnLiveLog);
        btnToggleVpn = v.findViewById(R.id.btnToggleVpn);
        etCustomBlockDomain = v.findViewById(R.id.etCustomBlockDomain);

        btnToggleVpn.setOnClickListener(view -> toggleVpn());
        v.findViewById(R.id.btnSelectVpnApps).setOnClickListener(view -> openAppSelectorDialog());
        v.findViewById(R.id.btnResetVpnApps).setOnClickListener(view -> {
            saveAllowedApps(Collections.emptySet());
            refreshUi();
            Toast.makeText(getContext(), "Filter reset to All Apps", Toast.LENGTH_SHORT).show();
        });
        v.findViewById(R.id.btnAddBlockDomain).setOnClickListener(view -> addCustomDomain());
        v.findViewById(R.id.btnClearVpnLog).setOnClickListener(view -> {
            AdBlockVpnService.BLOCKED_LOG.clear();
            AdBlockVpnService.BLOCKED_COUNT.set(0);
            refreshUi();
        });

        AdBlockVpnService.setStateListener(() -> {
            if (getActivity() != null && isAdded()) {
                getActivity().runOnUiThread(this::refreshUi);
            }
        });

        refreshUi();
        return v;
    }

    private void toggleVpn() {
        if (getContext() == null) return;
        if (AdBlockVpnService.IS_RUNNING.get()) {
            Intent stop = new Intent(requireContext(), AdBlockVpnService.class);
            stop.setAction(AdBlockVpnService.ACTION_STOP);
            requireContext().startService(stop);
        } else {
            Intent prepare = VpnService.prepare(requireContext());
            if (prepare != null) {
                vpnConsentLauncher.launch(prepare);
            } else {
                launchVpnService();
            }
        }
    }

    private void launchVpnService() {
        if (getContext() == null) return;
        Intent start = new Intent(requireContext(), AdBlockVpnService.class);
        start.setAction(AdBlockVpnService.ACTION_START);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            requireContext().startForegroundService(start);
        } else {
            requireContext().startService(start);
        }
    }

    private void addCustomDomain() {
        String d = etCustomBlockDomain.getText().toString().trim().toLowerCase(Locale.US);
        d = d.replace("https://", "").replace("http://", "").replace("/", "");
        if (d.isEmpty() || !d.contains(".")) {
            Toast.makeText(getContext(), "Valid domain daalein (e.g. ads.example.com)", Toast.LENGTH_SHORT).show();
            return;
        }
        SharedPreferences prefs = requireContext().getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
        Set<String> set = new HashSet<>(prefs.getStringSet(AdBlockVpnService.PREF_CUSTOM_DOMAINS, Collections.emptySet()));
        set.add(d);
        prefs.edit().putStringSet(AdBlockVpnService.PREF_CUSTOM_DOMAINS, set).apply();
        etCustomBlockDomain.setText("");
        Toast.makeText(getContext(), "Blocked domain added: " + d, Toast.LENGTH_SHORT).show();
    }

    private void openAppSelectorDialog() {
        Toast.makeText(getContext(), "Loading installed apps...", Toast.LENGTH_SHORT).show();
        executor.execute(() -> {
            if (getContext() == null) return;
            PackageManager pm = requireContext().getPackageManager();
            List<PackageInfo> pkgs = pm.getInstalledPackages(0);
            List<String[]> appRows = new ArrayList<>();
            for (PackageInfo pi : pkgs) {
                ApplicationInfo ai = pi.applicationInfo;
                if (ai == null || (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                if (pi.packageName.equals(requireContext().getPackageName())) continue;
                appRows.add(new String[]{ai.loadLabel(pm).toString(), pi.packageName});
            }
            Collections.sort(appRows, (a, b) -> a[0].compareToIgnoreCase(b[0]));

            SharedPreferences prefs = requireContext().getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
            Set<String> saved = new HashSet<>(prefs.getStringSet(AdBlockVpnService.PREF_VPN_APPS, Collections.emptySet()));

            String[] labels = new String[appRows.size()];
            boolean[] checked = new boolean[appRows.size()];
            for (int i = 0; i < appRows.size(); i++) {
                labels[i] = appRows.get(i)[0] + " (" + appRows.get(i)[1] + ")";
                checked[i] = saved.contains(appRows.get(i)[1]);
            }

            if (getActivity() != null && isAdded()) {
                getActivity().runOnUiThread(() -> new AlertDialog.Builder(requireContext())
                        .setTitle("Select Apps / Games To Block Ads")
                        .setMultiChoiceItems(labels, checked, (d, which, isChecked) -> {
                            String pkg = appRows.get(which)[1];
                            if (isChecked) saved.add(pkg);
                            else saved.remove(pkg);
                        })
                        .setPositiveButton("Save & Apply", (d, w) -> {
                            saveAllowedApps(saved);
                            refreshUi();
                            if (AdBlockVpnService.IS_RUNNING.get()) {
                                launchVpnService(); // Restart VPN with updated per-app list
                            }
                        })
                        .setNegativeButton("Cancel", null)
                        .show());
            }
        });
    }

    private void saveAllowedApps(Set<String> pkgs) {
        if (getContext() == null) return;
        SharedPreferences prefs = requireContext().getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().putStringSet(AdBlockVpnService.PREF_VPN_APPS, new HashSet<>(pkgs)).apply();
    }

    private void refreshUi() {
        if (getContext() == null) return;
        boolean running = AdBlockVpnService.IS_RUNNING.get();
        tvVpnStatusTitle.setText(running ? "AdShield Local DNS: ACTIVE" : "AdShield Local DNS: OFF");
        int tint = ContextCompat.getColor(requireContext(), running ? R.color.accent_emerald : R.color.text_muted);
        ivVpnStatusIcon.setColorFilter(tint);
        btnToggleVpn.setText(running ? "Stop AdShield VPN" : "Start AdShield VPN");
        btnToggleVpn.setBackgroundTintList(ContextCompat.getColorStateList(
                requireContext(), running ? R.color.accent_red : R.color.accent_emerald));

        tvBlockedCount.setText(String.valueOf(AdBlockVpnService.BLOCKED_COUNT.get()));

        SharedPreferences prefs = requireContext().getSharedPreferences(MainActivity.PREFS_NAME, Context.MODE_PRIVATE);
        Set<String> allowed = prefs.getStringSet(AdBlockVpnService.PREF_VPN_APPS, Collections.emptySet());
        if (allowed == null || allowed.isEmpty()) {
            tvProtectedAppsCount.setText("All Apps");
            tvSelectedAppsSummary.setText("Mode: All Device Apps (150+ Ad/Tracker domains blocked via Local DNS)");
        } else {
            tvProtectedAppsCount.setText(allowed.size() + " App(s)");
            tvSelectedAppsSummary.setText("Per-App Mode Active -> " + String.join(", ", allowed));
        }

        if (AdBlockVpnService.BLOCKED_LOG.isEmpty()) {
            tvVpnLiveLog.setText("[AdShield] Ready. Start VPN aur apna game/app kholein — blocked ad domains yahan live dikhenge.");
        } else {
            StringBuilder sb = new StringBuilder();
            for (String line : AdBlockVpnService.BLOCKED_LOG) sb.append(line).append("\n");
            tvVpnLiveLog.setText(sb.toString().trim());
        }
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        AdBlockVpnService.setStateListener(null);
        executor.shutdownNow();
    }
}
