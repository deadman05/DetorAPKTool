package com.detorlab.apktool;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.fragment.app.Fragment;

import com.detorlab.apktool.ui.AppsFragment;
import com.detorlab.apktool.ui.InspectorFragment;
import com.detorlab.apktool.ui.PatcherFragment;
import com.detorlab.apktool.ui.ScannerFragment;
import com.google.android.material.bottomnavigation.BottomNavigationView;

public class MainActivity extends AppCompatActivity {

    public static final String PREFS_NAME = "detor_apktool_prefs";
    public static final String KEY_VT_API = "vt_api_key";

    private BottomNavigationView bottomNav;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        bottomNav = findViewById(R.id.bottomNav);
        ImageButton btnSettings = findViewById(R.id.btnSettings);
        btnSettings.setOnClickListener(v -> showSettingsDialog());

        bottomNav.setOnItemSelectedListener(item -> {
            int id = item.getItemId();
            if (id == R.id.nav_scanner) {
                loadFragment(new ScannerFragment());
                return true;
            } else if (id == R.id.nav_patcher) {
                loadFragment(new PatcherFragment());
                return true;
            } else if (id == R.id.nav_inspector) {
                loadFragment(new InspectorFragment());
                return true;
            } else if (id == R.id.nav_apps) {
                loadFragment(new AppsFragment());
                return true;
            }
            return false;
        });

        if (savedInstanceState == null) {
            bottomNav.setSelectedItemId(R.id.nav_scanner);
        }
    }

    public void switchToTab(int menuItemId) {
        if (bottomNav != null) {
            bottomNav.setSelectedItemId(menuItemId);
        }
    }

    private void loadFragment(Fragment fragment) {
        getSupportFragmentManager()
                .beginTransaction()
                .replace(R.id.fragmentContainer, fragment)
                .commit();
    }

    private void showSettingsDialog() {
        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        String currentKey = prefs.getString(KEY_VT_API, "");

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(52, 32, 52, 16);

        TextView info = new TextView(this);
        info.setText("VirusTotal API Key (Optional — Free key virustotal.com se milegi):");
        info.setTextSize(13f);
        layout.addView(info);

        EditText etKey = new EditText(this);
        etKey.setHint("Paste VirusTotal v3 API key");
        etKey.setText(currentKey);
        etKey.setSingleLine(true);
        layout.addView(etKey);

        TextView credit = new TextView(this);
        credit.setPadding(0, 28, 0, 0);
        credit.setText("Detor APK Tool v1.2\nDeveloped by @iTsDetor | @DetorLab\nSplit APK Patcher + Native .APKS Installer");
        credit.setTextSize(12f);
        layout.addView(credit);

        new AlertDialog.Builder(this)
                .setTitle("Settings & About")
                .setView(layout)
                .setPositiveButton("Save", (d, w) -> {
                    prefs.edit().putString(KEY_VT_API, etKey.getText().toString().trim()).apply();
                    Toast.makeText(this, "Settings saved", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }
}
