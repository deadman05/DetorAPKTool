package com.detorlab.apktool;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.text.InputType;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.fragment.app.Fragment;

import com.detorlab.apktool.ui.AdShieldFragment;
import com.detorlab.apktool.ui.AppsFragment;
import com.detorlab.apktool.ui.InspectorFragment;
import com.detorlab.apktool.ui.ModEditorFragment;
import com.detorlab.apktool.ui.PatcherFragment;
import com.detorlab.apktool.ui.ProLabFragment;
import com.detorlab.apktool.ui.ScannerFragment;
import com.detorlab.apktool.util.FileHelper;
import com.detorlab.apktool.util.KeystoreManager;
import com.google.android.material.bottomnavigation.BottomNavigationView;

import java.io.File;

public class MainActivity extends AppCompatActivity {

    public static final String PREFS_NAME = "detor_apktool_prefs";
    public static final String KEY_VT_API = "vt_api_key";

    private BottomNavigationView bottomNav;

    private final ActivityResultLauncher<String[]> keystorePicker =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri == null) return;
                try {
                    File copied = FileHelper.copyUriToCache(this, uri, "custom.p12");
                    promptKeystoreCredentials(copied, copied.getName());
                } catch (Exception e) {
                    Toast.makeText(this, "Cannot read keystore: " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            });

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        bottomNav = findViewById(R.id.bottomNav);
        ImageButton btnInspectorTop = findViewById(R.id.btnInspectorTop);
        ImageButton btnKeystore = findViewById(R.id.btnKeystore);
        ImageButton btnSettings = findViewById(R.id.btnSettings);

        btnInspectorTop.setOnClickListener(v -> openInspector());
        btnKeystore.setOnClickListener(v -> showKeystoreDialog());
        btnSettings.setOnClickListener(v -> showSettingsDialog());

        bottomNav.setOnItemSelectedListener(item -> {
            int id = item.getItemId();
            if (id == R.id.nav_scanner) {
                loadFragment(new ScannerFragment());
                return true;
            } else if (id == R.id.nav_prolab) {
                loadFragment(new ProLabFragment());
                return true;
            } else if (id == R.id.nav_modder) {
                loadFragment(new ModEditorFragment());
                return true;
            } else if (id == R.id.nav_adshield) {
                loadFragment(new AdShieldFragment());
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
        if (bottomNav != null) bottomNav.setSelectedItemId(menuItemId);
    }

    public void openInspector() {
        loadFragment(new InspectorFragment());
    }

    public void openClassicPatcher() {
        loadFragment(new PatcherFragment());
    }

    private void loadFragment(Fragment fragment) {
        getSupportFragmentManager()
                .beginTransaction()
                .replace(R.id.fragmentContainer, fragment)
                .commit();
    }

    private void showKeystoreDialog() {
        String active = KeystoreManager.getActiveKeystoreLabel(this);
        AlertDialog.Builder b = new AlertDialog.Builder(this)
                .setTitle("APK Signing Keystore")
                .setMessage("Active Signing Key:\n" + active + "\n\nAap apna khud ka .p12 / .jks / .bks keystore import kar sakte hain ya built-in DetorLab key use kar sakte hain.")
                .setPositiveButton("Import Custom Key", (d, w) -> keystorePicker.launch(new String[]{"*/*"}))
                .setNegativeButton("Close", null);

        if (KeystoreManager.isUsingCustomKeystore(this)) {
            b.setNeutralButton("Reset Default", (d, w) -> {
                KeystoreManager.resetToDefault(this);
                Toast.makeText(this, "Reset to Built-in DetorLab Key", Toast.LENGTH_SHORT).show();
            });
        }
        b.show();
    }

    private void promptKeystoreCredentials(File ksFile, String fileName) {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(52, 24, 52, 12);

        EditText etStorePass = new EditText(this);
        etStorePass.setHint("Keystore Password");
        etStorePass.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        layout.addView(etStorePass);

        EditText etAlias = new EditText(this);
        etAlias.setHint("Key Alias (leave blank for first alias)");
        etAlias.setSingleLine(true);
        layout.addView(etAlias);

        EditText etKeyPass = new EditText(this);
        etKeyPass.setHint("Key Password (same as store pass if blank)");
        etKeyPass.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        layout.addView(etKeyPass);

        new AlertDialog.Builder(this)
                .setTitle("Unlock " + fileName)
                .setView(layout)
                .setPositiveButton("Verify & Save", (d, w) -> {
                    String sp = etStorePass.getText().toString();
                    String al = etAlias.getText().toString().trim();
                    String kp = etKeyPass.getText().toString();
                    if (kp.isEmpty()) kp = sp;
                    try {
                        KeystoreManager.importCustomKeystore(this, ksFile, fileName, sp, al, kp);
                        Toast.makeText(this, "Custom keystore active: " + fileName, Toast.LENGTH_LONG).show();
                    } catch (Exception e) {
                        Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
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
        credit.setText("Detor APK Tool v8.3.1 Ultra\nDeveloped by @iTsDetor | @DetorLab\nNative ARM64 .so Patcher • Asset Editor • 1-Click Modder • Strict Purchase Filter • Bot-Safe God Mode • Anti-Root/Update • Anti-Split • SigKill • Cloner • Diff • AdShield VPN");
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
