package com.detorlab.apktool.engine;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;
import android.os.Build;
import android.widget.Toast;

public class InstallResultReceiver extends BroadcastReceiver {

    public static final String ACTION_INSTALL_COMPLETE = "com.detorlab.apktool.INSTALL_COMPLETE";

    public interface StatusListener {
        void onInstallStatus(boolean success, String message);
    }

    private static volatile StatusListener activeListener;

    public static void setStatusListener(StatusListener listener) {
        activeListener = listener;
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        String msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);

        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirmIntent;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                confirmIntent = intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class);
            } else {
                confirmIntent = intent.getParcelableExtra(Intent.EXTRA_INTENT);
            }
            if (confirmIntent != null) {
                confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(confirmIntent);
                notifyListener(false, "[Installer] Confirmation dialog opened — tap Install.");
            }
            return;
        }

        if (status == PackageInstaller.STATUS_SUCCESS) {
            String ok = "App cleanly installed!";
            Toast.makeText(context, ok, Toast.LENGTH_LONG).show();
            notifyListener(true, "[Installer] SUCCESS: " + ok);
        } else if (status == PackageInstaller.STATUS_FAILURE_CONFLICT) {
            String err = "Signature Conflict: Pehle original app uninstall karein, phir Install Patched tap karein.";
            Toast.makeText(context, err, Toast.LENGTH_LONG).show();
            notifyListener(false, "[Installer] CONFLICT: " + err);
        } else if (status == PackageInstaller.STATUS_FAILURE_ABORTED) {
            String err = "Installation cancelled.";
            Toast.makeText(context, err, Toast.LENGTH_SHORT).show();
            notifyListener(false, "[Installer] ABORTED: " + err);
        } else if (status == PackageInstaller.STATUS_FAILURE_INCOMPATIBLE) {
            String err = "Incompatible APK/ABI: " + (msg != null ? msg : "Device architecture mismatch");
            Toast.makeText(context, err, Toast.LENGTH_LONG).show();
            notifyListener(false, "[Installer] INCOMPATIBLE: " + err);
        } else if (status == PackageInstaller.STATUS_FAILURE_STORAGE) {
            String err = "Phone storage low hai, thoda space free karein.";
            Toast.makeText(context, err, Toast.LENGTH_LONG).show();
            notifyListener(false, "[Installer] STORAGE ERROR: " + err);
        } else {
            String err = "Install failed (code " + status + "): " + (msg != null ? msg : "Unknown error");
            Toast.makeText(context, err, Toast.LENGTH_LONG).show();
            notifyListener(false, "[Installer] ERROR: " + err);
        }
    }

    private static void notifyListener(boolean success, String text) {
        StatusListener l = activeListener;
        if (l != null) {
            l.onInstallStatus(success, text);
        }
    }
}
