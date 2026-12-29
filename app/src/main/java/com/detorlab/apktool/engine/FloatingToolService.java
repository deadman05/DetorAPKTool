package com.detorlab.apktool.engine;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.IBinder;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;

import com.detorlab.apktool.MainActivity;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Detor v6.0 Ultra External Floating Window Service:
 *  - Launches target game directly and floats a draggable Detor bubble on top
 *  - Provides Root /proc/<pid>/maps .so Base Scanner (if su is available)
 *  - Live Offset Calculator (RuntimeAddr - LibBase = FileOffset)
 *  - ARM64 Quick Hex Generator & Instant Copy
 *  - 1-Tap Return to Detor APK Tool
 */
public class FloatingToolService extends Service {

    public static final String EXTRA_TARGET_PKG = "target_pkg";
    public static final String EXTRA_TARGET_NAME = "target_name";
    private static final String CHANNEL_ID = "detor_floating_tool_v6";

    private WindowManager wm;
    private View bubbleView;
    private View panelView;
    private WindowManager.LayoutParams bubbleParams;
    private WindowManager.LayoutParams panelParams;
    private String targetPkg = "";
    private String targetName = "Game";
    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null) {
            String p = intent.getStringExtra(EXTRA_TARGET_PKG);
            String n = intent.getStringExtra(EXTRA_TARGET_NAME);
            if (p != null) targetPkg = p;
            if (n != null && !n.isEmpty()) targetName = n;
        }
        startForegroundSafe();
        showFloatingBubble();
        return START_STICKY;
    }

    private void startForegroundSafe() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm != null) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Detor Floating Tool", NotificationManager.IMPORTANCE_LOW);
            nm.createNotificationChannel(ch);
        }
        Notification.Builder nb = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        nb.setContentTitle("Detor Floating Overlay Active")
                .setContentText("Target: " + targetName + " — Tap floating D bubble")
                .setSmallIcon(android.R.drawable.ic_menu_manage);
        startForeground(6061, nb.build());
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private int overlayWindowType() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
                : WindowManager.LayoutParams.TYPE_PHONE;
    }

    private void showFloatingBubble() {
        if (wm == null) wm = (WindowManager) getSystemService(WINDOW_SERVICE);
        if (wm == null) return;
        if (bubbleView != null) return;

        TextView tv = new TextView(this);
        tv.setText("D");
        tv.setTextColor(Color.parseColor("#10B981"));
        tv.setTextSize(19f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setGravity(Gravity.CENTER);

        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.OVAL);
        bg.setColor(Color.parseColor("#E80B1220"));
        bg.setStroke(dp(2), Color.parseColor("#10B981"));
        tv.setBackground(bg);

        int sz = dp(48);
        bubbleParams = new WindowManager.LayoutParams(
                sz, sz, overlayWindowType(),
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
                PixelFormat.TRANSLUCENT);
        bubbleParams.gravity = Gravity.TOP | Gravity.START;
        bubbleParams.x = dp(12);
        bubbleParams.y = dp(120);

        tv.setOnTouchListener(new View.OnTouchListener() {
            private float dx0, dy0;
            private int x0, y0;
            private boolean moved;

            @Override
            public boolean onTouch(View v, MotionEvent ev) {
                int act = ev.getAction();
                if (act == MotionEvent.ACTION_DOWN) {
                    dx0 = ev.getRawX(); dy0 = ev.getRawY();
                    x0 = bubbleParams.x; y0 = bubbleParams.y;
                    moved = false;
                    return true;
                } else if (act == MotionEvent.ACTION_MOVE) {
                    int mx = (int) (ev.getRawX() - dx0);
                    int my = (int) (ev.getRawY() - dy0);
                    if (Math.abs(mx) > 8 || Math.abs(my) > 8) moved = true;
                    bubbleParams.x = x0 + mx;
                    bubbleParams.y = y0 + my;
                    try { wm.updateViewLayout(bubbleView, bubbleParams); } catch (Throwable ignored) {}
                    return true;
                } else if (act == MotionEvent.ACTION_UP) {
                    if (!moved) togglePanel();
                    return true;
                }
                return false;
            }
        });

        bubbleView = tv;
        try {
            wm.addView(bubbleView, bubbleParams);
        } catch (Throwable e) {
            Toast.makeText(this, "Overlay error: " + e.getMessage(), Toast.LENGTH_LONG).show();
            stopSelf();
        }
    }

    private void togglePanel() {
        if (panelView != null) {
            try { wm.removeView(panelView); } catch (Throwable ignored) {}
            panelView = null;
            return;
        }

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(12), dp(12), dp(12), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(14));
        bg.setColor(Color.parseColor("#F50B1220"));
        bg.setStroke(dp(1), Color.parseColor("#10B981"));
        card.setBackground(bg);

        // Header
        LinearLayout hdr = new LinearLayout(this);
        hdr.setOrientation(LinearLayout.HORIZONTAL);
        hdr.setGravity(Gravity.CENTER_VERTICAL);
        TextView tvTitle = new TextView(this);
        tvTitle.setText("Detor Floating v8.2.1 • " + targetName);
        tvTitle.setTextColor(Color.parseColor("#10B981"));
        tvTitle.setTextSize(12.5f);
        tvTitle.setTypeface(Typeface.DEFAULT_BOLD);
        hdr.addView(tvTitle, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button btnMin = makeBtn("Hide", "#F59E0B");
        Button btnStop = makeBtn("Stop", "#EF4444");
        hdr.addView(btnMin);
        hdr.addView(btnStop);
        card.addView(hdr);

        TextView tvInfo = new TextView(this);
        tvInfo.setText("Target: " + (targetPkg.isEmpty() ? "Any Running Game" : targetPkg)
                + "\nTip: Non-root par full live RAM scan ke liye Modder tab mein 'Inject Floating MemScanner' use karein.");
        tvInfo.setTextColor(Color.parseColor("#94A3B8"));
        tvInfo.setTextSize(10f);
        tvInfo.setPadding(0, dp(4), 0, dp(6));
        card.addView(tvInfo);

        // Live Offset Calculator
        TextView tvCalcTitle = new TextView(this);
        tvCalcTitle.setText("Offset Calculator (RuntimeAddr - LibBase)");
        tvCalcTitle.setTextColor(Color.parseColor("#06B6D4"));
        tvCalcTitle.setTextSize(11f);
        tvCalcTitle.setTypeface(Typeface.DEFAULT_BOLD);
        card.addView(tvCalcTitle);

        EditText etBase = makeInput("Lib Base Hex (e.g. 0x7A10000000)");
        EditText etAddr = makeInput("Found Addr Hex (e.g. 0x7A104D1A84)");
        card.addView(etBase);
        card.addView(etAddr);

        LinearLayout calcRow = new LinearLayout(this);
        calcRow.setOrientation(LinearLayout.HORIZONTAL);
        calcRow.setPadding(0, dp(4), 0, dp(4));
        Button btnCalc = makeBtn("Calc Offset", "#10B981");
        Button btnRootMaps = makeBtn("Live Libs", "#A855F7");
        Button btnRootDumpSo = makeBtn("Dump .so", "#F59E0B");
        Button btnRootDumpMeta = makeBtn("Dump Meta", "#06B6D4");
        calcRow.addView(btnCalc, new LinearLayout.LayoutParams(0, dp(30), 1f));
        calcRow.addView(btnRootMaps, new LinearLayout.LayoutParams(0, dp(30), 0.95f));
        calcRow.addView(btnRootDumpSo, new LinearLayout.LayoutParams(0, dp(30), 0.95f));
        calcRow.addView(btnRootDumpMeta, new LinearLayout.LayoutParams(0, dp(30), 1f));
        card.addView(calcRow);

        // Quick ARM64 Hex Buttons
        LinearLayout asmRow = new LinearLayout(this);
        asmRow.setOrientation(LinearLayout.HORIZONTAL);
        asmRow.setPadding(0, dp(4), 0, dp(4));
        Button bTrue = makeBtn("Copy True", "#06B6D4");
        Button bFalse = makeBtn("Copy False", "#06B6D4");
        Button bNop = makeBtn("Copy NOP", "#F59E0B");
        Button bOpen = makeBtn("Open Tool", "#10B981");
        asmRow.addView(bTrue, new LinearLayout.LayoutParams(0, dp(30), 1f));
        asmRow.addView(bFalse, new LinearLayout.LayoutParams(0, dp(30), 1f));
        asmRow.addView(bNop, new LinearLayout.LayoutParams(0, dp(30), 1f));
        asmRow.addView(bOpen, new LinearLayout.LayoutParams(0, dp(30), 1f));
        card.addView(asmRow);

        ScrollView sv = new ScrollView(this);
        final TextView tvOut = new TextView(this);
        tvOut.setTypeface(Typeface.MONOSPACE);
        tvOut.setTextSize(10f);
        tvOut.setTextColor(Color.parseColor("#E2E8F0"));
        tvOut.setBackgroundColor(Color.parseColor("#0F172A"));
        tvOut.setPadding(dp(8), dp(6), dp(8), dp(6));
        tvOut.setText("Ready. Tap 'Root .so Bases' or compute any file offset.");
        sv.addView(tvOut);
        card.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(115)));

        btnMin.setOnClickListener(v -> togglePanel());
        btnStop.setOnClickListener(v -> stopSelf());

        btnCalc.setOnClickListener(v -> {
            long base = ElfArm64Patcher.parseHexOffset(etBase.getText().toString());
            long addr = ElfArm64Patcher.parseHexOffset(etAddr.getText().toString());
            if (base < 0 || addr < base) {
                tvOut.setText("Enter valid hex: Addr must be >= Lib Base");
                return;
            }
            String offHex = String.format(Locale.US, "0x%X", addr - base);
            copyText(offHex);
            tvOut.setText("Calculated File Offset: " + offHex + " (Copied to clipboard!)");
        });

        btnRootMaps.setOnClickListener(v -> {
            String pkg = targetPkg.isEmpty() ? "com.tencent.iglite" : targetPkg;
            tvOut.setText("Reading live .so bases (Root / Virtual Space Same-UID)...");
            executor.execute(() -> {
                try {
                    List<RootLiveDumperEngine.LoadedLibInfo> libs = RootLiveDumperEngine.listRunningGameLibs(this, pkg);
                    if (!libs.isEmpty()) {
                        StringBuilder sb = new StringBuilder("Loaded .so (" + pkg + "):\n");
                        int max = Math.min(libs.size(), 15);
                        for (int i = 0; i < max; i++) {
                            sb.append(libs.get(i).displayLine()).append("\n");
                        }
                        final String text = sb.toString().trim();
                        tvOut.post(() -> tvOut.setText(text));
                        return;
                    }
                } catch (Throwable ignored) {}
                String res = readRootModuleMaps(pkg);
                tvOut.post(() -> tvOut.setText(res));
            });
        });

        btnRootDumpSo.setOnClickListener(v -> {
            String pkg = targetPkg.isEmpty() ? "com.tencent.iglite" : targetPkg;
            tvOut.setText("Dumping primary .so from " + pkg + " (Root / Virtual Space)...");
            executor.execute(() -> {
                try {
                    List<RootLiveDumperEngine.LoadedLibInfo> libs = RootLiveDumperEngine.listRunningGameLibs(this, pkg);
                    if (libs.isEmpty()) {
                        tvOut.post(() -> tvOut.setText("No loaded game .so found for " + pkg + " (launch game first)"));
                        return;
                    }
                    // Pick highest-priority game .so automatically
                    RootLiveDumperEngine.LoadedLibInfo best = libs.get(0);
                    int bestScore = -1;
                    for (RootLiveDumperEngine.LoadedLibInfo li : libs) {
                        int sc = ElfArm64Patcher.scoreGameLibrary(li.shortName, li.sizeBytes);
                        if (sc > bestScore) { bestScore = sc; best = li; }
                    }
                    final String chosen = best.shortName;
                    final String baseHex = best.baseHex;
                    tvOut.post(() -> tvOut.setText("Dumping " + chosen + " (" + baseHex + ") with ELF64 fix..."));
                    RootLiveDumperEngine.DumpResult dr = RootLiveDumperEngine.dumpRunningSo(this, pkg, chosen);
                    tvOut.post(() -> tvOut.setText(dr.success
                            ? ("SUCCESS! Dumped " + chosen + "\nSaved: " + dr.savedFile.getAbsolutePath())
                            : ("Dump failed: " + dr.message)));
                } catch (Throwable e) {
                    tvOut.post(() -> tvOut.setText("VMOS/Root Dump Error: " + e.getMessage()));
                }
            });
        });

        btnRootDumpMeta.setOnClickListener(v -> {
            String pkg = targetPkg.isEmpty() ? "com.pubg.imobile" : targetPkg;
            tvOut.setText("Scanning " + pkg + " RAM for Unity global-metadata.dat...");
            executor.execute(() -> {
                RootLiveDumperEngine.DumpResult dr = RootLiveDumperEngine.dumpRunningUnityMetadata(this, pkg);
                tvOut.post(() -> tvOut.setText(dr.success
                        ? ("SUCCESS! Unity Metadata Dumped\nSaved: " + dr.savedFile.getAbsolutePath())
                        : ("Meta Dump failed: " + dr.message)));
            });
        });

        bTrue.setOnClickListener(v -> { copyText("20 00 80 52 C0 03 5F D6"); tvOut.setText("Copied ARM64 Return True:\n20 00 80 52 C0 03 5F D6"); });
        bFalse.setOnClickListener(v -> { copyText("00 00 80 52 C0 03 5F D6"); tvOut.setText("Copied ARM64 Return False:\n00 00 80 52 C0 03 5F D6"); });
        bNop.setOnClickListener(v -> { copyText("1F 20 03 D5"); tvOut.setText("Copied ARM64 NOP:\n1F 20 03 D5"); });
        bOpen.setOnClickListener(v -> {
            togglePanel();
            Intent i = new Intent(this, MainActivity.class);
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(i);
        });

        int w = Math.min(getResources().getDisplayMetrics().widthPixels - dp(24), dp(350));
        panelParams = new WindowManager.LayoutParams(
                w, WindowManager.LayoutParams.WRAP_CONTENT,
                overlayWindowType(),
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
                PixelFormat.TRANSLUCENT);
        panelParams.gravity = Gravity.CENTER;
        panelView = card;
        try {
            wm.addView(panelView, panelParams);
        } catch (Throwable ignored) {}
    }

    private String readRootModuleMaps(String pkg) {
        if (pkg == null || pkg.isEmpty()) return "No target package selected.";
        try {
            String cmd = "PID=$(pidof " + pkg + " | awk '{print $1}'); "
                    + "if [ -z \"$PID\" ]; then echo 'Game is not running (launch game first)'; exit 0; fi; "
                    + "echo \"PID: $PID\"; "
                    + "grep '\\.so$' /proc/$PID/maps | grep -v '/system/' | grep -v '/apex/' | awk '{print $1 \" | \" $6}' | head -n 25";
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append("\n");
            p.waitFor();
            return sb.length() > 0 ? sb.toString().trim() : "Root output empty (grant su or launch game).";
        } catch (Throwable e) {
            return "Root (su) not available on this device.\nUse 1-Tap 'Inject Floating MemScanner' in Modder tab for Non-Root in-game RAM scanning!";
        }
    }

    private void copyText(String s) {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("DetorFloat", s));
                Toast.makeText(this, "Copied: " + s, Toast.LENGTH_SHORT).show();
            }
        } catch (Throwable ignored) {}
    }

    private EditText makeInput(String hint) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(Color.parseColor("#64748B"));
        et.setTextColor(Color.WHITE);
        et.setTextSize(11f);
        et.setSingleLine(true);
        et.setPadding(dp(8), dp(4), dp(8), dp(4));
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(6));
        g.setColor(Color.parseColor("#1E293B"));
        et.setBackground(g);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(34));
        lp.topMargin = dp(4);
        et.setLayoutParams(lp);
        return et;
    }

    private Button makeBtn(String label, String hex) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(10f);
        b.setTextColor(Color.parseColor(hex));
        b.setPadding(dp(6), 0, dp(6), 0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(dp(28));
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(6));
        g.setColor(Color.parseColor("#1E293B"));
        g.setStroke(dp(1), Color.parseColor(hex));
        b.setBackground(g);
        return b;
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        if (wm != null) {
            if (panelView != null) try { wm.removeView(panelView); } catch (Throwable ignored) {}
            if (bubbleView != null) try { wm.removeView(bubbleView); } catch (Throwable ignored) {}
        }
        executor.shutdownNow();
    }
}
