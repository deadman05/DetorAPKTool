package com.detorlab.sigkill;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Application;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Detor v6.1 Ultra In-Game Floating Mod Menu (Live ON/OFF mprotect switches) + RAM Scanner.
 * Runs inside the target game process with ZERO Root and ZERO SYSTEM_ALERT_WINDOW needed!
 */
public final class DetorMemOverlay {

    private static volatile boolean sInstalled = false;
    private static volatile boolean sConfigLoaded = false;
    private static final String TAG_BUBBLE = "detor_mem_bubble_v61";
    private static final String TAG_PANEL = "detor_mem_panel_v61";
    private static final ExecutorService sExec = Executors.newSingleThreadExecutor();
    private static final Handler sMain = new Handler(Looper.getMainLooper());

    private static String sMenuTitle = "Detor Mod Menu • @DetorLab";
    private static String sMenuAuthor = "@DetorLab";
    private static String sAccentHex = "#10B981";
    private static boolean sIncludeRamTab = true;
    private static final List<ModToggleItem> sModItems = new ArrayList<ModToggleItem>();
    private static int sActiveTab = 0; // 0 = Mod Menu, 1 = RAM Scanner
    private static int sSelectedType = 0; // 0=I32, 1=FLT, 2=I64, 3=DBL
    private static int sFrozenCount = 0;
    private static int sLastHitCount = 0;

    private static final class ModToggleItem {
        String name;
        String lib;
        long vaddr;
        String fileOffsetHex;
        String patchHex;
        String origHex;
        boolean enabled;
        boolean autoApply;

        ModToggleItem(String name, String lib, long vaddr, String fileOffsetHex, String patchHex, String origHex, boolean autoApply) {
            this.name = name;
            this.lib = lib;
            this.vaddr = vaddr;
            this.fileOffsetHex = fileOffsetHex;
            this.patchHex = patchHex;
            this.origHex = origHex;
            this.enabled = false;
            this.autoApply = autoApply;
        }
    }

    private DetorMemOverlay() {}

    public static void install(Application app) {
        if (sInstalled || app == null) return;
        sInstalled = true;
        DetorMemNative.ensureLoaded();
        loadModMenuConfig(app);
        try {
            app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
                @Override
                public void onActivityResumed(final Activity activity) {
                    sMain.postDelayed(new Runnable() {
                        @Override
                        public void run() {
                            attachBubble(activity);
                            runAutoApplyTogglesOnce();
                        }
                    }, 500L);
                }
                @Override public void onActivityCreated(Activity a, Bundle b) {}
                @Override public void onActivityStarted(Activity a) {}
                @Override public void onActivityPaused(Activity a) {}
                @Override public void onActivityStopped(Activity a) {}
                @Override public void onActivitySaveInstanceState(Activity a, Bundle b) {}
                @Override public void onActivityDestroyed(Activity a) {}
            });
        } catch (Throwable ignored) {}
    }

    private static synchronized void loadModMenuConfig(Context ctx) {
        if (sConfigLoaded || ctx == null) return;
        sConfigLoaded = true;
        try {
            InputStream is = ctx.getAssets().open("detor_modmenu.json");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int len;
            while ((len = is.read(buf)) > 0) bos.write(buf, 0, len);
            is.close();

            String json = new String(bos.toByteArray(), "UTF-8");
            JSONObject root = new JSONObject(json);
            String t = root.optString("title", "");
            if (t != null && t.trim().length() > 0) sMenuTitle = t.trim();
            String au = root.optString("author", "");
            if (au != null && au.trim().length() > 0) sMenuAuthor = au.trim();
            String ac = root.optString("accentColor", "");
            if (ac != null && ac.startsWith("#") && ac.length() == 7) sAccentHex = ac;
            sIncludeRamTab = root.optBoolean("includeRamScanner", true);

            JSONArray arr = root.optJSONArray("mods");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject o = arr.getJSONObject(i);
                    String name = o.optString("name", "Mod #" + (i + 1));
                    String lib = o.optString("lib", "libgame.so");
                    String vaddrStr = o.optString("vaddr", o.optString("fileOffset", "0x0"));
                    String foffStr = o.optString("fileOffset", vaddrStr);
                    String patchHex = o.optString("patchHex", "");
                    String origHex = o.optString("origHex", "");
                    long vaddr = parseHexLong(vaddrStr);
                    if (vaddr > 0 && patchHex.length() >= 2) {
                        boolean autoAp = o.optBoolean("autoApply", false);
                        sModItems.add(new ModToggleItem(name, lib, vaddr, foffStr, patchHex, origHex, autoAp));
                    }
                }
            }
            if (sModItems.isEmpty()) {
                sActiveTab = 1; // Default to RAM Scanner if no .so toggles bundled
            }
        } catch (Throwable ignored) {
            if (sModItems.isEmpty()) sActiveTab = 1;
        }
    }

    private static long parseHexLong(String s) {
        if (s == null) return 0L;
        String clean = s.trim();
        if (clean.startsWith("0x") || clean.startsWith("0X")) clean = clean.substring(2);
        try {
            return Long.parseLong(clean, 16);
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    private static int dp(Context ctx, int val) {
        return (int) TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, val, ctx.getResources().getDisplayMetrics());
    }

    private static void attachBubble(final Activity act) {
        if (act == null || act.isFinishing()) return;
        try {
            View decor = act.getWindow() != null ? act.getWindow().getDecorView() : null;
            if (!(decor instanceof FrameLayout)) return;
            final FrameLayout root = (FrameLayout) decor;
            if (root.findViewWithTag(TAG_BUBBLE) != null) return;

            final TextView bubble = new TextView(act);
            bubble.setTag(TAG_BUBBLE);
            bubble.setText("D");
            bubble.setTextColor(Color.parseColor(sAccentHex));
            bubble.setTextSize(18f);
            bubble.setTypeface(Typeface.DEFAULT_BOLD);
            bubble.setGravity(Gravity.CENTER);

            GradientDrawable bg = new GradientDrawable();
            bg.setShape(GradientDrawable.OVAL);
            bg.setColor(Color.parseColor("#E60F172A"));
            bg.setStroke(dp(act, 2), Color.parseColor(sAccentHex));
            bubble.setBackground(bg);

            int size = dp(act, 46);
            final FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(size, size);
            lp.gravity = Gravity.TOP | Gravity.START;
            lp.leftMargin = dp(act, 14);
            lp.topMargin = dp(act, 84);

            bubble.setOnTouchListener(new View.OnTouchListener() {
                private float downX, downY;
                private int startL, startT;
                private boolean moved;

                @Override
                public boolean onTouch(View v, MotionEvent ev) {
                    int action = ev.getAction();
                    if (action == MotionEvent.ACTION_DOWN) {
                        downX = ev.getRawX();
                        downY = ev.getRawY();
                        startL = lp.leftMargin;
                        startT = lp.topMargin;
                        moved = false;
                        return true;
                    } else if (action == MotionEvent.ACTION_MOVE) {
                        int dx = (int) (ev.getRawX() - downX);
                        int dy = (int) (ev.getRawY() - downY);
                        if (Math.abs(dx) > 8 || Math.abs(dy) > 8) moved = true;
                        lp.leftMargin = Math.max(0, startL + dx);
                        lp.topMargin = Math.max(0, startT + dy);
                        v.setLayoutParams(lp);
                        return true;
                    } else if (action == MotionEvent.ACTION_UP) {
                        if (!moved) togglePanel(act, root);
                        return true;
                    }
                    return false;
                }
            });

            root.addView(bubble, lp);
        } catch (Throwable ignored) {}
    }

    private static void togglePanel(final Activity act, final FrameLayout root) {
        View existing = root.findViewWithTag(TAG_PANEL);
        if (existing != null) {
            root.removeView(existing);
            return;
        }
        if (!DetorMemNative.ensureLoaded()) {
            Toast.makeText(act, "libdetormem.so load failed (ARM64 required)", Toast.LENGTH_LONG).show();
            return;
        }
        loadModMenuConfig(act);

        final LinearLayout panel = new LinearLayout(act);
        panel.setTag(TAG_PANEL);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(act, 10), dp(act, 10), dp(act, 10), dp(act, 10));

        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setCornerRadius(dp(act, 14));
        cardBg.setColor(Color.parseColor("#F40B1220"));
        cardBg.setStroke(dp(act, 1), Color.parseColor(sAccentHex));
        panel.setBackground(cardBg);

        // Header Row
        LinearLayout header = new LinearLayout(act);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(act);
        title.setText(sMenuTitle + " • " + sMenuAuthor);
        title.setTextColor(Color.parseColor(sAccentHex));
        title.setTextSize(13f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        header.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button btnClose = makeMiniBtn(act, "X", "#EF4444");
        btnClose.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { root.removeView(panel); }
        });
        header.addView(btnClose);
        panel.addView(header);

        // 2-Tab Bar: Mod Menu | RAM Scanner
        LinearLayout tabBar = new LinearLayout(act);
        tabBar.setOrientation(LinearLayout.HORIZONTAL);
        tabBar.setPadding(0, dp(act, 6), 0, dp(act, 6));
        final Button btnTabMenu = makeMiniBtn(act, "Mod Menu (" + sModItems.size() + ")", sActiveTab == 0 ? "#10B981" : "#64748B");
        final Button btnTabScan = makeMiniBtn(act, "RAM Scanner", sActiveTab == 1 ? "#06B6D4" : "#64748B");
        tabBar.addView(btnTabMenu, new LinearLayout.LayoutParams(0, dp(act, 30), 1f));
        LinearLayout.LayoutParams tp2 = new LinearLayout.LayoutParams(0, dp(act, 30), 1f);
        tp2.leftMargin = dp(act, 6);
        btnTabScan.setVisibility(sIncludeRamTab ? View.VISIBLE : View.GONE);
        tabBar.addView(btnTabScan, tp2);
        panel.addView(tabBar);

        // Container 1: MOD MENU (Live ON/OFF Switches)
        final LinearLayout modMenuBox = new LinearLayout(act);
        modMenuBox.setOrientation(LinearLayout.VERTICAL);

        LinearLayout modActions = new LinearLayout(act);
        modActions.setOrientation(LinearLayout.HORIZONTAL);
        Button btnAllOn = makeMiniBtn(act, "All ON", "#10B981");
        Button btnAllOff = makeMiniBtn(act, "All OFF", "#EF4444");
        Button btnLiveAdd = makeMiniBtn(act, "+ Live Patch", "#F59E0B");
        modActions.addView(btnAllOn, new LinearLayout.LayoutParams(0, dp(act, 28), 1f));
        LinearLayout.LayoutParams ma2 = new LinearLayout.LayoutParams(0, dp(act, 28), 1f);
        ma2.leftMargin = dp(act, 4);
        modActions.addView(btnAllOff, ma2);
        LinearLayout.LayoutParams ma3 = new LinearLayout.LayoutParams(0, dp(act, 28), 1.25f);
        ma3.leftMargin = dp(act, 4);
        modActions.addView(btnLiveAdd, ma3);
        modMenuBox.addView(modActions);

        final TextView tvModStatus = new TextView(act);
        tvModStatus.setTextColor(Color.parseColor("#94A3B8"));
        tvModStatus.setTextSize(10f);
        tvModStatus.setPadding(0, dp(act, 4), 0, dp(act, 4));
        modMenuBox.addView(tvModStatus);

        ScrollView modScroll = new ScrollView(act);
        final LinearLayout modListContainer = new LinearLayout(act);
        modListContainer.setOrientation(LinearLayout.VERTICAL);
        modScroll.addView(modListContainer);
        modMenuBox.addView(modScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(act, 215)));

        final Runnable[] renderModMenuRef = new Runnable[1];
        renderModMenuRef[0] = new Runnable() {
            @Override
            public void run() {
                modListContainer.removeAllViews();
                btnTabMenu.setText("Mod Menu (" + sModItems.size() + ")");
                int onCnt = 0;
                for (int i = 0; i < sModItems.size(); i++) {
                    if (sModItems.get(i).enabled) onCnt++;
                }
                tvModStatus.setText("Live ARM64 mprotect Patches: " + onCnt + " / " + sModItems.size() + " ON");

                if (sModItems.isEmpty()) {
                    TextView empty = new TextView(act);
                    empty.setText("No preset .so toggles bundled.\nTap '+ Live Patch' to test any lib.so offset live, or switch to RAM Scanner!");
                    empty.setTextColor(Color.parseColor("#94A3B8"));
                    empty.setTextSize(11f);
                    empty.setPadding(dp(act, 8), dp(act, 14), dp(act, 8), dp(act, 14));
                    modListContainer.addView(empty);
                    return;
                }

                for (int i = 0; i < sModItems.size(); i++) {
                    final ModToggleItem item = sModItems.get(i);
                    LinearLayout row = new LinearLayout(act);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(dp(act, 8), dp(act, 6), dp(act, 8), dp(act, 6));

                    GradientDrawable rbg = new GradientDrawable();
                    rbg.setCornerRadius(dp(act, 8));
                    rbg.setColor(Color.parseColor("#111C30"));
                    rbg.setStroke(dp(act, 1), Color.parseColor(item.enabled ? "#10B981" : "#1E293B"));
                    row.setBackground(rbg);

                    LinearLayout txtCol = new LinearLayout(act);
                    txtCol.setOrientation(LinearLayout.VERTICAL);
                    TextView tvName = new TextView(act);
                    tvName.setText(item.name);
                    tvName.setTextColor(Color.WHITE);
                    tvName.setTextSize(11.5f);
                    tvName.setTypeface(Typeface.DEFAULT_BOLD);
                    TextView tvSub = new TextView(act);
                    tvSub.setText(item.lib + " @ " + item.fileOffsetHex + "  [" + item.patchHex + "]");
                    tvSub.setTextColor(Color.parseColor("#64748B"));
                    tvSub.setTextSize(9.5f);
                    tvSub.setTypeface(Typeface.MONOSPACE);
                    txtCol.addView(tvName);
                    txtCol.addView(tvSub);
                    row.addView(txtCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                    Button btnToggle = makeMiniBtn(act, item.enabled ? "ON" : "OFF", item.enabled ? "#10B981" : "#64748B");
                    View.OnClickListener toggleClick = new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            boolean want = !item.enabled;
                            String res = DetorMemNative.nativeTogglePatch(item.lib, item.vaddr, item.patchHex, item.origHex, want);
                            if (res != null && res.startsWith("OK|")) {
                                item.enabled = want;
                                Toast.makeText(act, (want ? "ON: " : "OFF: ") + item.name, Toast.LENGTH_SHORT).show();
                            } else {
                                Toast.makeText(act, res != null ? res : "Toggle failed", Toast.LENGTH_LONG).show();
                            }
                            renderModMenuRef[0].run();
                        }
                    };
                    btnToggle.setOnClickListener(toggleClick);
                    row.setOnClickListener(toggleClick);
                    row.addView(btnToggle, new LinearLayout.LayoutParams(dp(act, 52), dp(act, 28)));

                    LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                    rlp.bottomMargin = dp(act, 6);
                    modListContainer.addView(row, rlp);
                }
            }
        };

        btnAllOn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                int ok = 0;
                for (int i = 0; i < sModItems.size(); i++) {
                    ModToggleItem item = sModItems.get(i);
                    if (!item.enabled) {
                        String res = DetorMemNative.nativeTogglePatch(item.lib, item.vaddr, item.patchHex, item.origHex, true);
                        if (res != null && res.startsWith("OK|")) { item.enabled = true; ok++; }
                    }
                }
                Toast.makeText(act, "Enabled " + ok + " mod(s)", Toast.LENGTH_SHORT).show();
                renderModMenuRef[0].run();
            }
        });

        btnAllOff.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                int ok = 0;
                for (int i = 0; i < sModItems.size(); i++) {
                    ModToggleItem item = sModItems.get(i);
                    if (item.enabled) {
                        String res = DetorMemNative.nativeTogglePatch(item.lib, item.vaddr, item.patchHex, item.origHex, false);
                        if (res != null && res.startsWith("OK|")) { item.enabled = false; ok++; }
                    }
                }
                Toast.makeText(act, "Restored " + ok + " mod(s) to original bytes", Toast.LENGTH_SHORT).show();
                renderModMenuRef[0].run();
            }
        });

        btnLiveAdd.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                promptAddLivePatch(act, renderModMenuRef[0]);
            }
        });

        // Container 2: RAM SCANNER
        final LinearLayout ramBox = buildRamScannerView(act);

        panel.addView(modMenuBox);
        panel.addView(ramBox);

        final Runnable syncTabs = new Runnable() {
            @Override
            public void run() {
                modMenuBox.setVisibility(sActiveTab == 0 ? View.VISIBLE : View.GONE);
                ramBox.setVisibility(sActiveTab == 1 ? View.VISIBLE : View.GONE);
                styleMiniBtn(act, btnTabMenu, sActiveTab == 0 ? "#10B981" : "#64748B");
                styleMiniBtn(act, btnTabScan, sActiveTab == 1 ? "#06B6D4" : "#64748B");
                if (sActiveTab == 0) renderModMenuRef[0].run();
            }
        };

        btnTabMenu.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sActiveTab = 0; syncTabs.run(); }
        });
        btnTabScan.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sActiveTab = 1; syncTabs.run(); }
        });

        int panelW = Math.min(act.getResources().getDisplayMetrics().widthPixels - dp(act, 24), dp(act, 365));
        FrameLayout.LayoutParams plp = new FrameLayout.LayoutParams(panelW, ViewGroup.LayoutParams.WRAP_CONTENT);
        plp.gravity = Gravity.CENTER;
        root.addView(panel, plp);
        syncTabs.run();
    }

    private static void promptAddLivePatch(final Activity act, final Runnable onAdded) {
        LinearLayout box = new LinearLayout(act);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(act, 16), dp(act, 10), dp(act, 16), dp(act, 4));

        final EditText etName = new EditText(act);
        etName.setHint("Mod Name (e.g. Infinite Fuel)");
        etName.setSingleLine(true);
        final EditText etLib = new EditText(act);
        etLib.setHint("Library (e.g. libgame.so)");
        etLib.setText("libgame.so");
        etLib.setSingleLine(true);
        final EditText etOff = new EditText(act);
        etOff.setHint("VAddr / Offset Hex (e.g. 0x4D1A84)");
        etOff.setSingleLine(true);
        final EditText etHex = new EditText(act);
        etHex.setHint("ARM64 Patch Hex (e.g. 1F 20 03 D5)");
        etHex.setText("1F 20 03 D5");
        etHex.setSingleLine(true);

        box.addView(etName);
        box.addView(etLib);
        box.addView(etOff);
        box.addView(etHex);

        new AlertDialog.Builder(act)
                .setTitle("Add Live Runtime Patch Toggle")
                .setView(box)
                .setPositiveButton("Add Toggle", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        String nm = etName.getText().toString().trim();
                        if (nm.isEmpty()) nm = "Custom Live Patch";
                        String lib = etLib.getText().toString().trim();
                        String offStr = etOff.getText().toString().trim();
                        String hex = etHex.getText().toString().trim();
                        long vaddr = parseHexLong(offStr);
                        if (lib.isEmpty() || vaddr <= 0 || hex.length() < 2) {
                            Toast.makeText(act, "Valid lib, hex offset & bytes daalein", Toast.LENGTH_SHORT).show();
                            return;
                        }
                        sModItems.add(new ModToggleItem(nm, lib, vaddr, offStr, hex, "", false));
                        if (onAdded != null) onAdded.run();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private static LinearLayout buildRamScannerView(final Activity act) {
        LinearLayout ramBox = new LinearLayout(act);
        ramBox.setOrientation(LinearLayout.VERTICAL);

        LinearLayout topTools = new LinearLayout(act);
        topTools.setOrientation(LinearLayout.HORIZONTAL);
        Button btnLibs = makeMiniBtn(act, "Libs", "#06B6D4");
        Button btnDumpSo = makeMiniBtn(act, "Dump .so", "#10B981");
        Button btnDumpMeta = makeMiniBtn(act, "Dump Meta", "#A855F7");
        Button btnReset = makeMiniBtn(act, "Reset", "#F59E0B");
        topTools.addView(btnLibs, new LinearLayout.LayoutParams(0, dp(act, 28), 0.85f));
        LinearLayout.LayoutParams d1 = new LinearLayout.LayoutParams(0, dp(act, 28), 1.1f);
        d1.leftMargin = dp(act, 4);
        topTools.addView(btnDumpSo, d1);
        LinearLayout.LayoutParams d2 = new LinearLayout.LayoutParams(0, dp(act, 28), 1.15f);
        d2.leftMargin = dp(act, 4);
        topTools.addView(btnDumpMeta, d2);
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(0, dp(act, 28), 0.85f);
        rlp.leftMargin = dp(act, 4);
        topTools.addView(btnReset, rlp);
        ramBox.addView(topTools);

        // Type Selector Row
        LinearLayout typeRow = new LinearLayout(act);
        typeRow.setOrientation(LinearLayout.HORIZONTAL);
        typeRow.setPadding(0, dp(act, 5), 0, dp(act, 4));
        final String[] typeNames = {"I32", "FLT", "I64", "DBL"};
        final Button[] typeBtns = new Button[4];
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            Button tb = makeMiniBtn(act, typeNames[i], idx == sSelectedType ? "#10B981" : "#64748B");
            typeBtns[i] = tb;
            tb.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    sSelectedType = idx;
                    for (int k = 0; k < 4; k++) {
                        styleMiniBtn(act, typeBtns[k], k == sSelectedType ? "#10B981" : "#64748B");
                    }
                }
            });
            typeRow.addView(tb, new LinearLayout.LayoutParams(0, dp(act, 28), 1f));
        }
        ramBox.addView(typeRow);

        // Value input + Scan / Refine
        LinearLayout inputRow = new LinearLayout(act);
        inputRow.setOrientation(LinearLayout.HORIZONTAL);
        final EditText etVal = new EditText(act);
        etVal.setHint("Value (coins, hp, pos)");
        etVal.setHintTextColor(Color.parseColor("#64748B"));
        etVal.setTextColor(Color.WHITE);
        etVal.setTextSize(12f);
        etVal.setSingleLine(true);
        etVal.setPadding(dp(act, 8), dp(act, 4), dp(act, 8), dp(act, 4));
        GradientDrawable inBg = new GradientDrawable();
        inBg.setCornerRadius(dp(act, 6));
        inBg.setColor(Color.parseColor("#1E293B"));
        etVal.setBackground(inBg);

        Button btnScan = makeMiniBtn(act, "Scan", "#10B981");
        Button btnRefine = makeMiniBtn(act, "Refine", "#06B6D4");
        inputRow.addView(etVal, new LinearLayout.LayoutParams(0, dp(act, 34), 1.4f));
        inputRow.addView(btnScan);
        inputRow.addView(btnRefine);
        ramBox.addView(inputRow);

        // Fuzzy Unknown Row
        LinearLayout fuzzyRow = new LinearLayout(act);
        fuzzyRow.setOrientation(LinearLayout.HORIZONTAL);
        fuzzyRow.setPadding(0, dp(act, 5), 0, dp(act, 4));
        Button btnUnk = makeMiniBtn(act, "Unknown", "#A855F7");
        Button btnInc = makeMiniBtn(act, "Inc +", "#10B981");
        Button btnDec = makeMiniBtn(act, "Dec -", "#EF4444");
        Button btnChg = makeMiniBtn(act, "Chg", "#F59E0B");
        Button btnSame = makeMiniBtn(act, "Same", "#64748B");
        fuzzyRow.addView(btnUnk, new LinearLayout.LayoutParams(0, dp(act, 28), 1.3f));
        fuzzyRow.addView(btnInc, new LinearLayout.LayoutParams(0, dp(act, 28), 1f));
        fuzzyRow.addView(btnDec, new LinearLayout.LayoutParams(0, dp(act, 28), 1f));
        fuzzyRow.addView(btnChg, new LinearLayout.LayoutParams(0, dp(act, 28), 1f));
        fuzzyRow.addView(btnSame, new LinearLayout.LayoutParams(0, dp(act, 28), 1f));
        ramBox.addView(fuzzyRow);

        final TextView tvStatus = new TextView(act);
        tvStatus.setText("Type: " + typeNames[sSelectedType] + " | Hits: " + sLastHitCount + " | Frozen: " + sFrozenCount);
        tvStatus.setTextColor(Color.parseColor("#94A3B8"));
        tvStatus.setTextSize(10f);
        tvStatus.setPadding(0, dp(act, 2), 0, dp(act, 4));
        ramBox.addView(tvStatus);

        final List<String> rows = new ArrayList<String>();
        final ArrayAdapter<String> adapter = new ArrayAdapter<String>(act, android.R.layout.simple_list_item_1, rows) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(Color.parseColor("#E2E8F0"));
                tv.setTextSize(10.5f);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setPadding(dp(act, 6), dp(act, 4), dp(act, 6), dp(act, 4));
                return tv;
            }
        };
        final ListView lv = new ListView(act);
        lv.setAdapter(adapter);
        lv.setBackgroundColor(Color.parseColor("#0F172A"));
        ramBox.addView(lv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(act, 145)));

        final Runnable refreshResults = new Runnable() {
            @Override
            public void run() {
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        final String[] res = DetorMemNative.nativeGetResults(80);
                        sMain.post(new Runnable() {
                            @Override
                            public void run() {
                                rows.clear();
                                if (res != null) {
                                    for (int i = 0; i < res.length; i++) rows.add(res[i]);
                                }
                                adapter.notifyDataSetChanged();
                                tvStatus.setText("Type: " + typeNames[sSelectedType]
                                        + " | Hits: " + sLastHitCount
                                        + " | Shown: " + rows.size()
                                        + " | Frozen: " + sFrozenCount);
                            }
                        });
                    }
                });
            }
        };

        btnReset.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                DetorMemNative.nativeReset();
                DetorMemNative.nativeClearFreezes();
                sLastHitCount = 0;
                sFrozenCount = 0;
                rows.clear();
                adapter.notifyDataSetChanged();
                tvStatus.setText("Reset done! Ready for new scan.");
            }
        });

        btnDumpSo.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                tvStatus.setText("Loading game .so list for Non-Root Dump...");
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        final String[] libs = DetorMemNative.nativeGetLoadedLibs();
                        sMain.post(new Runnable() {
                            @Override
                            public void run() {
                                if (libs == null || libs.length == 0) {
                                    Toast.makeText(act, "No game .so loaded yet", Toast.LENGTH_SHORT).show();
                                    return;
                                }
                                new AlertDialog.Builder(act)
                                        .setTitle("Non-Root Live .so Dump (ELF Fix)")
                                        .setItems(libs, new DialogInterface.OnClickListener() {
                                            @Override
                                            public void onClick(DialogInterface d, int which) {
                                                String row = libs[which];
                                                final String libName = row.contains("|")
                                                        ? row.substring(row.indexOf('|') + 1).trim() : row.trim();
                                                tvStatus.setText("Dumping " + libName + " from RAM...");
                                                sExec.execute(new Runnable() {
                                                    @Override
                                                    public void run() {
                                                        File dir = act.getExternalFilesDir("DetorDumps");
                                                        if (dir == null) dir = act.getFilesDir();
                                                        if (!dir.exists()) dir.mkdirs();
                                                        File outF = new File(dir, "dumped_" + libName);
                                                        final String res = DetorMemNative.nativeDumpLoadedSo(libName, outF.getAbsolutePath());
                                                        sMain.post(new Runnable() {
                                                            @Override
                                                            public void run() {
                                                                tvStatus.setText(res);
                                                                Toast.makeText(act, res, Toast.LENGTH_LONG).show();
                                                            }
                                                        });
                                                    }
                                                });
                                            }
                                        })
                                        .setNegativeButton("Cancel", null)
                                        .show();
                            }
                        });
                    }
                });
            }
        });

        btnDumpMeta.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                tvStatus.setText("Scanning RAM for decrypted Unity global-metadata.dat...");
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        File dir = act.getExternalFilesDir("DetorDumps");
                        if (dir == null) dir = act.getFilesDir();
                        if (!dir.exists()) dir.mkdirs();
                        File outF = new File(dir, "global-metadata.dat");
                        final String res = DetorMemNative.nativeDumpUnityMetadata(outF.getAbsolutePath());
                        sMain.post(new Runnable() {
                            @Override
                            public void run() {
                                tvStatus.setText(res);
                                Toast.makeText(act, res, Toast.LENGTH_LONG).show();
                            }
                        });
                    }
                });
            }
        });

        btnLibs.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        final String[] libs = DetorMemNative.nativeGetLoadedLibs();
                        sMain.post(new Runnable() {
                            @Override
                            public void run() {
                                StringBuilder sb = new StringBuilder();
                                if (libs != null && libs.length > 0) {
                                    for (int i = 0; i < libs.length; i++) sb.append(libs[i]).append("\n");
                                } else {
                                    sb.append("No app .so libraries found");
                                }
                                showTextPopup(act, "Loaded Game .so Base Addresses", sb.toString());
                            }
                        });
                    }
                });
            }
        });

        btnScan.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                final String val = etVal.getText().toString().trim();
                if (val.isEmpty()) { Toast.makeText(act, "Enter value to scan", Toast.LENGTH_SHORT).show(); return; }
                tvStatus.setText("Scanning RAM for " + val + "...");
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        sLastHitCount = DetorMemNative.nativeScanExact(sSelectedType, val);
                        refreshResults.run();
                    }
                });
            }
        });

        btnRefine.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                final String val = etVal.getText().toString().trim();
                if (val.isEmpty()) return;
                tvStatus.setText("Refining for " + val + "...");
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        sLastHitCount = DetorMemNative.nativeRefine(0, val);
                        refreshResults.run();
                    }
                });
            }
        });

        btnUnk.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                tvStatus.setText("Snapshotting RAM (Unknown initial)...");
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        sLastHitCount = DetorMemNative.nativeScanUnknownInit(sSelectedType);
                        refreshResults.run();
                    }
                });
            }
        });

        View.OnClickListener fuzzyListener = new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                final int mode = (v == btnInc) ? 1 : (v == btnDec ? 2 : (v == btnChg ? 3 : 4));
                tvStatus.setText("Filtering fuzzy results...");
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        sLastHitCount = DetorMemNative.nativeRefine(mode, "");
                        refreshResults.run();
                    }
                });
            }
        };
        btnInc.setOnClickListener(fuzzyListener);
        btnDec.setOnClickListener(fuzzyListener);
        btnChg.setOnClickListener(fuzzyListener);
        btnSame.setOnClickListener(fuzzyListener);

        lv.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int pos, long id) {
                if (pos >= 0 && pos < rows.size()) openResultAction(act, rows.get(pos), refreshResults);
            }
        });

        refreshResults.run();
        return ramBox;
    }

    private static void openResultAction(final Activity act, final String row, final Runnable refreshResults) {
        String[] parts = row.split("\\|");
        if (parts.length < 3) return;
        final String addrHex = parts[0].trim();
        final String curVal = parts[1].trim();
        final String modOffset = parts[2].trim();
        final long addr = parseHexLong(addrHex);
        if (addr <= 0) return;

        String[] acts = new String[]{
                "Edit Live Value (now: " + curVal + ")",
                "Freeze Value (Lock)",
                "Unfreeze Address",
                "Copy Offset (" + modOffset + ")",
                "Live Hex Dump (64 bytes)"
        };
        new AlertDialog.Builder(act)
                .setTitle(addrHex + "  [" + modOffset + "]")
                .setItems(acts, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        if (which == 0 || which == 1) {
                            promptWriteOrFreeze(act, addr, curVal, which == 1, refreshResults);
                        } else if (which == 2) {
                            sFrozenCount = DetorMemNative.nativeSetFreeze(addr, sSelectedType, curVal, false);
                            Toast.makeText(act, "Unfrozen " + addrHex, Toast.LENGTH_SHORT).show();
                            refreshResults.run();
                        } else if (which == 3) {
                            try {
                                ClipboardManager cm = (ClipboardManager) act.getSystemService(Context.CLIPBOARD_SERVICE);
                                if (cm != null) {
                                    cm.setPrimaryClip(ClipData.newPlainText("DetorOffset", modOffset));
                                    Toast.makeText(act, "Copied: " + modOffset, Toast.LENGTH_SHORT).show();
                                }
                            } catch (Throwable ignored) {}
                        } else if (which == 4) {
                            showTextPopup(act, "Hex @ " + addrHex, DetorMemNative.nativeHexDump(addr, 64));
                        }
                    }
                })
                .show();
    }

    private static void promptWriteOrFreeze(final Activity act, final long addr, final String curVal,
                                            final boolean freeze, final Runnable refreshResults) {
        final EditText et = new EditText(act);
        et.setText(curVal);
        et.setSingleLine(true);
        new AlertDialog.Builder(act)
                .setTitle(freeze ? "Freeze Live Value" : "Edit Live Value")
                .setView(et)
                .setPositiveButton(freeze ? "Freeze" : "Write", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        String nv = et.getText().toString().trim();
                        if (nv.isEmpty()) return;
                        if (freeze) {
                            sFrozenCount = DetorMemNative.nativeSetFreeze(addr, sSelectedType, nv, true);
                            Toast.makeText(act, "Frozen = " + nv, Toast.LENGTH_SHORT).show();
                        } else {
                            boolean ok = DetorMemNative.nativeWriteValue(addr, sSelectedType, nv);
                            Toast.makeText(act, ok ? ("Written = " + nv) : "Write failed", Toast.LENGTH_SHORT).show();
                        }
                        refreshResults.run();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private static void showTextPopup(Activity act, String title, String content) {
        ScrollView sv = new ScrollView(act);
        TextView tv = new TextView(act);
        tv.setText(content);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(10.5f);
        tv.setPadding(dp(act, 14), dp(act, 10), dp(act, 14), dp(act, 10));
        tv.setTextIsSelectable(true);
        sv.addView(tv);
        new AlertDialog.Builder(act)
                .setTitle(title)
                .setView(sv)
                .setPositiveButton("Close", null)
                .show();
    }

    private static Button makeMiniBtn(Context ctx, String text, String hexColor) {
        Button b = new Button(ctx);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(10f);
        b.setPadding(dp(ctx, 6), 0, dp(ctx, 6), 0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(dp(ctx, 28));
        styleMiniBtn(ctx, b, hexColor);
        return b;
    }

    private static void styleMiniBtn(Context ctx, Button b, String hexColor) {
        int col = Color.parseColor(hexColor);
        b.setTextColor(col);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(ctx, 6));
        g.setColor(Color.parseColor("#1E293B"));
        g.setStroke(dp(ctx, 1), col);
        b.setBackground(g);
    }

    private static volatile boolean sAutoAppliedDone = false;

    private static void runAutoApplyTogglesOnce() {
        if (sAutoAppliedDone || sModItems.isEmpty()) return;
        boolean anyAuto = false;
        for (int i = 0; i < sModItems.size(); i++) {
            if (sModItems.get(i).autoApply && !sModItems.get(i).enabled) { anyAuto = true; break; }
        }
        if (!anyAuto) { sAutoAppliedDone = true; return; }
        sMain.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (!DetorMemNative.ensureLoaded()) return;
                boolean allDone = true;
                for (int i = 0; i < sModItems.size(); i++) {
                    ModToggleItem it = sModItems.get(i);
                    if (it.autoApply && !it.enabled) {
                        String res = DetorMemNative.nativeTogglePatch(it.lib, it.vaddr, it.patchHex, it.origHex, true);
                        if (res != null && res.startsWith("OK|")) {
                            it.enabled = true;
                        } else {
                            allDone = false;
                        }
                    }
                }
                if (allDone) sAutoAppliedDone = true;
            }
        }, 1600L);
    }

}
