package com.detorlab.sigkill;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Application;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.SharedPreferences;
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
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Detor v7.2 Ultra In-Game No-Root Floating Mod Suite:
 *  - Tab 0 (Mods)  : Live ARM64 mprotect ON/OFF Toggles + Live SpeedHack (0.5x..10x) + Live Patch
 *  - Tab 1 (RAM)   : Exact/Fuzzy/XOR (Unity ObscuredInt) Scanner + Edit All/Freeze All + Struct +128B + Live .so RAM Dumper
 *  - Tab 2 (Saves) : No-Root In-Game SharedPreferences & Unity PlayerPrefs Live Editor
 *  - Tab 3 (Saved) : Live Address Bookmarks & Freeze Watchlist
 */
public final class DetorMemOverlay {

    private static volatile boolean sInstalled = false;
    private static volatile boolean sConfigLoaded = false;
    private static volatile boolean sAutoAppliedDone = false;
    private static final String TAG_BUBBLE = "detor_mem_bubble_v72";
    private static final String TAG_PANEL = "detor_mem_panel_v72";
    private static final ExecutorService sExec = Executors.newSingleThreadExecutor();
    private static final Handler sMain = new Handler(Looper.getMainLooper());

    private static String sMenuTitle = "Detor Mod Menu";
    private static String sMenuAuthor = "@DetorLab";
    private static String sAccentHex = "#10B981";
    private static boolean sIncludeRamTab = true;

    private static final List<ModToggleItem> sModItems = new ArrayList<ModToggleItem>();
    private static final List<BookmarkItem> sBookmarks = new ArrayList<BookmarkItem>();
    private static int sActiveTab = 0; // 0=Mods, 1=RAM, 2=Saves, 3=Saved
    private static int sSelectedType = 0; // 0=I32, 1=FLT, 2=I64, 3=DBL, 4=XOR
    private static float sCurrentSpeed = 1.0f;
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

    private static final class BookmarkItem {
        String label;
        long addr;
        int type; // 0..3 (or 4=XOR)
        String lastVal;
        String modOffset;
        boolean frozen;

        BookmarkItem(String label, long addr, int type, String lastVal, String modOffset) {
            this.label = label;
            this.addr = addr;
            this.type = type;
            this.lastVal = lastVal;
            this.modOffset = modOffset;
            this.frozen = false;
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
                    boolean autoAp = o.optBoolean("autoApply", false);
                    long vaddr = parseHexLong(vaddrStr);
                    if (vaddr > 0 && patchHex.length() >= 2) {
                        sModItems.add(new ModToggleItem(name, lib, vaddr, foffStr, patchHex, origHex, autoAp));
                    }
                }
            }
        } catch (Throwable ignored) {}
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
        DetorMemNative.ensureLoaded();
        loadModMenuConfig(act);

        final LinearLayout panel = new LinearLayout(act);
        panel.setTag(TAG_PANEL);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(act, 10), dp(act, 10), dp(act, 10), dp(act, 10));

        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setCornerRadius(dp(act, 14));
        cardBg.setColor(Color.parseColor("#F50B1220"));
        cardBg.setStroke(dp(act, 1), Color.parseColor(sAccentHex));
        panel.setBackground(cardBg);

        // Header Row
        LinearLayout header = new LinearLayout(act);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(act);
        title.setText(sMenuTitle + " • " + sMenuAuthor);
        title.setTextColor(Color.parseColor(sAccentHex));
        title.setTextSize(12.5f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        header.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button btnClose = makeMiniBtn(act, "X", "#EF4444");
        btnClose.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { root.removeView(panel); }
        });
        header.addView(btnClose);
        panel.addView(header);

        // 4-Tab Bar: Mods | RAM | Saves | Saved
        LinearLayout tabBar = new LinearLayout(act);
        tabBar.setOrientation(LinearLayout.HORIZONTAL);
        tabBar.setPadding(0, dp(act, 6), 0, dp(act, 6));
        final Button btnTabMods = makeMiniBtn(act, "Mods", sActiveTab == 0 ? sAccentHex : "#64748B");
        final Button btnTabRam = makeMiniBtn(act, "RAM", sActiveTab == 1 ? "#06B6D4" : "#64748B");
        final Button btnTabSaves = makeMiniBtn(act, "Saves", sActiveTab == 2 ? "#F59E0B" : "#64748B");
        final Button btnTabSaved = makeMiniBtn(act, "Saved", sActiveTab == 3 ? "#A855F7" : "#64748B");

        tabBar.addView(btnTabMods, makeTabLp(act, 0));
        btnTabRam.setVisibility(sIncludeRamTab ? View.VISIBLE : View.GONE);
        tabBar.addView(btnTabRam, makeTabLp(act, 4));
        tabBar.addView(btnTabSaves, makeTabLp(act, 4));
        btnTabSaved.setVisibility(sIncludeRamTab ? View.VISIBLE : View.GONE);
        tabBar.addView(btnTabSaved, makeTabLp(act, 4));
        panel.addView(tabBar);

        final Runnable[] renderSavedRef = new Runnable[1];
        final Runnable[] renderSavesRef = new Runnable[1];

        final LinearLayout modMenuBox = buildModMenuView(act);
        final LinearLayout ramBox = buildRamScannerView(act, renderSavedRef);
        final LinearLayout savesBox = buildSavesEditorView(act, renderSavesRef);
        final LinearLayout savedBox = buildBookmarksView(act, renderSavedRef);

        panel.addView(modMenuBox);
        panel.addView(ramBox);
        panel.addView(savesBox);
        panel.addView(savedBox);

        final Runnable syncTabs = new Runnable() {
            @Override
            public void run() {
                modMenuBox.setVisibility(sActiveTab == 0 ? View.VISIBLE : View.GONE);
                ramBox.setVisibility(sActiveTab == 1 ? View.VISIBLE : View.GONE);
                savesBox.setVisibility(sActiveTab == 2 ? View.VISIBLE : View.GONE);
                savedBox.setVisibility(sActiveTab == 3 ? View.VISIBLE : View.GONE);
                styleMiniBtn(act, btnTabMods, sActiveTab == 0 ? sAccentHex : "#64748B");
                styleMiniBtn(act, btnTabRam, sActiveTab == 1 ? "#06B6D4" : "#64748B");
                styleMiniBtn(act, btnTabSaves, sActiveTab == 2 ? "#F59E0B" : "#64748B");
                styleMiniBtn(act, btnTabSaved, sActiveTab == 3 ? "#A855F7" : "#64748B");
                if (sActiveTab == 2 && renderSavesRef[0] != null) renderSavesRef[0].run();
                if (sActiveTab == 3 && renderSavedRef[0] != null) renderSavedRef[0].run();
            }
        };

        btnTabMods.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sActiveTab = 0; syncTabs.run(); }
        });
        btnTabRam.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sActiveTab = 1; syncTabs.run(); }
        });
        btnTabSaves.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sActiveTab = 2; syncTabs.run(); }
        });
        btnTabSaved.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sActiveTab = 3; syncTabs.run(); }
        });

        int panelW = Math.min(act.getResources().getDisplayMetrics().widthPixels - dp(act, 20), dp(act, 370));
        FrameLayout.LayoutParams plp = new FrameLayout.LayoutParams(panelW, ViewGroup.LayoutParams.WRAP_CONTENT);
        plp.gravity = Gravity.CENTER;
        root.addView(panel, plp);
        syncTabs.run();
    }

    private static LinearLayout.LayoutParams makeTabLp(Context ctx, int leftDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(ctx, 29), 1f);
        if (leftDp > 0) lp.leftMargin = dp(ctx, leftDp);
        return lp;
    }

    // ==================== TAB 0: MOD MENU + LIVE SPEEDHACK ====================

    private static LinearLayout buildModMenuView(final Activity act) {
        LinearLayout modMenuBox = new LinearLayout(act);
        modMenuBox.setOrientation(LinearLayout.VERTICAL);

        // Built-in Live SpeedHack Strip (0.5x | 1x | 2x | 3x | 5x | 10x)
        final TextView tvSpeedLabel = new TextView(act);
        tvSpeedLabel.setText("Live SpeedHack: " + sCurrentSpeed + "x");
        tvSpeedLabel.setTextColor(Color.parseColor("#06B6D4"));
        tvSpeedLabel.setTextSize(10.5f);
        tvSpeedLabel.setTypeface(Typeface.DEFAULT_BOLD);
        modMenuBox.addView(tvSpeedLabel);

        LinearLayout speedRow = new LinearLayout(act);
        speedRow.setOrientation(LinearLayout.HORIZONTAL);
        speedRow.setPadding(0, dp(act, 3), 0, dp(act, 6));
        final float[] speeds = new float[]{0.5f, 1.0f, 2.0f, 3.0f, 5.0f, 10.0f};
        final String[] sLabels = new String[]{"0.5x", "1x", "2x", "3x", "5x", "10x"};
        final Button[] sBtns = new Button[speeds.length];
        for (int i = 0; i < speeds.length; i++) {
            final int idx = i;
            boolean active = Math.abs(sCurrentSpeed - speeds[i]) < 0.05f;
            Button sb = makeMiniBtn(act, sLabels[i], active ? "#06B6D4" : "#64748B");
            sBtns[i] = sb;
            sb.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (!DetorMemNative.ensureLoaded()) {
                        Toast.makeText(act, "Native engine unavailable", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String res = DetorMemNative.nativeSetSpeedHack(speeds[idx]);
                    sCurrentSpeed = speeds[idx];
                    tvSpeedLabel.setText("Live SpeedHack: " + sLabels[idx] + " (" + res + ")");
                    for (int k = 0; k < sBtns.length; k++) {
                        styleMiniBtn(act, sBtns[k], k == idx ? "#06B6D4" : "#64748B");
                    }
                }
            });
            LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(0, dp(act, 26), 1f);
            if (i > 0) slp.leftMargin = dp(act, 3);
            speedRow.addView(sb, slp);
        }
        modMenuBox.addView(speedRow);

        // Quick Actions Row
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
        modMenuBox.addView(modScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(act, 175)));

        final Runnable[] renderModMenuRef = new Runnable[1];
        renderModMenuRef[0] = new Runnable() {
            @Override
            public void run() {
                modListContainer.removeAllViews();
                int onCnt = 0;
                for (int i = 0; i < sModItems.size(); i++) {
                    if (sModItems.get(i).enabled) onCnt++;
                }
                tvModStatus.setText("ARM64 mprotect Switches: " + onCnt + " / " + sModItems.size() + " ON");

                if (sModItems.isEmpty()) {
                    TextView empty = new TextView(act);
                    empty.setText("No preset .so toggles bundled.\nUse SpeedHack above, '+ Live Patch', RAM Scanner, or Saves (PlayerPrefs) tab!");
                    empty.setTextColor(Color.parseColor("#94A3B8"));
                    empty.setTextSize(11f);
                    empty.setPadding(dp(act, 8), dp(act, 12), dp(act, 8), dp(act, 12));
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
                    rbg.setStroke(dp(act, 1), Color.parseColor(item.enabled ? sAccentHex : "#1E293B"));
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

                    Button btnToggle = makeMiniBtn(act, item.enabled ? "ON" : "OFF", item.enabled ? sAccentHex : "#64748B");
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
                    row.addView(btnToggle, new LinearLayout.LayoutParams(dp(act, 50), dp(act, 28)));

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
                Toast.makeText(act, "Restored " + ok + " mod(s)", Toast.LENGTH_SHORT).show();
                renderModMenuRef[0].run();
            }
        });

        btnLiveAdd.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { promptAddLivePatch(act, renderModMenuRef[0]); }
        });

        renderModMenuRef[0].run();
        return modMenuBox;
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

    // ==================== TAB 1: RAM SCANNER + XOR + BATCH + STRUCT + LIVE .SO DUMPER ====================

    private static LinearLayout buildRamScannerView(final Activity act, final Runnable[] renderSavedRef) {
        LinearLayout ramBox = new LinearLayout(act);
        ramBox.setOrientation(LinearLayout.VERTICAL);

        LinearLayout topTools = new LinearLayout(act);
        topTools.setOrientation(LinearLayout.HORIZONTAL);
        Button btnLibs = makeMiniBtn(act, "Libs / Dump .so", "#06B6D4");
        Button btnEditAll = makeMiniBtn(act, "Edit All", "#10B981");
        Button btnReset = makeMiniBtn(act, "Reset", "#F59E0B");
        topTools.addView(btnLibs, new LinearLayout.LayoutParams(0, dp(act, 27), 1.3f));
        topTools.addView(btnEditAll, makeTabLp(act, 4));
        topTools.addView(btnReset, makeTabLp(act, 4));
        ramBox.addView(topTools);

        // Type Selector Row: I32 | FLT | I64 | DBL | XOR (ACTk ObscuredInt!)
        LinearLayout typeRow = new LinearLayout(act);
        typeRow.setOrientation(LinearLayout.HORIZONTAL);
        typeRow.setPadding(0, dp(act, 5), 0, dp(act, 4));
        final String[] typeNames = {"I32", "FLT", "I64", "DBL", "XOR"};
        final Button[] typeBtns = new Button[5];
        for (int i = 0; i < 5; i++) {
            final int idx = i;
            Button tb = makeMiniBtn(act, typeNames[i], idx == sSelectedType ? "#10B981" : "#64748B");
            typeBtns[i] = tb;
            tb.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    sSelectedType = idx;
                    for (int k = 0; k < 5; k++) {
                        styleMiniBtn(act, typeBtns[k], k == sSelectedType ? (k == 4 ? "#A855F7" : "#10B981") : "#64748B");
                    }
                }
            });
            LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, dp(act, 26), 1f);
            if (i > 0) tlp.leftMargin = dp(act, 3);
            typeRow.addView(tb, tlp);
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
        inputRow.addView(etVal, new LinearLayout.LayoutParams(0, dp(act, 32), 1.4f));
        inputRow.addView(btnScan);
        inputRow.addView(btnRefine);
        ramBox.addView(inputRow);

        // Fuzzy Unknown Row
        LinearLayout fuzzyRow = new LinearLayout(act);
        fuzzyRow.setOrientation(LinearLayout.HORIZONTAL);
        fuzzyRow.setPadding(0, dp(act, 4), 0, dp(act, 4));
        Button btnUnk = makeMiniBtn(act, "Unknown", "#A855F7");
        Button btnInc = makeMiniBtn(act, "Inc +", "#10B981");
        Button btnDec = makeMiniBtn(act, "Dec -", "#EF4444");
        Button btnChg = makeMiniBtn(act, "Chg", "#F59E0B");
        Button btnSame = makeMiniBtn(act, "Same", "#64748B");
        fuzzyRow.addView(btnUnk, new LinearLayout.LayoutParams(0, dp(act, 26), 1.3f));
        fuzzyRow.addView(btnInc, makeTabLp(act, 3));
        fuzzyRow.addView(btnDec, makeTabLp(act, 3));
        fuzzyRow.addView(btnChg, makeTabLp(act, 3));
        fuzzyRow.addView(btnSame, makeTabLp(act, 3));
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
                tv.setTextSize(10f);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setPadding(dp(act, 6), dp(act, 4), dp(act, 6), dp(act, 4));
                return tv;
            }
        };
        final ListView lv = new ListView(act);
        lv.setAdapter(adapter);
        lv.setBackgroundColor(Color.parseColor("#0F172A"));
        ramBox.addView(lv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(act, 140)));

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

        btnEditAll.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (sLastHitCount <= 0) {
                    Toast.makeText(act, "Pehle scan karke results narrow karein", Toast.LENGTH_SHORT).show();
                    return;
                }
                final EditText et = new EditText(act);
                et.setHint("New value for top " + Math.min(sLastHitCount, 30) + " hits");
                et.setSingleLine(true);
                new AlertDialog.Builder(act)
                        .setTitle("Batch Edit / Freeze (" + Math.min(sLastHitCount, 30) + " hits)")
                        .setView(et)
                        .setPositiveButton("Write All", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface d, int w) {
                                String nv = et.getText().toString().trim();
                                if (nv.isEmpty()) return;
                                int cnt = DetorMemNative.nativeWriteAllResults(nv, 30);
                                Toast.makeText(act, "Written " + cnt + " address(es) = " + nv, Toast.LENGTH_SHORT).show();
                                refreshResults.run();
                            }
                        })
                        .setNeutralButton("Freeze All", new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface d, int w) {
                                String nv = et.getText().toString().trim();
                                if (nv.isEmpty()) return;
                                int cnt = DetorMemNative.nativeFreezeAllResults(nv, 20);
                                sFrozenCount += cnt;
                                Toast.makeText(act, "Frozen " + cnt + " address(es) = " + nv, Toast.LENGTH_SHORT).show();
                                refreshResults.run();
                            }
                        })
                        .setNegativeButton("Cancel", null)
                        .show();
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
                                if (libs == null || libs.length == 0) {
                                    Toast.makeText(act, "No loaded game .so libs found", Toast.LENGTH_SHORT).show();
                                    return;
                                }
                                new AlertDialog.Builder(act)
                                        .setTitle("Loaded .so Libs (Tap To Dump From Live RAM)")
                                        .setItems(libs, new DialogInterface.OnClickListener() {
                                            @Override
                                            public void onClick(DialogInterface d, int which) {
                                                String row = libs[which];
                                                int bar = row.indexOf('|');
                                                final String libName = bar >= 0 ? row.substring(bar + 1).trim() : row.trim();
                                                File dir = act.getExternalFilesDir("DetorDumps");
                                                if (dir == null) dir = act.getFilesDir();
                                                if (!dir.exists()) dir.mkdirs();
                                                final File outFile = new File(dir, "ram_" + libName);
                                                Toast.makeText(act, "Dumping " + libName + " from live RAM...", Toast.LENGTH_SHORT).show();
                                                sExec.execute(new Runnable() {
                                                    @Override
                                                    public void run() {
                                                        final String res = DetorMemNative.nativeDumpLibToFile(libName, outFile.getAbsolutePath());
                                                        sMain.post(new Runnable() {
                                                            @Override
                                                            public void run() {
                                                                showTextPopup(act, "RAM .so Dump Result", res);
                                                            }
                                                        });
                                                    }
                                                });
                                            }
                                        })
                                        .setNegativeButton("Close", null)
                                        .show();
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
                tvStatus.setText("Scanning RAM (" + typeNames[sSelectedType] + ") for " + val + "...");
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        if (sSelectedType == 4) {
                            try {
                                int iv = Integer.parseInt(val);
                                sLastHitCount = DetorMemNative.nativeScanXorInt(iv);
                            } catch (Throwable t) {
                                sLastHitCount = 0;
                            }
                        } else {
                            sLastHitCount = DetorMemNative.nativeScanExact(sSelectedType, val);
                        }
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
                        int mode = (sSelectedType == 4) ? 5 : 0;
                        sLastHitCount = DetorMemNative.nativeRefine(mode, val);
                        refreshResults.run();
                    }
                });
            }
        });

        btnUnk.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                final int scanType = (sSelectedType == 4) ? 0 : sSelectedType;
                tvStatus.setText("Snapshotting RAM (Unknown initial)...");
                sExec.execute(new Runnable() {
                    @Override
                    public void run() {
                        sLastHitCount = DetorMemNative.nativeScanUnknownInit(scanType);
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
                if (pos >= 0 && pos < rows.size()) {
                    openResultAction(act, rows.get(pos), refreshResults, renderSavedRef);
                }
            }
        });

        refreshResults.run();
        return ramBox;
    }

    private static void openResultAction(final Activity act, final String row,
                                         final Runnable refreshResults, final Runnable[] renderSavedRef) {
        String[] parts = row.split("\\|");
        if (parts.length < 3) return;
        final String addrHex = parts[0].trim();
        final String curVal = parts[1].trim();
        final String modOffset = parts[2].trim();
        final long addr = parseHexLong(addrHex);
        if (addr <= 0) return;

        String[] acts = new String[]{
                (sSelectedType == 4) ? "Write XOR ObscuredInt (Auto-Encrypt)" : ("Edit Live Value (now: " + curVal + ")"),
                "Freeze Value (Lock)",
                "Save To Bookmarks / Watchlist",
                "Struct Explorer (+128B Nearby I32 & FLT)",
                "Copy Offset (" + modOffset + ")",
                "Live Hex Dump (64 bytes)"
        };
        new AlertDialog.Builder(act)
                .setTitle(addrHex + "  [" + modOffset + "]")
                .setItems(acts, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        if (which == 0) {
                            promptWriteOrFreeze(act, addr, curVal, false, sSelectedType == 4, refreshResults);
                        } else if (which == 1) {
                            promptWriteOrFreeze(act, addr, curVal, true, false, refreshResults);
                        } else if (which == 2) {
                            promptBookmarkAddress(act, addr, curVal, modOffset, renderSavedRef);
                        } else if (which == 3) {
                            String report = DetorMemNative.nativeStructInspect(addr, 32);
                            showTextPopup(act, "Struct @ " + addrHex, report);
                        } else if (which == 4) {
                            try {
                                ClipboardManager cm = (ClipboardManager) act.getSystemService(Context.CLIPBOARD_SERVICE);
                                if (cm != null) {
                                    cm.setPrimaryClip(ClipData.newPlainText("DetorOffset", modOffset));
                                    Toast.makeText(act, "Copied: " + modOffset, Toast.LENGTH_SHORT).show();
                                }
                            } catch (Throwable ignored) {}
                        } else if (which == 5) {
                            showTextPopup(act, "Hex @ " + addrHex, DetorMemNative.nativeHexDump(addr, 64));
                        }
                    }
                })
                .show();
    }

    private static void promptBookmarkAddress(final Activity act, final long addr, final String curVal,
                                              final String modOffset, final Runnable[] renderSavedRef) {
        final EditText et = new EditText(act);
        et.setHint("Name (e.g. Health, Coins, Ammo, Car Speed)");
        et.setSingleLine(true);
        new AlertDialog.Builder(act)
                .setTitle("Save Address To Watchlist")
                .setView(et)
                .setPositiveButton("Save", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        String nm = et.getText().toString().trim();
                        if (nm.isEmpty()) nm = "Addr 0x" + Long.toHexString(addr).toUpperCase();
                        sBookmarks.add(new BookmarkItem(nm, addr, sSelectedType, curVal, modOffset));
                        if (renderSavedRef != null && renderSavedRef[0] != null) renderSavedRef[0].run();
                        Toast.makeText(act, "Saved to Watchlist: " + nm, Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private static void promptWriteOrFreeze(final Activity act, final long addr, final String curVal,
                                            final boolean freeze, final boolean isXor, final Runnable refreshResults) {
        final EditText et = new EditText(act);
        et.setText(isXor ? "999999" : curVal);
        et.setSingleLine(true);
        String ttl = isXor ? "Write Encrypted ObscuredInt (XOR)" : (freeze ? "Freeze Live Value" : "Edit Live Value");
        new AlertDialog.Builder(act)
                .setTitle(ttl)
                .setView(et)
                .setPositiveButton(freeze ? "Freeze" : "Write", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        String nv = et.getText().toString().trim();
                        if (nv.isEmpty()) return;
                        if (isXor) {
                            try {
                                int iv = Integer.parseInt(nv);
                                boolean ok = DetorMemNative.nativeWriteXorInt(addr, iv);
                                Toast.makeText(act, ok ? ("XOR Written = " + iv) : "XOR Write failed", Toast.LENGTH_SHORT).show();
                            } catch (Throwable t) {
                                Toast.makeText(act, "Invalid integer", Toast.LENGTH_SHORT).show();
                            }
                        } else if (freeze) {
                            int t = (sSelectedType == 4) ? 0 : sSelectedType;
                            sFrozenCount = DetorMemNative.nativeSetFreeze(addr, t, nv, true);
                            Toast.makeText(act, "Frozen = " + nv, Toast.LENGTH_SHORT).show();
                        } else {
                            int t = (sSelectedType == 4) ? 0 : sSelectedType;
                            boolean ok = DetorMemNative.nativeWriteValue(addr, t, nv);
                            Toast.makeText(act, ok ? ("Written = " + nv) : "Write failed", Toast.LENGTH_SHORT).show();
                        }
                        if (refreshResults != null) refreshResults.run();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ==================== TAB 2: NO-ROOT IN-GAME SAVES / UNITY PLAYERPREFS EDITOR ====================

    private static LinearLayout buildSavesEditorView(final Activity act, final Runnable[] renderSavesRef) {
        LinearLayout savesBox = new LinearLayout(act);
        savesBox.setOrientation(LinearLayout.VERTICAL);

        TextView tvInfo = new TextView(act);
        tvInfo.setText("No-Root SharedPreferences & Unity PlayerPrefs Editor\n(Tap any file > search coins/gems/level/vip/skins > edit live!)");
        tvInfo.setTextColor(Color.parseColor("#F59E0B"));
        tvInfo.setTextSize(10f);
        tvInfo.setPadding(0, 0, 0, dp(act, 6));
        savesBox.addView(tvInfo);

        final List<String> prefFiles = new ArrayList<String>();
        final ArrayAdapter<String> adapter = new ArrayAdapter<String>(act, android.R.layout.simple_list_item_1, prefFiles) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(Color.parseColor("#E2E8F0"));
                tv.setTextSize(11f);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setPadding(dp(act, 6), dp(act, 6), dp(act, 6), dp(act, 6));
                return tv;
            }
        };
        ListView lv = new ListView(act);
        lv.setAdapter(adapter);
        lv.setBackgroundColor(Color.parseColor("#0F172A"));
        savesBox.addView(lv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(act, 215)));

        renderSavesRef[0] = new Runnable() {
            @Override
            public void run() {
                prefFiles.clear();
                try {
                    File prefsDir = new File(act.getApplicationInfo().dataDir, "shared_prefs");
                    File[] files = prefsDir.listFiles();
                    if (files != null) {
                        for (int i = 0; i < files.length; i++) {
                            String n = files[i].getName();
                            if (n.endsWith(".xml")) {
                                prefFiles.add(n.substring(0, n.length() - 4));
                            }
                        }
                        Collections.sort(prefFiles);
                    }
                } catch (Throwable ignored) {}
                if (prefFiles.isEmpty()) {
                    prefFiles.add("(No SharedPreferences files found yet)");
                }
                adapter.notifyDataSetChanged();
            }
        };

        lv.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int pos, long id) {
                if (pos < 0 || pos >= prefFiles.size()) return;
                String prefName = prefFiles.get(pos);
                if (prefName.startsWith("(")) return;
                openPrefsKeyBrowser(act, prefName, "");
            }
        });

        renderSavesRef[0].run();
        return savesBox;
    }

    private static void openPrefsKeyBrowser(final Activity act, final String prefName, final String filter) {
        final SharedPreferences sp = act.getSharedPreferences(prefName, Context.MODE_PRIVATE);
        final Map<String, ?> all = sp.getAll();
        final List<String> keys = new ArrayList<String>();
        String fl = filter != null ? filter.trim().toLowerCase() : "";
        for (String k : all.keySet()) {
            if (fl.isEmpty() || k.toLowerCase().contains(fl)) {
                keys.add(k);
            }
        }
        Collections.sort(keys);
        if (keys.isEmpty()) {
            Toast.makeText(act, "No matching keys in " + prefName, Toast.LENGTH_SHORT).show();
            return;
        }
        int cap = Math.min(keys.size(), 150);
        final String[] rows = new String[cap];
        for (int i = 0; i < cap; i++) {
            String k = keys.get(i);
            Object v = all.get(k);
            String typeTag = (v instanceof Integer) ? "INT"
                    : (v instanceof Long) ? "LONG"
                    : (v instanceof Float) ? "FLT"
                    : (v instanceof Boolean) ? "BOOL" : "STR";
            String vStr = String.valueOf(v);
            if (vStr.length() > 40) vStr = vStr.substring(0, 40) + "...";
            rows[i] = "[" + typeTag + "] " + k + " = " + vStr;
        }

        new AlertDialog.Builder(act)
                .setTitle(prefName + " (" + keys.size() + " keys)")
                .setItems(rows, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        String key = keys.get(which);
                        openEditPrefKeyDialog(act, sp, prefName, key, all.get(key), filter);
                    }
                })
                .setNeutralButton("Search Keys", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        final EditText et = new EditText(act);
                        et.setHint("Filter (e.g. coin, gem, vip, skin, level)");
                        et.setText(filter);
                        et.setSingleLine(true);
                        new AlertDialog.Builder(act)
                                .setTitle("Filter " + prefName)
                                .setView(et)
                                .setPositiveButton("Filter", new DialogInterface.OnClickListener() {
                                    @Override
                                    public void onClick(DialogInterface d2, int w2) {
                                        openPrefsKeyBrowser(act, prefName, et.getText().toString());
                                    }
                                })
                                .setNegativeButton("Cancel", null)
                                .show();
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private static void openEditPrefKeyDialog(final Activity act, final SharedPreferences sp,
                                              final String prefName, final String key,
                                              final Object curVal, final String filter) {
        final EditText et = new EditText(act);
        et.setText(String.valueOf(curVal));
        et.setSingleLine(true);
        new AlertDialog.Builder(act)
                .setTitle("Edit Key: " + key)
                .setView(et)
                .setPositiveButton("Save Live", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        String nv = et.getText().toString();
                        SharedPreferences.Editor ed = sp.edit();
                        try {
                            if (curVal instanceof Integer) ed.putInt(key, Integer.parseInt(nv.trim()));
                            else if (curVal instanceof Long) ed.putLong(key, Long.parseLong(nv.trim()));
                            else if (curVal instanceof Float) ed.putFloat(key, Float.parseFloat(nv.trim()));
                            else if (curVal instanceof Boolean) ed.putBoolean(key, "true".equalsIgnoreCase(nv.trim()) || "1".equals(nv.trim()));
                            else ed.putString(key, nv);
                            ed.commit();
                            Toast.makeText(act, "Saved! Restart level/game if cached in RAM.", Toast.LENGTH_LONG).show();
                            openPrefsKeyBrowser(act, prefName, filter);
                        } catch (Throwable t) {
                            Toast.makeText(act, "Invalid value format: " + t.getMessage(), Toast.LENGTH_SHORT).show();
                        }
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ==================== TAB 3: SAVED BOOKMARKS / WATCHLIST ====================

    private static LinearLayout buildBookmarksView(final Activity act, final Runnable[] renderSavedRef) {
        LinearLayout savedBox = new LinearLayout(act);
        savedBox.setOrientation(LinearLayout.VERTICAL);

        final TextView tvTitle = new TextView(act);
        tvTitle.setText("Saved RAM Watchlist & Freeze Manager");
        tvTitle.setTextColor(Color.parseColor("#A855F7"));
        tvTitle.setTextSize(10.5f);
        tvTitle.setPadding(0, 0, 0, dp(act, 6));
        savedBox.addView(tvTitle);

        ScrollView sv = new ScrollView(act);
        final LinearLayout listBox = new LinearLayout(act);
        listBox.setOrientation(LinearLayout.VERTICAL);
        sv.addView(listBox);
        savedBox.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(act, 215)));

        renderSavedRef[0] = new Runnable() {
            @Override
            public void run() {
                listBox.removeAllViews();
                if (sBookmarks.isEmpty()) {
                    TextView empty = new TextView(act);
                    empty.setText("No saved addresses yet.\nScan in RAM tab > tap any result > 'Save To Bookmarks'!");
                    empty.setTextColor(Color.parseColor("#94A3B8"));
                    empty.setTextSize(11f);
                    empty.setPadding(dp(act, 8), dp(act, 14), dp(act, 8), dp(act, 14));
                    listBox.addView(empty);
                    return;
                }
                for (int i = 0; i < sBookmarks.size(); i++) {
                    final int idx = i;
                    final BookmarkItem bm = sBookmarks.get(i);
                    LinearLayout row = new LinearLayout(act);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(dp(act, 8), dp(act, 6), dp(act, 8), dp(act, 6));
                    GradientDrawable rbg = new GradientDrawable();
                    rbg.setCornerRadius(dp(act, 8));
                    rbg.setColor(Color.parseColor("#111C30"));
                    rbg.setStroke(dp(act, 1), Color.parseColor(bm.frozen ? "#A855F7" : "#1E293B"));
                    row.setBackground(rbg);

                    LinearLayout col = new LinearLayout(act);
                    col.setOrientation(LinearLayout.VERTICAL);
                    TextView t1 = new TextView(act);
                    t1.setText((bm.frozen ? "[LOCK] " : "") + bm.label + " = " + bm.lastVal);
                    t1.setTextColor(Color.WHITE);
                    t1.setTextSize(11f);
                    t1.setTypeface(Typeface.DEFAULT_BOLD);
                    TextView t2 = new TextView(act);
                    t2.setText("0x" + Long.toHexString(bm.addr).toUpperCase() + " • " + bm.modOffset);
                    t2.setTextColor(Color.parseColor("#64748B"));
                    t2.setTextSize(9.5f);
                    t2.setTypeface(Typeface.MONOSPACE);
                    col.addView(t1);
                    col.addView(t2);
                    row.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                    Button btnEdit = makeMiniBtn(act, "Edit", "#10B981");
                    btnEdit.setOnClickListener(new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            new AlertDialog.Builder(act)
                                    .setTitle(bm.label)
                                    .setItems(new String[]{
                                            "Edit Value",
                                            bm.frozen ? "Unfreeze" : "Freeze Value",
                                            "Delete Bookmark"
                                    }, new DialogInterface.OnClickListener() {
                                        @Override
                                        public void onClick(DialogInterface d, int actIdx) {
                                            if (actIdx == 0) {
                                                promptWriteOrFreeze(act, bm.addr, bm.lastVal, false, bm.type == 4, renderSavedRef[0]);
                                            } else if (actIdx == 1) {
                                                if (bm.frozen) {
                                                    int t = (bm.type == 4) ? 0 : bm.type;
                                                    sFrozenCount = DetorMemNative.nativeSetFreeze(bm.addr, t, bm.lastVal, false);
                                                    bm.frozen = false;
                                                    renderSavedRef[0].run();
                                                } else {
                                                    bm.frozen = true;
                                                    promptWriteOrFreeze(act, bm.addr, bm.lastVal, true, false, renderSavedRef[0]);
                                                }
                                            } else {
                                                if (bm.frozen) {
                                                    int t = (bm.type == 4) ? 0 : bm.type;
                                                    sFrozenCount = DetorMemNative.nativeSetFreeze(bm.addr, t, bm.lastVal, false);
                                                }
                                                sBookmarks.remove(idx);
                                                renderSavedRef[0].run();
                                            }
                                        }
                                    })
                                    .show();
                        }
                    });
                    row.addView(btnEdit);
                    LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                    rlp.bottomMargin = dp(act, 6);
                    listBox.addView(row, rlp);
                }
            }
        };

        renderSavedRef[0].run();
        return savedBox;
    }

    private static void showTextPopup(Activity act, String title, String content) {
        ScrollView sv = new ScrollView(act);
        TextView tv = new TextView(act);
        tv.setText(content);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(10f);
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
        b.setPadding(dp(ctx, 5), 0, dp(ctx, 5), 0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(dp(ctx, 26));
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
}
