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

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Detor v6.0 Ultra In-Game No-Root Floating Memory Scanner Overlay.
 * Attaches cleanly to Activity DecorView (ZERO SYSTEM_ALERT_WINDOW needed).
 */
public final class DetorMemOverlay {

    private static volatile boolean sInstalled = false;
    private static final String TAG_BUBBLE = "detor_mem_bubble_v6";
    private static final String TAG_PANEL = "detor_mem_panel_v6";
    private static final ExecutorService sExec = Executors.newSingleThreadExecutor();
    private static final Handler sMain = new Handler(Looper.getMainLooper());

    private static int sSelectedType = 0; // 0=I32, 1=FLT, 2=I64, 3=DBL
    private static int sFrozenCount = 0;
    private static int sLastHitCount = 0;

    private DetorMemOverlay() {}

    public static void install(Application app) {
        if (sInstalled || app == null) return;
        sInstalled = true;
        DetorMemNative.ensureLoaded();
        try {
            app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
                @Override
                public void onActivityResumed(final Activity activity) {
                    sMain.postDelayed(new Runnable() {
                        @Override
                        public void run() {
                            attachBubble(activity);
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
            bubble.setTextColor(Color.parseColor("#10B981"));
            bubble.setTextSize(18f);
            bubble.setTypeface(Typeface.DEFAULT_BOLD);
            bubble.setGravity(Gravity.CENTER);

            GradientDrawable bg = new GradientDrawable();
            bg.setShape(GradientDrawable.OVAL);
            bg.setColor(Color.parseColor("#E60F172A"));
            bg.setStroke(dp(act, 2), Color.parseColor("#10B981"));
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

        final LinearLayout panel = new LinearLayout(act);
        panel.setTag(TAG_PANEL);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(act, 10), dp(act, 10), dp(act, 10), dp(act, 10));

        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setCornerRadius(dp(act, 14));
        cardBg.setColor(Color.parseColor("#F20B1220"));
        cardBg.setStroke(dp(act, 1), Color.parseColor("#10B981"));
        panel.setBackground(cardBg);

        // Header row
        LinearLayout header = new LinearLayout(act);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(act);
        title.setText("Detor MemScanner v6.0");
        title.setTextColor(Color.parseColor("#10B981"));
        title.setTextSize(13f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        header.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button btnLibs = makeMiniBtn(act, "Libs", "#06B6D4");
        Button btnReset = makeMiniBtn(act, "Reset", "#F59E0B");
        Button btnClose = makeMiniBtn(act, "X", "#EF4444");
        header.addView(btnLibs);
        header.addView(btnReset);
        header.addView(btnClose);
        panel.addView(header);

        // Type Selector Row
        LinearLayout typeRow = new LinearLayout(act);
        typeRow.setOrientation(LinearLayout.HORIZONTAL);
        typeRow.setPadding(0, dp(act, 6), 0, dp(act, 4));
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
            typeRow.addView(tb, new LinearLayout.LayoutParams(0, dp(act, 30), 1f));
        }
        panel.addView(typeRow);

        // Value input + New Scan / Refine Exact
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
        panel.addView(inputRow);

        // Fuzzy Unknown row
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
        panel.addView(fuzzyRow);

        // Status & Results List
        final TextView tvStatus = new TextView(act);
        tvStatus.setText("Ready | Type: " + typeNames[sSelectedType] + " | Hits: " + sLastHitCount + " | Frozen: " + sFrozenCount);
        tvStatus.setTextColor(Color.parseColor("#94A3B8"));
        tvStatus.setTextSize(10.5f);
        tvStatus.setPadding(0, dp(act, 2), 0, dp(act, 4));
        panel.addView(tvStatus);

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
        panel.addView(lv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(act, 170)));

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

        btnClose.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { root.removeView(panel); }
        });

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
                if (val.isEmpty()) {
                    Toast.makeText(act, "Enter value to scan", Toast.LENGTH_SHORT).show();
                    return;
                }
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
                if (pos < 0 || pos >= rows.size()) return;
                openResultAction(act, rows.get(pos), refreshResults);
            }
        });

        int panelW = Math.min(act.getResources().getDisplayMetrics().widthPixels - dp(act, 24), dp(act, 360));
        FrameLayout.LayoutParams plp = new FrameLayout.LayoutParams(panelW, ViewGroup.LayoutParams.WRAP_CONTENT);
        plp.gravity = Gravity.CENTER;
        root.addView(panel, plp);
        refreshResults.run();
    }

    private static void openResultAction(final Activity act, final String row, final Runnable refreshResults) {
        String[] parts = row.split("\\|");
        if (parts.length < 3) return;
        final String addrHex = parts[0].trim();
        final String curVal = parts[1].trim();
        final String modOffset = parts[2].trim();
        final long addr;
        try {
            addr = Long.parseLong(addrHex.replace("0x", "").replace("0X", ""), 16);
        } catch (Throwable t) {
            return;
        }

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
                            String dump = DetorMemNative.nativeHexDump(addr, 64);
                            showTextPopup(act, "Hex @ " + addrHex, dump);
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
}
