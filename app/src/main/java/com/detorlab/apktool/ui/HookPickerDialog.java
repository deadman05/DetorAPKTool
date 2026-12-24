package com.detorlab.apktool.ui;

import android.content.Context;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.DisplayMetrics;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.core.content.ContextCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.detorlab.apktool.R;
import com.google.android.material.button.MaterialButton;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Sleek dark card-based multi-select Hook Picker dialog with live search,
 * colored category pills (AUTO / EXTRA / CUSTOM / IAP / SAFE), and a fixed
 * non-clipping bottom action bar.
 */
public class HookPickerDialog {

    public static class HookItem {
        public final String tag;      // e.g. "AUTO", "EXTRA", "CUSTOM", "IAP", "GOD", "COINS"
        public final String header;   // e.g. "libgame.so @ 0x4D1A84" or class name
        public final String title;    // main readable title
        public final String detail;   // action detail
        public boolean selected;
        public final Object payload;

        public HookItem(String tag, String header, String title, String detail, boolean selected, Object payload) {
            this.tag = tag;
            this.header = header;
            this.title = title;
            this.detail = detail;
            this.selected = selected;
            this.payload = payload;
        }
    }

    public interface OnAction {
        void run(AlertDialog dialog, List<HookItem> allItems, Runnable refreshList);
    }

    public static void show(
            Context context,
            String title,
            String subtitle,
            List<HookItem> items,
            String leftBtnLabel,
            OnAction onLeftClick,
            String rightBtnLabel,
            OnAction onRightClick,
            OnAction onApplyClick
    ) {
        View root = LayoutInflater.from(context).inflate(R.layout.dialog_hook_picker, null, false);
        TextView tvTitle = root.findViewById(R.id.tvDialogHookTitle);
        TextView tvSub = root.findViewById(R.id.tvDialogHookSubtitle);
        TextView tvBadge = root.findViewById(R.id.tvDialogHookCountBadge);
        EditText etSearch = root.findViewById(R.id.etDialogHookSearch);
        RecyclerView rv = root.findViewById(R.id.rvDialogHooks);
        MaterialButton btnLeft = root.findViewById(R.id.btnDialogHookLeft);
        MaterialButton btnRight = root.findViewById(R.id.btnDialogHookRight);
        MaterialButton btnApply = root.findViewById(R.id.btnDialogHookApply);

        tvTitle.setText(title);
        tvSub.setText(subtitle);
        if (leftBtnLabel != null && !leftBtnLabel.isEmpty()) {
            btnLeft.setText(leftBtnLabel);
            btnLeft.setVisibility(View.VISIBLE);
        } else {
            btnLeft.setVisibility(View.GONE);
        }
        if (rightBtnLabel != null && !rightBtnLabel.isEmpty()) {
            btnRight.setText(rightBtnLabel);
            btnRight.setVisibility(View.VISIBLE);
        } else {
            btnRight.setVisibility(View.GONE);
        }

        List<HookItem> filtered = new ArrayList<>(items);

        final Runnable updateCounts = () -> {
            int sel = 0;
            for (HookItem it : items) if (it.selected) sel++;
            tvBadge.setText(sel + "/" + items.size() + " Active");
            btnApply.setText("Apply Selected Hooks (" + sel + ")");
        };

        HookAdapter adapter = new HookAdapter(context, filtered, updateCounts);
        rv.setLayoutManager(new LinearLayoutManager(context));
        rv.setAdapter(adapter);

        final Runnable applyFilter = () -> {
            String q = etSearch.getText().toString().trim().toLowerCase(Locale.US);
            filtered.clear();
            for (HookItem it : items) {
                if (q.isEmpty()
                        || it.title.toLowerCase(Locale.US).contains(q)
                        || it.header.toLowerCase(Locale.US).contains(q)
                        || it.detail.toLowerCase(Locale.US).contains(q)
                        || it.tag.toLowerCase(Locale.US).contains(q)) {
                    filtered.add(it);
                }
            }
            adapter.notifyDataSetChanged();
            updateCounts.run();
        };

        etSearch.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) { applyFilter.run(); }
            @Override public void afterTextChanged(Editable s) {}
        });

        updateCounts.run();

        AlertDialog dialog = new AlertDialog.Builder(context)
                .setView(root)
                .create();

        btnLeft.setOnClickListener(v -> {
            if (onLeftClick != null) onLeftClick.run(dialog, items, applyFilter);
        });
        btnRight.setOnClickListener(v -> {
            if (onRightClick != null) onRightClick.run(dialog, items, applyFilter);
        });
        btnApply.setOnClickListener(v -> {
            if (onApplyClick != null) onApplyClick.run(dialog, items, applyFilter);
            dialog.dismiss();
        });

        dialog.show();
        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            DisplayMetrics dm = context.getResources().getDisplayMetrics();
            int width = (int) (dm.widthPixels * 0.94f);
            int maxHeight = (int) (dm.heightPixels * 0.84f);
            float density = dm.density;
            int desiredHeight = (int) ((245 + Math.min(Math.max(items.size(), 2), 6) * 86) * density);
            dialog.getWindow().setLayout(width, Math.min(maxHeight, desiredHeight));
        }
    }

    private static class HookAdapter extends RecyclerView.Adapter<HookAdapter.VH> {
        private final Context ctx;
        private final List<HookItem> list;
        private final Runnable onSelectionChanged;

        HookAdapter(Context ctx, List<HookItem> list, Runnable onSelectionChanged) {
            this.ctx = ctx;
            this.list = list;
            this.onSelectionChanged = onSelectionChanged;
        }

        @NonNull
        @Override
        public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_hook_row, parent, false);
            return new VH(v);
        }

        @Override
        public void onBindViewHolder(@NonNull VH h, int position) {
            HookItem item = list.get(position);
            h.cb.setChecked(item.selected);
            h.tvTag.setText(item.tag);
            h.tvOffset.setText(item.header);
            h.tvTitle.setText(item.title);
            h.tvDetail.setText(item.detail);

            if ("AUTO".equalsIgnoreCase(item.tag) || "1-SHOT".equalsIgnoreCase(item.tag) || "FREE-SHOP".equalsIgnoreCase(item.tag) || "GOD".equalsIgnoreCase(item.tag) || "PRO".equalsIgnoreCase(item.tag)) {
                h.tvTag.setBackgroundResource(R.drawable.bg_pill_emerald);
                h.tvTag.setTextColor(ContextCompat.getColor(ctx, R.color.accent_emerald));
            } else if ("EXTRA".equalsIgnoreCase(item.tag) || "COINS".equalsIgnoreCase(item.tag)) {
                h.tvTag.setBackgroundResource(R.drawable.bg_pill_amber);
                h.tvTag.setTextColor(ContextCompat.getColor(ctx, R.color.accent_amber));
            } else if ("CUSTOM".equalsIgnoreCase(item.tag)) {
                h.tvTag.setBackgroundResource(R.drawable.bg_pill_cyan);
                h.tvTag.setTextColor(ContextCompat.getColor(ctx, R.color.accent_cyan));
            } else {
                h.tvTag.setBackgroundResource(R.drawable.bg_pill_purple);
                h.tvTag.setTextColor(ContextCompat.getColor(ctx, R.color.accent_purple));
            }

            h.itemView.setAlpha(item.selected ? 1.0f : 0.78f);
            h.itemView.setOnClickListener(v -> {
                item.selected = !item.selected;
                h.cb.setChecked(item.selected);
                h.itemView.setAlpha(item.selected ? 1.0f : 0.78f);
                onSelectionChanged.run();
            });
        }

        @Override
        public int getItemCount() {
            return list.size();
        }

        static class VH extends RecyclerView.ViewHolder {
            final CheckBox cb;
            final TextView tvTag, tvOffset, tvTitle, tvDetail;

            VH(@NonNull View v) {
                super(v);
                cb = v.findViewById(R.id.cbHookRow);
                tvTag = v.findViewById(R.id.tvHookRowTag);
                tvOffset = v.findViewById(R.id.tvHookRowOffset);
                tvTitle = v.findViewById(R.id.tvHookRowTitle);
                tvDetail = v.findViewById(R.id.tvHookRowDetail);
            }
        }
    }
}
