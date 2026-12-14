package com.example.smartstudentid.ui;

import android.app.Dialog;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.DrawableRes;
import androidx.core.content.ContextCompat;

import com.example.smartstudentid.R;
import com.example.smartstudentid.security.BaseSecureActivity;
import com.google.android.material.button.MaterialButton;

/**
 * The app's dialog frame (layout dialog_smart): an icon tile, a title, a message or custom content, and up to
 * two buttons, in place of the platform AlertDialog. The window is FLAG_SECURE like the screens behind it.
 */
public final class SmartDialog {

    public enum Tone { BLUE, GREEN, AMBER, RED }

    /** Returns true to close the dialog, false to keep it open (for example after showing an error). */
    public interface Action {
        boolean onClick(SmartDialog dialog);
    }

    private final Context context;
    private final Dialog dialog;
    private final View root;
    private final TextView tvError;
    private final LinearLayout content;
    private LinearLayout infoPanel;

    private SmartDialog(Context context) {
        this.context = context;
        root = LayoutInflater.from(context).inflate(R.layout.dialog_smart, null, false);
        dialog = new Dialog(context);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(root);
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = Math.round(context.getResources().getDisplayMetrics().widthPixels * 0.92f);
            window.setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }
        BaseSecureActivity.applyDialogFlagSecure(context, dialog);
        tvError = root.findViewById(R.id.tvSmartError);
        content = root.findViewById(R.id.llSmartContent);
        root.findViewById(R.id.btnSmartClose).setOnClickListener(v -> dialog.dismiss());
    }

    public static SmartDialog create(Context context) {
        return new SmartDialog(context);
    }

    public SmartDialog icon(@DrawableRes int icon, Tone tone) {
        int tile;
        int tint;
        switch (tone) {
            case GREEN: tile = R.drawable.bg_icon_tile_green; tint = R.color.emerald_600; break;
            case AMBER: tile = R.drawable.bg_icon_tile_amber; tint = R.color.amber_600; break;
            case RED: tile = R.drawable.bg_icon_tile_red; tint = R.color.red_600; break;
            default: tile = R.drawable.bg_icon_tile_blue; tint = R.color.brand_600; break;
        }
        root.findViewById(R.id.llSmartIconTile).setBackgroundResource(tile);
        ImageView iv = root.findViewById(R.id.ivSmartIcon);
        iv.setImageResource(icon);
        iv.setColorFilter(ContextCompat.getColor(context, tint));
        return this;
    }

    public SmartDialog title(CharSequence title) {
        ((TextView) root.findViewById(R.id.tvSmartTitle)).setText(title);
        return this;
    }

    public SmartDialog subtitle(CharSequence subtitle) {
        return text(R.id.tvSmartSubtitle, subtitle);
    }

    public SmartDialog message(CharSequence message) {
        return text(R.id.tvSmartMessage, message);
    }

    /** An amber note under the content, for something the user should not miss. */
    public SmartDialog note(CharSequence note) {
        return text(R.id.tvSmartNote, note);
    }

    public SmartDialog content(View view) {
        content.setVisibility(View.VISIBLE);
        content.addView(view);
        return this;
    }

    /** A label and value row in a soft panel, like a bank receipt. */
    public SmartDialog infoRow(String label, String value, boolean emphasize) {
        float d = context.getResources().getDisplayMetrics().density;
        if (infoPanel == null) {
            infoPanel = new LinearLayout(context);
            infoPanel.setOrientation(LinearLayout.VERTICAL);
            infoPanel.setBackgroundResource(R.drawable.bg_soft_panel);
            int pad = Math.round(14 * d);
            infoPanel.setPadding(pad, Math.round(10 * d), pad, Math.round(10 * d));
            content(infoPanel);
        }
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, Math.round(5 * d), 0, Math.round(5 * d));

        TextView tvLabel = new TextView(context);
        tvLabel.setText(label);
        tvLabel.setTextColor(ContextCompat.getColor(context, R.color.slate_500));
        tvLabel.setTextSize(12.5f);
        tvLabel.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.9f));

        TextView tvValue = new TextView(context);
        tvValue.setText(value != null && !value.isEmpty() ? value : "—");
        tvValue.setTextColor(ContextCompat.getColor(context, emphasize ? R.color.slate_900 : R.color.slate_700));
        tvValue.setTextSize(emphasize ? 13.5f : 13f);
        if (emphasize) tvValue.setTypeface(Typeface.DEFAULT_BOLD);
        tvValue.setGravity(Gravity.END);
        tvValue.setTextIsSelectable(true);
        tvValue.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.3f));

        row.addView(tvLabel);
        row.addView(tvValue);
        infoPanel.addView(row);
        return this;
    }

    public SmartDialog primary(CharSequence text, Action action) {
        return button(R.id.btnSmartPrimary, text, action);
    }

    public SmartDialog secondary(CharSequence text, Action action) {
        return button(R.id.btnSmartSecondary, text, action);
    }

    /** A dialog that cannot be cancelled has no close icon and ignores Back and outside taps. */
    public SmartDialog cancelable(boolean cancelable) {
        dialog.setCancelable(cancelable);
        dialog.setCanceledOnTouchOutside(cancelable);
        root.findViewById(R.id.btnSmartClose).setVisibility(cancelable ? View.VISIBLE : View.GONE);
        return this;
    }

    public void showError(CharSequence error) {
        tvError.setText(error);
        tvError.setVisibility(error != null && error.length() > 0 ? View.VISIBLE : View.GONE);
    }

    public Dialog dialog() {
        return dialog;
    }

    public SmartDialog show() {
        dialog.show();
        return this;
    }

    public void dismiss() {
        dialog.dismiss();
    }

    private SmartDialog text(int id, CharSequence text) {
        TextView tv = root.findViewById(id);
        tv.setText(text);
        tv.setVisibility(text != null && text.length() > 0 ? View.VISIBLE : View.GONE);
        return this;
    }

    private SmartDialog button(int id, CharSequence text, Action action) {
        MaterialButton button = root.findViewById(id);
        button.setText(text);
        button.setVisibility(View.VISIBLE);
        button.setOnClickListener(v -> {
            if (action == null || action.onClick(this)) dialog.dismiss();
        });
        return this;
    }
}
