package com.example.smartstudentid.ui.admin;

import android.content.Context;
import android.content.res.ColorStateList;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewParent;
import android.widget.ArrayAdapter;
import android.widget.AutoCompleteTextView;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.annotation.ColorRes;
import androidx.annotation.DrawableRes;
import androidx.core.content.ContextCompat;

import com.example.smartstudentid.R;
import com.example.smartstudentid.model.StudentCardRecord;
import com.google.android.material.bottomsheet.BottomSheetBehavior;
import com.google.android.material.bottomsheet.BottomSheetDialog;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.textfield.TextInputLayout;

import java.util.List;
import java.util.Locale;

/**
 * View building blocks shared by the admin dialogs and bottom sheets.
 */
final class AdminUi {

    enum Tone {
        BLUE(R.color.brand_600, R.drawable.bg_icon_tile_blue, R.drawable.bg_pill_blue),
        GREEN(R.color.emerald_700, R.drawable.bg_icon_tile_green, R.drawable.bg_pill_green),
        AMBER(R.color.amber_600, R.drawable.bg_icon_tile_amber, R.drawable.bg_pill_amber),
        RED(R.color.red_600, R.drawable.bg_icon_tile_red, R.drawable.bg_pill_red),
        VIOLET(R.color.violet_600, R.drawable.bg_icon_tile_violet, R.drawable.bg_pill_violet),
        SLATE(R.color.slate_600, R.drawable.bg_icon_tile_slate, R.drawable.bg_pill_slate);

        @ColorRes final int color;
        @DrawableRes final int tile;
        @DrawableRes final int pill;

        Tone(int color, int tile, int pill) {
            this.color = color;
            this.tile = tile;
            this.pill = pill;
        }
    }

    private AdminUi() {}

    static int dp(Context c, float value) {
        return Math.round(value * c.getResources().getDisplayMetrics().density);
    }

    static void tint(ImageView view, @ColorRes int color) {
        view.setImageTintList(ColorStateList.valueOf(ContextCompat.getColor(view.getContext(), color)));
    }

    // ---------------------------------------------------------------- dialogs

    static MaterialAlertDialogBuilder dialog(Context c) {
        return new MaterialAlertDialogBuilder(c, R.style.ThemeOverlay_SmartID_AdminDialog);
    }

    /** Dialog whose confirm button is red, for actions that take a card out of use. */
    static MaterialAlertDialogBuilder dangerDialog(Context c) {
        return new MaterialAlertDialogBuilder(c, R.style.ThemeOverlay_SmartID_AdminDialog_Danger);
    }

    static LinearLayout form(Context c) {
        LinearLayout form = new LinearLayout(c);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(c, 24), dp(c, 8), dp(c, 24), dp(c, 8));
        return form;
    }

    static ScrollView scroll(View content) {
        ScrollView scroll = new ScrollView(content.getContext());
        scroll.addView(content);
        return scroll;
    }

    static TextView addNote(LinearLayout parent, Tone tone, CharSequence text) {
        Context c = parent.getContext();
        TextView note = new TextView(c);
        note.setText(text);
        note.setTextSize(13f);
        note.setTextColor(ContextCompat.getColor(c, R.color.slate_700));
        note.setBackgroundResource(tone.tile);
        note.setPadding(dp(c, 12), dp(c, 10), dp(c, 12), dp(c, 10));
        parent.addView(note);
        return note;
    }

    static EditText addInput(LinearLayout parent, String hint, String value, int inputType) {
        TextInputLayout layout = (TextInputLayout) LayoutInflater.from(parent.getContext())
                .inflate(R.layout.view_admin_input, parent, false);
        layout.setHint(hint);
        EditText input = layout.getEditText();
        input.setInputType(inputType);
        if (isPassword(inputType)) {
            layout.setEndIconMode(TextInputLayout.END_ICON_PASSWORD_TOGGLE);
        }
        input.setText(value != null ? value : "");
        parent.addView(layout);
        return input;
    }

    private static boolean isPassword(int inputType) {
        int variation = inputType & InputType.TYPE_MASK_VARIATION;
        return (inputType & InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_NUMBER
                ? variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
                : variation == InputType.TYPE_TEXT_VARIATION_PASSWORD;
    }

    static AutoCompleteTextView addDropdown(LinearLayout parent, String hint, List<String> options, int selected) {
        Context c = parent.getContext();
        TextInputLayout layout = (TextInputLayout) LayoutInflater.from(c)
                .inflate(R.layout.view_admin_dropdown, parent, false);
        layout.setHint(hint);
        AutoCompleteTextView view = (AutoCompleteTextView) layout.getEditText();
        view.setAdapter(new ArrayAdapter<>(c, android.R.layout.simple_dropdown_item_1line, options));
        view.setText(options.get(selected), false);
        parent.addView(layout);
        return view;
    }

    static TextInputLayout inputLayoutOf(View input) {
        ViewParent p = input.getParent();
        while (p != null && !(p instanceof TextInputLayout)) p = p.getParent();
        return (TextInputLayout) p;
    }

    /** Shows the error under the field until the text changes. */
    static void setFieldError(EditText input, String message) {
        TextInputLayout layout = inputLayoutOf(input);
        // Added once per field: a watcher that removed itself would break TextView's listener loop
        if (layout.getTag() == null) {
            layout.setTag(Boolean.TRUE);
            input.addTextChangedListener(new TextWatcher() {
                @Override
                public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

                @Override
                public void onTextChanged(CharSequence s, int start, int before, int count) {}

                @Override
                public void afterTextChanged(Editable s) {
                    layout.setErrorEnabled(false);
                }
            });
        }
        layout.setError(message);
    }

    // ----------------------------------------------------------------- sheets

    static final class Sheet {
        final BottomSheetDialog dialog;
        final LinearLayout content;

        private Sheet(BottomSheetDialog dialog, LinearLayout content) {
            this.dialog = dialog;
            this.content = content;
        }

        void show() {
            dialog.show();
        }

        void dismiss() {
            dialog.dismiss();
        }
    }

    static Sheet sheet(Context c, String title, String subtitle) {
        BottomSheetDialog dialog = new BottomSheetDialog(c, R.style.ThemeOverlay_SmartID_AdminSheet);
        View root = LayoutInflater.from(dialog.getContext()).inflate(R.layout.sheet_admin, null);
        ((TextView) root.findViewById(R.id.tvSheetTitle)).setText(title);
        setTextOrHide(root.findViewById(R.id.tvSheetSub), subtitle);
        root.findViewById(R.id.btnSheetClose).setOnClickListener(v -> dialog.dismiss());
        dialog.setContentView(root);
        dialog.getBehavior().setSkipCollapsed(true);
        dialog.getBehavior().setState(BottomSheetBehavior.STATE_EXPANDED);
        return new Sheet(dialog, root.findViewById(R.id.llSheetContent));
    }

    static void addSection(LinearLayout parent, String title) {
        Context c = parent.getContext();
        TextView view = new TextView(c);
        view.setText(title);
        view.setTextSize(12f);
        view.setTypeface(view.getTypeface(), android.graphics.Typeface.BOLD);
        view.setTextColor(ContextCompat.getColor(c, R.color.slate_500));
        view.setPadding(dp(c, 4), dp(c, 16), dp(c, 4), dp(c, 6));
        parent.addView(view);
    }

    /** White card that groups rows. */
    static LinearLayout addPanel(LinearLayout parent) {
        Context c = parent.getContext();
        MaterialCardView card = new MaterialCardView(c);
        card.setCardBackgroundColor(ContextCompat.getColor(c, R.color.white));
        card.setRadius(dp(c, 16));
        card.setCardElevation(0f);
        card.setStrokeColor(ContextCompat.getColor(c, R.color.slate_200));
        card.setStrokeWidth(dp(c, 1));
        LinearLayout panel = new LinearLayout(c);
        panel.setOrientation(LinearLayout.VERTICAL);
        card.addView(panel);
        parent.addView(card, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return panel;
    }

    private static void addDivider(LinearLayout panel) {
        if (panel.getChildCount() == 0) return;
        Context c = panel.getContext();
        View divider = new View(c);
        divider.setBackgroundResource(R.color.slate_100);
        panel.addView(divider, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(c, 1)));
    }

    static View addRow(LinearLayout panel, Tone tone, @DrawableRes int icon, String title, String subtitle) {
        addDivider(panel);
        View row = LayoutInflater.from(panel.getContext()).inflate(R.layout.item_admin_row, panel, false);
        row.findViewById(R.id.flRowTile).setBackgroundResource(tone.tile);
        ImageView iconView = row.findViewById(R.id.ivRowIcon);
        iconView.setImageResource(icon);
        tint(iconView, tone.color);
        ((TextView) row.findViewById(R.id.tvRowTitle)).setText(title);
        setTextOrHide(row.findViewById(R.id.tvRowSub), subtitle);
        panel.addView(row);
        return row;
    }

    /** Row that runs an action when tapped. Red rows also get a red title. */
    static void addActionRow(LinearLayout panel, Tone tone, @DrawableRes int icon, String title,
                             String subtitle, Runnable action) {
        View row = addRow(panel, tone, icon, title, subtitle);
        row.findViewById(R.id.ivRowChevron).setVisibility(View.VISIBLE);
        if (tone == Tone.RED) {
            ((TextView) row.findViewById(R.id.tvRowTitle))
                    .setTextColor(ContextCompat.getColor(panel.getContext(), tone.color));
        }
        android.util.TypedValue ripple = new android.util.TypedValue();
        panel.getContext().getTheme().resolveAttribute(android.R.attr.selectableItemBackground, ripple, true);
        row.setBackgroundResource(ripple.resourceId);
        row.setOnClickListener(v -> action.run());
    }

    static void setTrailing(View row, String text, @ColorRes int color) {
        TextView view = row.findViewById(R.id.tvRowTrailing);
        setTextOrHide(view, text);
        view.setTextColor(ContextCompat.getColor(view.getContext(), color));
    }

    static void setTrailingPill(View row, String text, Tone tone) {
        TextView view = row.findViewById(R.id.tvRowTrailing);
        setTrailing(row, text, tone.color);
        Context c = view.getContext();
        view.setTextSize(11f);
        view.setBackgroundResource(tone.pill);
        view.setPadding(dp(c, 9), dp(c, 3), dp(c, 9), dp(c, 3));
    }

    static void addKeyValue(LinearLayout panel, String key, String value) {
        if (value == null || value.isEmpty()) return;
        addDivider(panel);
        Context c = panel.getContext();
        LinearLayout row = new LinearLayout(c);
        row.setPadding(dp(c, 14), dp(c, 10), dp(c, 14), dp(c, 10));
        TextView keyView = new TextView(c);
        keyView.setText(key);
        keyView.setTextSize(13f);
        keyView.setTextColor(ContextCompat.getColor(c, R.color.slate_500));
        TextView valueView = new TextView(c);
        valueView.setText(value);
        valueView.setTextSize(13f);
        valueView.setTypeface(valueView.getTypeface(), android.graphics.Typeface.BOLD);
        valueView.setTextColor(ContextCompat.getColor(c, R.color.slate_900));
        valueView.setGravity(android.view.Gravity.END);
        LinearLayout.LayoutParams valueParams = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        valueParams.setMarginStart(dp(c, 16));
        row.addView(keyView);
        row.addView(valueView, valueParams);
        panel.addView(row);
    }

    static void addCardSummary(LinearLayout parent, StudentCardRecord card) {
        View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.view_admin_card_summary, parent, false);
        ((TextView) v.findViewById(R.id.tvSummaryInitials)).setText(initials(card.getFullName()));
        ((TextView) v.findViewById(R.id.tvSummaryName)).setText(card.getFullName());
        ((TextView) v.findViewById(R.id.tvSummaryMeta))
                .setText(card.getStudentId() + " • Lớp " + card.getClassName());
        ((TextView) v.findViewById(R.id.tvSummaryBalance)).setText(AdminLabels.money(card.getWalletBalance()));
        String serial = card.getCardSerial();
        ((TextView) v.findViewById(R.id.tvSummarySerial))
                .setText(serial == null || serial.isEmpty() ? "--" : serial);
        bindStatus(v.findViewById(R.id.tvSummaryStatus), AdminCardStatus.of(card));
        parent.addView(v);
    }

    static void bindStatus(TextView pill, AdminCardStatus status) {
        pill.setText(status.label);
        pill.setTextColor(ContextCompat.getColor(pill.getContext(), status.textColor));
        pill.setBackgroundResource(status.pillBackground);
    }

    static void setTextOrHide(TextView view, String text) {
        boolean empty = text == null || text.isEmpty();
        view.setText(empty ? "" : text);
        view.setVisibility(empty ? View.GONE : View.VISIBLE);
    }

    static void addEmptyText(LinearLayout panel, String text) {
        addDivider(panel);
        Context c = panel.getContext();
        TextView view = new TextView(c);
        view.setText(text);
        view.setTextSize(13f);
        view.setTextColor(ContextCompat.getColor(c, R.color.slate_500));
        view.setPadding(dp(c, 14), dp(c, 14), dp(c, 14), dp(c, 14));
        panel.addView(view);
    }

    static void setHelper(EditText input, String text) {
        inputLayoutOf(input).setHelperText(text);
    }

    static void styleChoice(CompoundButton button) {
        Context c = button.getContext();
        button.setTextSize(14f);
        button.setTextColor(ContextCompat.getColor(c, R.color.slate_900));
        button.setMinHeight(dp(c, 44));
        button.setButtonTintList(new ColorStateList(
                new int[][]{{android.R.attr.state_checked}, {}},
                new int[]{ContextCompat.getColor(c, R.color.brand_600), ContextCompat.getColor(c, R.color.slate_400)}));
    }

    static String initials(String fullName) {
        if (fullName == null || fullName.trim().isEmpty()) return "SV";
        String name = fullName.trim();
        String[] parts = name.split("\\s+");
        String initials = parts.length >= 2
                ? "" + parts[0].charAt(0) + parts[parts.length - 1].charAt(0)
                : name.substring(0, Math.min(2, name.length()));
        return initials.toUpperCase(Locale.ROOT);
    }

    /** Progress messages start with "Đang", failures with a cross or warning sign. */
    static Tone noticeTone(String message) {
        if (message.startsWith("❌") || message.startsWith("⚠")) return Tone.RED;
        return message.startsWith("Đang") ? Tone.BLUE : Tone.GREEN;
    }

    static Tone roleTone(String role) {
        switch (role) {
            case "SUPER_ADMIN": return Tone.BLUE;
            case "CARD_ADMIN": return Tone.GREEN;
            case "LECTURER": return Tone.VIOLET;
            case "LIBRARIAN": return Tone.AMBER;
            default: return Tone.SLATE;
        }
    }

    // ------------------------------------------------------------- log entries

    static Tone auditTone(String action) {
        switch (action) {
            case "REVOKE_CARD":
            case "RSA_AUTH_FAILED":
                return Tone.RED;
            case "LOCK_BY_PUK":
                return Tone.AMBER;
            case "ADMIN_TOPUP":
            case "WALLET_CREDIT":
            case "ISSUE_CARD":
            case "UNBLOCK_BY_PUK":
                return Tone.GREEN;
            case "VERIFY_IDENTITY_QR":
            case "BORROW_BOOK":
            case "RETURN_BOOK":
                return Tone.VIOLET;
            case "ADMIN_LOGIN":
            case "ADMIN_LOGOUT":
                return Tone.SLATE;
            default:
                return Tone.BLUE;
        }
    }

    @DrawableRes
    static int auditIcon(String action) {
        switch (action) {
            case "REVOKE_CARD":
            case "RSA_AUTH_FAILED":
                return R.drawable.ic_block;
            case "LOCK_BY_PUK":
                return R.drawable.ic_lock;
            case "UNBLOCK_BY_PUK":
                return R.drawable.ic_lock_open;
            case "ADMIN_LOGIN":
                return R.drawable.ic_login;
            case "ADMIN_LOGOUT":
                return R.drawable.ic_logout;
            case "CHANGE_ADMIN_PASSWORD":
            case "STUDENT_PIN_CHANGED":
                return R.drawable.ic_key;
            case "CREATE_ADMIN_ACCOUNT":
                return R.drawable.ic_group;
            case "UPDATE_CARD":
                return R.drawable.ic_edit;
            case "REISSUE_CARD":
                return R.drawable.ic_cached;
            case "VERIFY_IDENTITY_QR":
                return R.drawable.ic_nav_qr;
            case "BORROW_BOOK":
            case "RETURN_BOOK":
                return R.drawable.ic_book;
            default:
                if (action.startsWith("WALLET_") || action.equals("ADMIN_TOPUP")) return R.drawable.ic_nav_wallet;
                if (action.contains("ATT")) return R.drawable.ic_event;
                return R.drawable.ic_nav_card;
        }
    }
}
