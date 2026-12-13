package com.example.smartstudentid.ui.student;

import android.app.Activity;
import android.app.Dialog;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.text.InputFilter;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.core.content.ContextCompat;

import com.example.smartstudentid.R;
import com.example.smartstudentid.apdu.ApduClient;
import com.example.smartstudentid.optimization.ApduThreadPool;
import com.example.smartstudentid.security.BaseSecureActivity;
import com.example.smartstudentid.security.CardPin;
import com.example.smartstudentid.security.EmailChangeForm;
import com.example.smartstudentid.security.PinResetForm;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

/**
 * Changes the email that receives forgotten-PIN codes. That email is the way back into a lost PIN, so the bridge
 * asks for the card on the reader and its PIN, then a code sent to the new address; the old address is told.
 */
public final class EmailChangeFlow {

    /** Called on the main thread once the bridge stored the new address. */
    public interface Listener {
        void onEmailChanged(String email, String message);
    }

    private EmailChangeFlow() {
    }

    public static void show(Activity activity, String studentId, String currentEmail, Listener listener) {
        if (activity == null || activity.isFinishing() || studentId == null || studentId.trim().isEmpty()) return;
        View view = LayoutInflater.from(activity).inflate(R.layout.dialog_change_pin, null, false);
        Dialog dialog = new Dialog(activity);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(view);
        dialog.setCancelable(true);
        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = Math.round(activity.getResources().getDisplayMetrics().widthPixels * 0.92f);
            dialog.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }
        if (activity instanceof BaseSecureActivity) {
            ((BaseSecureActivity) activity).applyDialogFlagSecure(dialog);
        }

        String current = currentEmail == null ? "" : currentEmail.trim();
        view.findViewById(R.id.llChangePinIconTile).setBackgroundResource(R.drawable.bg_icon_tile_blue);
        ImageView icon = view.findViewById(R.id.ivChangePinIcon);
        icon.setImageResource(R.drawable.ic_mail);
        icon.setColorFilter(ContextCompat.getColor(activity, R.color.sky_500));
        ((TextView) view.findViewById(R.id.tvChangePinTitle)).setText(current.isEmpty()
                ? "Thêm email nhận mã" : "Đổi email nhận mã");
        TextView subtitle = view.findViewById(R.id.tvChangePinSubtitle);
        String intro = "Mã đặt lại PIN sẽ gửi tới email này. Giữ thẻ " + studentId.trim()
                + " trên đầu đọc và nhập mã PIN Thẻ SV hiện tại.";
        subtitle.setText(current.isEmpty() ? intro : "Email hiện tại: " + current + ". " + intro);
        TextView error = view.findViewById(R.id.tvChangePinError);
        TextInputLayout tilEmail = view.findViewById(R.id.tilOldPin);
        TextInputLayout tilPin = view.findViewById(R.id.tilNewPin);
        TextInputLayout tilOtp = view.findViewById(R.id.tilConfirmNewPin);
        TextInputEditText etEmail = view.findViewById(R.id.etOldPin);
        TextInputEditText etPin = view.findViewById(R.id.etNewPin);
        TextInputEditText etOtp = view.findViewById(R.id.etConfirmNewPin);
        MaterialButton submit = view.findViewById(R.id.btnChangePinSubmit);
        view.findViewById(R.id.btnChangePinCloseIcon).setOnClickListener(v -> dialog.dismiss());
        view.findViewById(R.id.btnChangePinCancel).setOnClickListener(v -> dialog.dismiss());

        tilEmail.setHint("Email mới (VD: ten@gmail.com)");
        tilEmail.setEndIconMode(TextInputLayout.END_ICON_NONE);
        etEmail.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        etEmail.setFilters(new InputFilter[]{new InputFilter.LengthFilter(EmailChangeForm.MAX_LENGTH)});
        tilPin.setHint("Mã PIN Thẻ SV hiện tại");
        CardPin.configure(etPin);
        tilOtp.setHint("Mã xác minh trong email mới (6 số)");
        tilOtp.setEndIconMode(TextInputLayout.END_ICON_NONE);
        etOtp.setInputType(InputType.TYPE_CLASS_NUMBER);
        etOtp.setFilters(new InputFilter[]{new InputFilter.LengthFilter(PinResetForm.OTP_LENGTH)});
        tilOtp.setVisibility(View.GONE);
        submit.setText("Gửi mã tới email mới");

        final String[] changeId = {null};
        Runnable backToStart = () -> {
            changeId[0] = null;
            clear(etPin, etOtp);
            tilEmail.setVisibility(View.VISIBLE);
            tilPin.setVisibility(View.VISIBLE);
            tilOtp.setVisibility(View.GONE);
            submit.setText("Gửi mã mới tới email");
        };
        submit.setOnClickListener(v -> {
            error.setVisibility(View.GONE);
            if (changeId[0] == null) {
                String email = EmailChangeForm.normalize(textOf(etEmail));
                String pin = textOf(etPin);
                String formError = EmailChangeForm.startError(email, current, pin);
                if (formError != null) {
                    showError(error, formError);
                    return;
                }
                submit.setEnabled(false);
                submit.setText("Đang kiểm tra thẻ...");
                ApduThreadPool.getInstance().execute(
                        () -> ApduClient.getInstance().startEmailChange(studentId.trim(), pin, email),
                        (res, m, t) -> {
                            if (activity.isFinishing() || !dialog.isShowing()) return;
                            submit.setEnabled(true);
                            clear(etPin);
                            String id = res != null && res.isOk() ? res.extractString("changeId") : "";
                            if (id.isEmpty()) {
                                submit.setText("Gửi mã tới email mới");
                                showError(error, res != null ? res.extractMessage("Chưa gửi được mã. Hãy thử lại.")
                                        : "Chưa gửi được mã. Hãy thử lại.");
                                return;
                            }
                            changeId[0] = id;
                            subtitle.setText("Đã gửi mã tới " + email + ". Mở hộp thư đó, nhập mã 6 số (hiệu lực 5 phút).");
                            tilEmail.setVisibility(View.GONE);
                            tilPin.setVisibility(View.GONE);
                            tilOtp.setVisibility(View.VISIBLE);
                            submit.setText("Xác nhận email");
                            etOtp.requestFocus();
                        });
                return;
            }
            String otp = textOf(etOtp);
            String formError = EmailChangeForm.confirmError(otp);
            if (formError != null) {
                showError(error, formError);
                return;
            }
            submit.setEnabled(false);
            submit.setText("Đang xác nhận...");
            ApduThreadPool.getInstance().execute(
                    () -> ApduClient.getInstance().confirmEmailChange(changeId[0], otp),
                    (res, m, t) -> {
                        if (activity.isFinishing() || !dialog.isShowing()) return;
                        submit.setEnabled(true);
                        submit.setText("Xác nhận email");
                        if (res != null && res.isOk()) {
                            String stored = res.extractString("email");
                            clear(etPin, etOtp);
                            dialog.dismiss();
                            listener.onEmailChanged(stored.isEmpty() ? EmailChangeForm.normalize(textOf(etEmail)) : stored,
                                    res.extractMessage("Đã đổi email nhận mã."));
                            return;
                        }
                        String code = res != null ? res.extractString("errorCode") : "";
                        if ("CHANGE_EXPIRED".equals(code) || "OTP_LOCKED".equals(code)) backToStart.run();
                        showError(error, res != null ? res.extractMessage("Chưa đổi được email. Hãy thử lại.")
                                : "Chưa đổi được email. Hãy thử lại.");
                    });
        });
        dialog.setOnDismissListener(d -> clear(etPin, etOtp));
        dialog.show();
    }

    private static String textOf(TextInputEditText input) {
        return input.getText() != null ? input.getText().toString().trim() : "";
    }

    private static void clear(TextInputEditText... inputs) {
        for (TextInputEditText input : inputs) {
            if (input.getText() != null) input.getText().clear();
        }
    }

    private static void showError(TextView error, String message) {
        error.setText(message);
        error.setVisibility(View.VISIBLE);
    }
}
