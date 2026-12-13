package com.example.smartstudentid.ui.auth;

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
import com.example.smartstudentid.security.PinResetForm;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

/**
 * "Quên mã PIN": the card stays on the reader, the bridge checks that it is the student's registered card and
 * sends a 6-digit code to the email on file. With the code the student sets a new PIN; the card's PUK never
 * leaves the bridge. One dialog does both steps.
 */
public final class ForgotPinFlow {

    /** Called on the main thread after the card took the new PIN. */
    public interface Listener {
        void onPinReset(String newPin, String message);
    }

    private ForgotPinFlow() {
    }

    public static void show(Activity activity, String studentId, boolean wallet, Listener listener) {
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

        String what = wallet ? "PIN Ví" : "PIN Thẻ SV";
        view.findViewById(R.id.llChangePinIconTile).setBackgroundResource(R.drawable.bg_icon_tile_amber);
        ImageView icon = view.findViewById(R.id.ivChangePinIcon);
        icon.setImageResource(R.drawable.ic_shield);
        icon.setColorFilter(ContextCompat.getColor(activity, R.color.amber_600));
        ((TextView) view.findViewById(R.id.tvChangePinTitle)).setText("Quên mã " + what);
        TextView subtitle = view.findViewById(R.id.tvChangePinSubtitle);
        subtitle.setText("Giữ thẻ " + studentId + " trên đầu đọc. Máy chủ kiểm tra thẻ rồi gửi mã xác minh 6 số "
                + "về email bạn đã đăng ký tại trường.");
        TextView error = view.findViewById(R.id.tvChangePinError);
        TextInputLayout tilOtp = view.findViewById(R.id.tilOldPin);
        TextInputLayout tilNew = view.findViewById(R.id.tilNewPin);
        TextInputLayout tilConfirm = view.findViewById(R.id.tilConfirmNewPin);
        TextInputEditText etOtp = view.findViewById(R.id.etOldPin);
        TextInputEditText etNew = view.findViewById(R.id.etNewPin);
        TextInputEditText etConfirm = view.findViewById(R.id.etConfirmNewPin);
        MaterialButton submit = view.findViewById(R.id.btnChangePinSubmit);
        view.findViewById(R.id.btnChangePinCloseIcon).setOnClickListener(v -> dialog.dismiss());
        view.findViewById(R.id.btnChangePinCancel).setOnClickListener(v -> dialog.dismiss());

        tilOtp.setHint("Mã xác minh trong email (6 số)");
        tilOtp.setEndIconMode(TextInputLayout.END_ICON_NONE);
        etOtp.setInputType(InputType.TYPE_CLASS_NUMBER);
        etOtp.setFilters(new InputFilter[]{new InputFilter.LengthFilter(PinResetForm.OTP_LENGTH)});
        tilNew.setHint("Mã " + what + " mới (6 số)");
        tilConfirm.setHint("Nhập lại mã " + what + " mới");
        CardPin.configure(etNew);
        CardPin.configure(etConfirm);
        tilOtp.setVisibility(View.GONE);
        tilNew.setVisibility(View.GONE);
        tilConfirm.setVisibility(View.GONE);
        submit.setText("Gửi mã về email");

        final String[] resetId = {null};
        submit.setOnClickListener(v -> {
            error.setVisibility(View.GONE);
            if (resetId[0] == null) {
                submit.setEnabled(false);
                submit.setText("Đang kiểm tra thẻ...");
                ApduThreadPool.getInstance().execute(
                        () -> ApduClient.getInstance().requestPinResetOtp(studentId.trim(), wallet),
                        (res, m, t) -> {
                            if (activity.isFinishing() || !dialog.isShowing()) return;
                            submit.setEnabled(true);
                            String id = res != null && res.isOk() ? res.extractString("resetId") : "";
                            if (id.isEmpty()) {
                                submit.setText("Gửi mã về email");
                                showError(error, res != null ? res.extractMessage("Chưa gửi được mã. Hãy thử lại.")
                                        : "Chưa gửi được mã. Hãy thử lại.");
                                return;
                            }
                            resetId[0] = id;
                            subtitle.setText("Đã gửi mã tới " + res.extractString("maskedEmail")
                                    + ". Mã có hiệu lực 5 phút. Giữ thẻ trên đầu đọc khi xác nhận.");
                            tilOtp.setVisibility(View.VISIBLE);
                            tilNew.setVisibility(View.VISIBLE);
                            tilConfirm.setVisibility(View.VISIBLE);
                            submit.setText("Đặt mã PIN mới");
                            etOtp.requestFocus();
                        });
                return;
            }
            String otp = textOf(etOtp);
            String newPin = textOf(etNew);
            String confirm = textOf(etConfirm);
            String formError = PinResetForm.error(otp, newPin, confirm);
            if (formError != null) {
                showError(error, formError);
                return;
            }
            submit.setEnabled(false);
            submit.setText("Đang đặt mã PIN...");
            ApduThreadPool.getInstance().execute(
                    () -> ApduClient.getInstance().confirmPinReset(resetId[0], otp, newPin),
                    (res, m, t) -> {
                        if (activity.isFinishing() || !dialog.isShowing()) return;
                        submit.setEnabled(true);
                        submit.setText("Đặt mã PIN mới");
                        if (res != null && res.isOk()) {
                            clear(etOtp, etNew, etConfirm);
                            dialog.dismiss();
                            listener.onPinReset(newPin, res.extractMessage("Đã đặt mã PIN mới."));
                            return;
                        }
                        String code = res != null ? res.extractString("errorCode") : "";
                        if ("RESET_EXPIRED".equals(code) || "OTP_LOCKED".equals(code)) {
                            // The code is gone: start again from sending a new one
                            resetId[0] = null;
                            clear(etOtp, etNew, etConfirm);
                            tilOtp.setVisibility(View.GONE);
                            tilNew.setVisibility(View.GONE);
                            tilConfirm.setVisibility(View.GONE);
                            submit.setText("Gửi mã mới về email");
                        }
                        showError(error, res != null ? res.extractMessage("Chưa đặt được mã PIN. Hãy thử lại.")
                                : "Chưa đặt được mã PIN. Hãy thử lại.");
                    });
        });
        dialog.setOnDismissListener(d -> clear(etOtp, etNew, etConfirm));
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
