package com.example.smartstudentid.ui.student;

import android.app.Dialog;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.PickVisualMediaRequest;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.core.content.FileProvider;
import androidx.fragment.app.Fragment;

import com.example.smartstudentid.R;
import com.example.smartstudentid.apdu.ApduClient;
import com.example.smartstudentid.apdu.ApduCommands;
import com.example.smartstudentid.apdu.CardResponse;
import com.example.smartstudentid.model.StudentCardRecord;
import com.example.smartstudentid.optimization.ApduThreadPool;
import com.example.smartstudentid.optimization.ImageOptimizer;
import com.example.smartstudentid.optimization.LocalCacheManager;
import com.example.smartstudentid.optimization.OptimizationConfig;
import com.example.smartstudentid.security.BaseSecureActivity;
import com.example.smartstudentid.security.CardPin;
import com.example.smartstudentid.security.EncryptedCacheManager;
import com.example.smartstudentid.security.PinSessionManager;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.switchmaterial.SwitchMaterial;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * Tab 1 Fragment: Displays the Apple Wallet / VNeID style Digital Student Card,
 * WebP portrait avatar, academic status metrics, and dialogs for updating profile or PIN.
 */
public class CardProfileFragment extends Fragment {

    private static final String CAMERA_CAPTURE_FILE = "avatar_capture.jpg";

    private ImageView ivStudentAvatar;
    private TextView tvCardFullName;
    private TextView tvCardStudentId;
    private TextView tvCardDepartment;
    private TextView tvAvatarMetaBadge;
    private TextView tvMetricScore;
    private TextView tvMetricAttendance;
    private TextView tvMetricLabAccess;
    private TextView tvProfileSyncStatus;
    private TextView tvProfileEmail;
    private String profileEmail = "";

    private LocalCacheManager localCacheManager;
    private EncryptedCacheManager encryptedCacheManager;
    private PinSessionManager pinSessionManager;

    private ActivityResultLauncher<PickVisualMediaRequest> pickAvatarLauncher;
    private ActivityResultLauncher<Uri> takePhotoLauncher;
    private Uri pendingCameraUri;
    private boolean avatarUploadInProgress;

    private Dialog identityQrDialog;
    private final Handler identityQrHandler = new Handler(Looper.getMainLooper());
    private Runnable identityQrTickRunnable;

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Android Photo Picker: no storage permission required on any supported API level.
        pickAvatarLauncher = registerForActivityResult(
                new ActivityResultContracts.PickVisualMedia(),
                uri -> {
                    if (uri != null) applyPickedAvatar(uri);
                });
        takePhotoLauncher = registerForActivityResult(
                new ActivityResultContracts.TakePicture(),
                success -> {
                    if (Boolean.TRUE.equals(success) && pendingCameraUri != null) {
                        applyPickedAvatar(pendingCameraUri);
                    }
                });
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_card_profile, container, false);
    }
    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        localCacheManager = new LocalCacheManager(requireContext());
        encryptedCacheManager = EncryptedCacheManager.getInstance(requireContext());
        pinSessionManager = new PinSessionManager(requireContext());
        view.setVerticalScrollBarEnabled(false);

        ivStudentAvatar = view.findViewById(R.id.ivStudentAvatar);
        tvCardFullName = view.findViewById(R.id.tvCardFullName);
        tvCardStudentId = view.findViewById(R.id.tvCardStudentId);
        tvCardDepartment = view.findViewById(R.id.tvCardDepartment);
        tvAvatarMetaBadge = view.findViewById(R.id.tvAvatarMetaBadge);
        if (tvAvatarMetaBadge != null) tvAvatarMetaBadge.setVisibility(View.GONE);
        tvMetricScore = view.findViewById(R.id.tvMetricScore);
        tvMetricAttendance = view.findViewById(R.id.tvMetricAttendance);
        tvMetricLabAccess = view.findViewById(R.id.tvMetricLabAccess);
        tvProfileSyncStatus = view.findViewById(R.id.tvProfileSyncStatus);

        MaterialButton btnReloadFromChip = view.findViewById(R.id.btnReloadFromChip);
        View btnOpenEditProfileDialog = view.findViewById(R.id.btnOpenEditProfileDialog);
        View btnOpenChangePinDialog = view.findViewById(R.id.btnOpenChangePinDialog);

        btnReloadFromChip.setOnClickListener(v -> reloadProfileAndAvatarFromCard());
        if (btnOpenEditProfileDialog != null) {
            btnOpenEditProfileDialog.setVisibility(View.GONE);
            btnOpenEditProfileDialog.setClickable(false);
        }
        btnOpenChangePinDialog.setOnClickListener(v -> showChangePinDialog());
        tvProfileEmail = view.findViewById(R.id.tvProfileEmail);
        View btnOpenEmailDialog = view.findViewById(R.id.btnOpenEmailDialog);
        if (btnOpenEmailDialog != null) btnOpenEmailDialog.setOnClickListener(v -> showEmailChangeDialog());
        loadProfileEmail();

        View cardAvatarContainer = view.findViewById(R.id.cardAvatarContainer);
        if (cardAvatarContainer != null) {
            cardAvatarContainer.setClickable(false);
            cardAvatarContainer.setFocusable(false);
            cardAvatarContainer.setOnClickListener(null);
        }
        View btnOpenIdentityQrDialog = view.findViewById(R.id.btnOpenIdentityQrDialog);
        if (btnOpenIdentityQrDialog != null) {
            btnOpenIdentityQrDialog.setOnClickListener(v -> showIdentityQrDialog());
        }
        View btnChangeAvatarRow = view.findViewById(R.id.btnChangeAvatarRow);
        if (btnChangeAvatarRow != null) {
            btnChangeAvatarRow.setVisibility(View.GONE);
            btnChangeAvatarRow.setClickable(false);
        }

        View btnLogoutCard = view.findViewById(R.id.btnLogoutCard);
        if (btnLogoutCard != null) {
            btnLogoutCard.setOnClickListener(v -> {
                if (getActivity() instanceof StudentMainActivity) {
                    ((StudentMainActivity) getActivity()).logoutCurrentCard();
                } else if (getActivity() != null) {
                    pinSessionManager.clearSession();
                    getActivity().finish();
                }
            });
        }

        loadInitialProfileState();
    }

    /** Reads the email for reset codes from the bridge; only the logged-in student's own is returned. */
    private void loadProfileEmail() {
        String sid = pinSessionManager.getActiveStudentId();
        if (tvProfileEmail == null || sid == null || sid.trim().isEmpty()) return;
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().fetchStudentEmail(sid.trim()),
                (res, m, t) -> {
                    if (!isAdded() || tvProfileEmail == null) return;
                    if (res == null || !res.isOk()) {
                        tvProfileEmail.setText("Chưa tải được email. Chạm để thử đổi.");
                        return;
                    }
                    showProfileEmail(res.extractString("email"));
                });
    }

    private void showProfileEmail(String email) {
        profileEmail = email == null ? "" : email.trim();
        if (tvProfileEmail == null) return;
        tvProfileEmail.setText(profileEmail.isEmpty() ? "Chưa có email - chạm để thêm" : profileEmail);
        tvProfileEmail.setTextColor(ContextCompat.getColor(requireContext(),
                profileEmail.isEmpty() ? R.color.amber_600 : R.color.slate_400));
    }

    private void showEmailChangeDialog() {
        String sid = pinSessionManager.getActiveStudentId();
        if (sid == null || sid.trim().isEmpty() || getActivity() == null) {
            Toast.makeText(requireContext(), "Hãy đăng nhập bằng thẻ trước.", Toast.LENGTH_SHORT).show();
            return;
        }
        EmailChangeFlow.show(getActivity(), sid.trim(), profileEmail, (email, message) -> {
            if (!isAdded()) return;
            showProfileEmail(email);
            Toast.makeText(requireContext(), message, Toast.LENGTH_LONG).show();
        });
    }

    @Override
    public void onResume() {
        super.onResume();
        StudentCardRecord cached = encryptedCacheManager.getStudentProfile();
        if (cached != null) {
            bindRecordToUi(cached);
        }
        if (identityQrDialog != null && identityQrDialog.isShowing() && identityQrTickRunnable != null) {
            identityQrHandler.removeCallbacks(identityQrTickRunnable);
            identityQrHandler.post(identityQrTickRunnable);
        }
    }

    @Override
    public void onPause() {
        identityQrHandler.removeCallbacksAndMessages(null);
        super.onPause();
    }

    @Override
    public void onDestroyView() {
        identityQrHandler.removeCallbacksAndMessages(null);
        if (identityQrDialog != null && identityQrDialog.isShowing()) {
            identityQrDialog.dismiss();
        }
        identityQrDialog = null;
        identityQrTickRunnable = null;
        super.onDestroyView();
    }

    private void loadInitialProfileState() {
        StudentCardRecord cached = encryptedCacheManager.getStudentProfile();
        if (cached != null && cached.getStudentId() != null && !cached.getStudentId().isEmpty()) {
            bindRecordToUi(cached);
            renderAvatarFromCacheOrGenerate(cached.getFullName());
        } else {
            reloadProfileAndAvatarFromCard();
        }
    }

    private void bindRecordToUi(StudentCardRecord record) {
        if (record == null) return;
        tvCardFullName.setText(record.getFullName());
        tvCardStudentId.setText("MSSV: " + record.getStudentId() + " • Lớp " + record.getClassName());
        tvCardDepartment.setText("Khoa " + record.getDepartment() + " • NS: " + record.getDob());
        tvMetricScore.setText(record.getTrainingScore() + " / 100");
        tvMetricAttendance.setText(record.getAttendanceCount() + " buổi");
        tvMetricLabAccess.setText(record.isCardLocked() ? "Đang khóa" : "Hoạt động");

        if (getActivity() instanceof StudentMainActivity) {
            ((StudentMainActivity) getActivity()).refreshHeaderFromCache();
        }
    }

    private void renderAvatarFromCacheOrGenerate(String fullName) {
        byte[] cachedBytes = encryptedCacheManager.getAvatarBytes();
        if (renderAvatarBytes(cachedBytes)) {
            return;
        }
        String initials = extractInitials(fullName);
        Bitmap defaultAvatar = ImageOptimizer.generateSampleStudentAvatar(initials, 150);
        byte[] webp = ImageOptimizer.compressToOptimizedWebP(defaultAvatar);
        encryptedCacheManager.saveAvatarBytes(webp);
        ivStudentAvatar.setImageBitmap(defaultAvatar);
        tvAvatarMetaBadge.setVisibility(View.GONE);
    }

    /**
     * Renders the cached WebP avatar and updates the compression badge.
     * Returns false when there is no decodable avatar yet.
     */
    private boolean renderAvatarBytes(byte[] webpBytes) {
        if (ivStudentAvatar == null || webpBytes == null || webpBytes.length == 0) {
            return false;
        }
        Bitmap bmp = BitmapFactory.decodeByteArray(webpBytes, 0, webpBytes.length);
        if (bmp == null) {
            return false;
        }
        ivStudentAvatar.setImageBitmap(bmp);
        tvAvatarMetaBadge.setVisibility(View.GONE);
        return true;
    }

    /**
     * Asks whether the new portrait comes from the gallery or from the camera.
     */
    private void showAvatarSourceDialog() {
        Toast.makeText(requireContext(),
                "Sinh viên không thể tự thay đổi ảnh chân dung trên thẻ. Vui lòng liên hệ Phòng Đào tạo.",
                Toast.LENGTH_LONG).show();
    }

    private void launchCameraCapture() {
        try {
            File captureFile = new File(requireContext().getCacheDir(), CAMERA_CAPTURE_FILE);
            if (captureFile.exists() && !captureFile.delete()) {
                Toast.makeText(requireContext(), "Không thể tạo tệp ảnh tạm!", Toast.LENGTH_SHORT).show();
                return;
            }
            pendingCameraUri = FileProvider.getUriForFile(requireContext(),
                    requireContext().getPackageName() + ".fileprovider", captureFile);
            takePhotoLauncher.launch(pendingCameraUri);
        } catch (Exception e) {
            Toast.makeText(requireContext(), "Không mở được camera.",
                    Toast.LENGTH_SHORT).show();
        }
    }

    /**
     * Downsamples the picked portrait to 150x150, compresses it to WebP 75%, uploads it to the
     * card in 240-byte APDU chunks (INS 0x22) and refreshes the encrypted local cache.
     */
    private void applyPickedAvatar(Uri uri) {
        if (uri == null || !isAdded()) return;
        if (avatarUploadInProgress) {
            Toast.makeText(requireContext(), "Ảnh trước đang được ghi lên thẻ, vui lòng đợi!",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        avatarUploadInProgress = true;
        tvProfileSyncStatus.setText("Đang cập nhật ảnh chân dung...");
        Context appContext = requireContext().getApplicationContext();

        ApduThreadPool.getInstance().execute(() -> {
            byte[] webpBytes = ImageOptimizer.decodeAndCompressAvatar(appContext, uri);
            if (webpBytes == null) {
                return new AvatarUpdateResult(null, 0, null);
            }
            // Re-assert SmartCampusApplet selection & PIN state before writing to EEPROM (INS 0x22).
            CardResponse selected = ApduClient.getInstance().selectCampusApplet();
            if (!selected.isSuccess()) {
                return new AvatarUpdateResult(webpBytes, -1,
                        selected.failureMessage("Không đọc được thẻ sinh viên."));
            }
            String verifiedPin = pinSessionManager.getTransientVerifiedPin();
            if (verifiedPin != null && !verifiedPin.isEmpty()) {
                ApduClient.getInstance().sendApdu(ApduCommands.CLA_SMART_STUDENT,
                        ApduCommands.INS_VERIFY_PIN, (byte) 0x00, (byte) 0x00,
                        verifiedPin.getBytes(StandardCharsets.UTF_8));
            }
            int packets = ApduClient.getInstance().uploadAvatarInChunks(webpBytes);
            return new AvatarUpdateResult(webpBytes, packets, null);
        }, (result, mainBlockedMs, totalMs) -> {
            avatarUploadInProgress = false;
            if (!isAdded()) return;
            if (result.webpBytes == null) {
                tvProfileSyncStatus.setText("❌ Không đọc được ảnh đã chọn. Vui lòng thử ảnh khác.");
                Toast.makeText(requireContext(), "Không thể giải mã ảnh đã chọn!",
                        Toast.LENGTH_SHORT).show();
                return;
            }
            if (result.packets < 0) {
                String msg = result.cardError != null ? result.cardError : "Cập nhật ảnh thất bại.";
                tvProfileSyncStatus.setText("❌ " + msg);
                Toast.makeText(requireContext(), msg, Toast.LENGTH_LONG).show();
                return;
            }

            encryptedCacheManager.saveAvatarBytes(result.webpBytes);
            renderAvatarBytes(result.webpBytes);
            tvProfileSyncStatus.setText("✓ Đã cập nhật ảnh chân dung.");
            Toast.makeText(requireContext(), "Đã cập nhật ảnh chân dung thành công!",
                    Toast.LENGTH_SHORT).show();
        });
    }

    private static class AvatarUpdateResult {
        final byte[] webpBytes;
        final int packets;
        final String cardError;

        AvatarUpdateResult(byte[] webpBytes, int packets, String cardError) {
            this.cardError = cardError;
            this.webpBytes = webpBytes;
            this.packets = packets;
        }
    }

    /**
     * Reads the student profile and WebP avatar chunks from the smart card asynchronously on ApduThreadPool.
     */
    private void reloadProfileAndAvatarFromCard() {
        tvProfileSyncStatus.setText("Đang cập nhật thông tin...");
        ApduThreadPool.getInstance().execute(() -> {
            LocalCacheManager.ProfileLoadResult res = localCacheManager.fetchStudentProfileFromCard(
                    pinSessionManager.getTransientVerifiedPin());
            if (res.getCardError() != null) {
                return new CardReloadPayload(res, null);
            }
            byte[] downloadedAvatar = ApduClient.getInstance().downloadAvatarInChunks(
                    OptimizationConfig.isOptimizedModeEnabled()
            );
            if (downloadedAvatar == null) {
                return new CardReloadPayload(res, null);
            }
            if (downloadedAvatar.length == 0) {
                Bitmap generated = ImageOptimizer.generateSampleStudentAvatar(
                        extractInitials(res.getRecord().getFullName()), 150);
                downloadedAvatar = ImageOptimizer.compressToOptimizedWebP(generated);
                generated.recycle();
            }
            encryptedCacheManager.saveAvatarBytes(downloadedAvatar);
            return new CardReloadPayload(res, downloadedAvatar);
        }, (payload, mainBlockedMs, totalMs) -> {
            if (!isAdded()) return;
            bindRecordToUi(payload.profileResult.getRecord());
            if (payload.avatarBytes == null) {
                String error = payload.profileResult.getCardError();
                tvProfileSyncStatus.setText("❌ " + (error != null ? error : CardResponse.NO_READER_MESSAGE));
                return;
            }
            Bitmap bmp = BitmapFactory.decodeByteArray(payload.avatarBytes, 0, payload.avatarBytes.length);
            if (bmp != null) {
                ivStudentAvatar.setImageBitmap(bmp);
            }
            tvAvatarMetaBadge.setVisibility(View.GONE);
            tvProfileSyncStatus.setText("✓ Đã cập nhật thông tin thẻ.");
        });
    }

    /**
     * Displays a clean Light Mode dialog to edit student profile fields and re-upload a compressed WebP avatar.
     */
    private void showEditProfileDialog() {
        Toast.makeText(requireContext(),
                "Họ tên và ngày sinh trên thẻ chỉ được cập nhật bởi Phòng Đào tạo / Quản trị viên.",
                Toast.LENGTH_LONG).show();
    }

    /**
     * Displays a clean Light Mode dialog to change the 6-digit OwnerPIN on the smart card (INS 0x11).
     */
    private void showChangePinDialog() {
        if (!isAdded()) return;
        View popupView = LayoutInflater.from(requireContext())
                .inflate(R.layout.dialog_change_pin, null, false);
        Dialog dialog = new Dialog(requireContext());
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(popupView);
        dialog.setCancelable(true);

        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = Math.round(getResources().getDisplayMetrics().widthPixels * 0.92f);
            dialog.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }

        View iconTile = popupView.findViewById(R.id.llChangePinIconTile);
        ImageView ivIcon = popupView.findViewById(R.id.ivChangePinIcon);
        TextView tvTitle = popupView.findViewById(R.id.tvChangePinTitle);
        TextView tvSubtitle = popupView.findViewById(R.id.tvChangePinSubtitle);
        TextView tvError = popupView.findViewById(R.id.tvChangePinError);
        TextInputLayout tilOldPin = popupView.findViewById(R.id.tilOldPin);
        TextInputLayout tilNewPin = popupView.findViewById(R.id.tilNewPin);
        TextInputLayout tilConfirmNewPin = popupView.findViewById(R.id.tilConfirmNewPin);
        TextInputEditText etOldPin = popupView.findViewById(R.id.etOldPin);
        TextInputEditText etNewPin = popupView.findViewById(R.id.etNewPin);
        TextInputEditText etConfirmNewPin = popupView.findViewById(R.id.etConfirmNewPin);
        View btnCloseIcon = popupView.findViewById(R.id.btnChangePinCloseIcon);
        MaterialButton btnCancel = popupView.findViewById(R.id.btnChangePinCancel);
        MaterialButton btnSubmit = popupView.findViewById(R.id.btnChangePinSubmit);

        iconTile.setBackgroundResource(R.drawable.bg_icon_tile_blue);
        ivIcon.setColorFilter(ContextCompat.getColor(requireContext(), R.color.brand_600));
        tvTitle.setText("Đổi mã PIN thẻ sinh viên");
        tvSubtitle.setText("Mã PIN 6 số bảo vệ thẻ và mã hóa dữ liệu AES.");
        tilOldPin.setHint("Mã PIN hiện tại (6 số)");
        tilNewPin.setHint("Mã PIN mới (6 số)");
        tilConfirmNewPin.setHint("Nhập lại mã PIN mới (6 số)");
        btnSubmit.setText("Đổi mã PIN");

        CardPin.configure(etOldPin);
        CardPin.configure(etNewPin);
        CardPin.configure(etConfirmNewPin);

        View.OnClickListener closeListener = v -> dialog.dismiss();
        btnCloseIcon.setOnClickListener(closeListener);
        btnCancel.setOnClickListener(closeListener);
        btnSubmit.setOnClickListener(v -> {
            String oldPin = etOldPin.getText() != null ? etOldPin.getText().toString().trim() : "";
            String newPin = etNewPin.getText() != null ? etNewPin.getText().toString().trim() : "";
            String confirmPin = etConfirmNewPin.getText() != null ? etConfirmNewPin.getText().toString().trim() : "";
            if (!CardPin.isValid(oldPin) || !CardPin.isValid(newPin)) {
                tvError.setText(CardPin.FORMAT_ERROR);
                tvError.setVisibility(View.VISIBLE);
                return;
            }
            if (!newPin.equals(confirmPin)) {
                tvError.setText("Hai lần nhập mã PIN mới không khớp!");
                tvError.setVisibility(View.VISIBLE);
                return;
            }
            if ("123456".equals(newPin) || newPin.equals(oldPin)) {
                tvError.setText("PIN mới phải khác 123456 và PIN hiện tại!");
                tvError.setVisibility(View.VISIBLE);
                return;
            }
            tvError.setVisibility(View.GONE);
            if (etOldPin.getText() != null) etOldPin.getText().clear();
            if (etNewPin.getText() != null) etNewPin.getText().clear();
            if (etConfirmNewPin.getText() != null) etConfirmNewPin.getText().clear();
            dialog.dismiss();
            executeChangePinOnCard(oldPin, newPin);
        });
        dialog.setOnDismissListener(d -> {
            if (etOldPin.getText() != null) etOldPin.getText().clear();
            if (etNewPin.getText() != null) etNewPin.getText().clear();
            if (etConfirmNewPin.getText() != null) etConfirmNewPin.getText().clear();
        });
        BaseSecureActivity.applyWindowFlagSecure(dialog.getWindow(), true);
        dialog.show();
    }

    private void executeChangePinOnCard(String oldPin, String newPin) {
        ApduThreadPool.getInstance().execute(() -> {
            CardResponse chgResp = ApduClient.getInstance().changeCampusPin(oldPin, newPin);
            ApduClient.HttpJsonResult serverRes = null;
            if (chgResp.isSuccess()) {
                StudentCardRecord rec = encryptedCacheManager.getStudentProfile();
                if (rec != null && rec.getStudentId() != null) {
                    serverRes = ApduClient.getInstance().notifyPinChangedOnServer(rec.getStudentId());
                }
            }
            return new Object[]{chgResp, serverRes};
        }, (arr, mainBlockedMs, totalMs) -> {
            if (!isAdded()) return;
            CardResponse resp = (CardResponse) arr[0];
            ApduClient.HttpJsonResult serverRes = (ApduClient.HttpJsonResult) arr[1];
            if (resp.isSuccess()) {
                StudentCardRecord rec = encryptedCacheManager.getStudentProfile();
                boolean serverOk = serverRes != null && serverRes.isOk();
                if (rec != null) {
                    if (serverOk) {
                        rec.setMustChangePin(false);
                        encryptedCacheManager.saveStudentProfile(rec);
                    }
                    pinSessionManager.createPinSession(rec.getStudentId(), rec.getFullName(), newPin);
                }
                if (serverOk) {
                    tvProfileSyncStatus.setText("✓ Đã đổi mã PIN & xác nhận máy chủ.");
                    Toast.makeText(requireContext(), "Đổi mã PIN thành công!", Toast.LENGTH_SHORT).show();
                } else {
                    String warn = serverRes != null ? serverRes.extractMessage("Chưa đồng bộ máy chủ") : "Máy chủ ngoại tuyến";
                    tvProfileSyncStatus.setText("⚠ Đã đổi PIN trên thẻ (" + warn + ").");
                    Toast.makeText(requireContext(), "Đã đổi PIN trên thẻ nhưng đồng bộ máy chủ thất bại: " + warn, Toast.LENGTH_LONG).show();
                }
            } else if (resp.isCardLocked()) {
                pinSessionManager.clearSession();
                tvProfileSyncStatus.setText("❌ Thẻ đã bị khóa PIN!");
                Toast.makeText(requireContext(),
                        "Thẻ đã bị khóa do nhập sai PIN 3 lần. Vui lòng mang thẻ đến quầy quản trị để cán bộ mở khóa.",
                        Toast.LENGTH_LONG).show();
            } else {
                int rem = resp.getRemainingPinTries();
                String msg = rem >= 0
                        ? ("Mã PIN hiện tại không đúng! Còn " + rem + " lần thử.")
                        : resp.failureMessage("Đổi mã PIN thất bại. Vui lòng thử lại.");
                tvProfileSyncStatus.setText("❌ " + msg);
                Toast.makeText(requireContext(), msg, Toast.LENGTH_LONG).show();
            }
        });
    }

    /**
     * Shows the 30-second RSA-1024 dynamic personal identity QR dialog for 1-to-1 verification
     * at the library counter, exam room, or campus access gates.
     */
    private void showIdentityQrDialog() {
        if (!isAdded()) return;
        if (identityQrDialog != null && identityQrDialog.isShowing()) {
            return;
        }
        StudentCardRecord profile = encryptedCacheManager.getStudentProfile();
        String studentId = StudentCardRecord.idOf(profile);
        if (studentId.isEmpty()) {
            Toast.makeText(requireContext(), StudentCardRecord.NO_PROFILE_MESSAGE, Toast.LENGTH_LONG).show();
            return;
        }

        View popupView = LayoutInflater.from(requireContext()).inflate(R.layout.dialog_identity_qr, null, false);
        Dialog dialog = new Dialog(requireContext());
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(popupView);
        dialog.setCancelable(true);

        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = (int) (getResources().getDisplayMetrics().widthPixels * 0.90f);
            dialog.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }

        TextView tvInfo = popupView.findViewById(R.id.tvIdentityQrStudentInfo);
        ImageView ivQr = popupView.findViewById(R.id.ivIdentityQr);
        ProgressBar pbCountdown = popupView.findViewById(R.id.pbIdentityQrCountdown);
        TextView tvCountdown = popupView.findViewById(R.id.tvIdentityQrCountdown);
        SwitchMaterial swFlagSecure = popupView.findViewById(R.id.swIdentityFlagSecure);
        MaterialButton btnClose = popupView.findViewById(R.id.btnCloseIdentityQr);

        String className = profile.getClassName() != null ? profile.getClassName() : "";
        String fullName = profile.getFullName() != null ? profile.getFullName() : "";
        tvInfo.setText(fullName + " • " + studentId + " • Lớp " + className);

        if (getActivity() instanceof BaseSecureActivity) {
            BaseSecureActivity secureActivity = (BaseSecureActivity) getActivity();
            if (!secureActivity.isDebuggableBuild()) {
                swFlagSecure.setVisibility(View.GONE);
                BaseSecureActivity.applyWindowFlagSecure(dialog.getWindow(), true);
            } else {
                boolean currentSecure = secureActivity.isFlagSecureEnabled();
                swFlagSecure.setChecked(currentSecure);
                BaseSecureActivity.applyWindowFlagSecure(dialog.getWindow(), currentSecure);
                swFlagSecure.setOnCheckedChangeListener((buttonView, isChecked) -> {
                    secureActivity.applyFlagSecure(isChecked);
                    BaseSecureActivity.applyWindowFlagSecure(dialog.getWindow(), isChecked);
                });
            }
        } else {
            swFlagSecure.setEnabled(false);
            BaseSecureActivity.applyWindowFlagSecure(dialog.getWindow(), true);
        }

        final long[] lastWindowEpoch = new long[]{-1L};
        identityQrTickRunnable = new Runnable() {
            @Override
            public void run() {
                if (!isAdded() || identityQrDialog == null || !identityQrDialog.isShowing()) {
                    return;
                }
                long nowSec = System.currentTimeMillis() / 1000L;
                long windowEpoch = nowSec / 30L;
                int remainingSec = (int) (30L - (nowSec % 30L));

                pbCountdown.setProgress(remainingSec);
                tvCountdown.setText("Đổi mã sau " + remainingSec + "s");

                if (windowEpoch != lastWindowEpoch[0]) {
                    lastWindowEpoch[0] = windowEpoch;
                    refreshIdentityQrBitmap(dialog, ivQr, studentId, className, windowEpoch);
                }
                identityQrHandler.postDelayed(this, 1000L);
            }
        };

        btnClose.setOnClickListener(v -> dialog.dismiss());
        dialog.setOnDismissListener(d -> {
            identityQrHandler.removeCallbacksAndMessages(null);
            identityQrTickRunnable = null;
            identityQrDialog = null;
            if (getActivity() instanceof BaseSecureActivity) {
                ((BaseSecureActivity) getActivity()).applyFlagSecure(true);
            }
        });

        identityQrDialog = dialog;
        dialog.show();
        identityQrHandler.post(identityQrTickRunnable);
    }

    private static class IdentityQrRenderResult {
        final Bitmap bitmap;
        final String errorMessage;

        IdentityQrRenderResult(Bitmap bitmap, String errorMessage) {
            this.bitmap = bitmap;
            this.errorMessage = errorMessage;
        }
    }

    private void refreshIdentityQrBitmap(Dialog dialog, ImageView targetView,
                                         String studentId, String className, long windowEpoch) {
        ApduThreadPool.getInstance().execute(() -> {
            String activeReaderId = ApduClient.getInstance().fetchActiveReaderStudentId();
            if (activeReaderId != null && !activeReaderId.trim().isEmpty()
                    && !activeReaderId.trim().equalsIgnoreCase(studentId)) {
                return new IdentityQrRenderResult(null,
                        "Thẻ đang gắn trên đầu đọc (" + activeReaderId + ") không khớp tài khoản " + studentId + ".");
            }

            ApduClient.getInstance().ensureCampusAppletSelected(pinSessionManager.getTransientVerifiedPin());
            long nowSec = System.currentTimeMillis() / 1000L;
            byte[] nonce = new byte[4];
            new SecureRandom().nextBytes(nonce);
            String nonceHex = ApduCommands.bytesToHexCompact(nonce);
            String unsignedPart = "SSID2|" + studentId + "|" + nowSec + "|" + nonceHex;
            byte[] payload = unsignedPart.getBytes(StandardCharsets.UTF_8);

            CardResponse sigResp = ApduClient.getInstance().sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_SIGN_CHALLENGE,
                    (byte) 0x00,
                    (byte) 0x00,
                    payload
            );
            if (sigResp.getSw() == ApduCommands.SW_SECURITY_STATUS_NOT_SATISFIED) {
                // Another screen selected the applet again, which cleared the verified PIN.
                ApduClient.getInstance().selectCampusAppletWithPin(pinSessionManager.getTransientVerifiedPin());
                sigResp = ApduClient.getInstance().sendApdu(
                        ApduCommands.CLA_SMART_STUDENT,
                        ApduCommands.INS_SIGN_CHALLENGE,
                        (byte) 0x00,
                        (byte) 0x00,
                        payload
                );
            }
            byte[] sigBytes = sigResp.getData();
            if (!sigResp.isSuccess() || sigBytes == null || sigBytes.length != 128) {
                return new IdentityQrRenderResult(null,
                        sigResp.failureMessage("Không tạo được mã QR định danh từ thẻ. Vui lòng thử lại."));
            }
            String sigB64Url = Base64.encodeToString(sigBytes,
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            String qrContent = unsignedPart + "|" + sigB64Url;
            Bitmap bmp = encodeIdentityQrBitmap(qrContent, 420);
            return bmp != null
                    ? new IdentityQrRenderResult(bmp, null)
                    : new IdentityQrRenderResult(null, "Không tạo được ảnh mã QR.");
        }, (result, mainBlockedMs, totalMs) -> {
            if (!isAdded() || !dialog.isShowing()) return;
            if (result != null && result.bitmap != null) {
                targetView.setVisibility(View.VISIBLE);
                targetView.setImageBitmap(result.bitmap);
            } else {
                targetView.setImageDrawable(null);
                String err = (result != null && result.errorMessage != null)
                        ? result.errorMessage
                        : "Không tạo được mã QR định danh.";
                Toast.makeText(requireContext(), err, Toast.LENGTH_LONG).show();
            }
        });
    }

    private Bitmap encodeIdentityQrBitmap(String content, int sizePx) {
        try {
            BitMatrix matrix = new QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx);
            int width = matrix.getWidth();
            int height = matrix.getHeight();
            int[] pixels = new int[width * height];
            int darkColor = Color.parseColor("#0F172A");
            for (int y = 0; y < height; y++) {
                int offset = y * width;
                for (int x = 0; x < width; x++) {
                    pixels[offset + x] = matrix.get(x, y) ? darkColor : Color.WHITE;
                }
            }
            Bitmap bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888);
            bmp.setPixels(pixels, 0, width, 0, 0, width, height);
            return bmp;
        } catch (Exception e) {
            return null;
        }
    }

    private EditText createDialogInput(String hint, String initialValue, boolean editable) {
        EditText et = new EditText(requireContext());
        et.setHint(hint);
        et.setText(initialValue);
        et.setTextSize(14f);
        if (!editable) {
            et.setEnabled(false);
            et.setFocusable(false);
            et.setTextColor(0xFF64748B);
        }
        return et;
    }

    private String extractInitials(String fullName) {
        if (fullName == null || fullName.trim().isEmpty()) return "VH";
        String[] parts = fullName.trim().split("\\s+");
        if (parts.length >= 2) {
            String first = parts[0];
            String last = parts[parts.length - 1];
            return ("" + first.charAt(0) + last.charAt(0)).toUpperCase(Locale.ROOT);
        }
        return fullName.substring(0, Math.min(2, fullName.length())).toUpperCase(Locale.ROOT);
    }

    private static class CardReloadPayload {
        final LocalCacheManager.ProfileLoadResult profileResult;
        final byte[] avatarBytes;

        CardReloadPayload(LocalCacheManager.ProfileLoadResult profileResult, byte[] avatarBytes) {
            this.profileResult = profileResult;
            this.avatarBytes = avatarBytes;
        }
    }
}
