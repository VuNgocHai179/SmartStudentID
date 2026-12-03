package com.example.smartstudentid.ui.student;

import android.app.AlertDialog;
import android.app.Dialog;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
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
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.PickVisualMediaRequest;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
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
import com.example.smartstudentid.security.EncryptedCacheManager;
import com.example.smartstudentid.security.PinSessionManager;
import com.example.smartstudentid.security.RsaCardVerifier;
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
        View btnOpenRsaCryptoDialog = view.findViewById(R.id.btnOpenRsaCryptoDialog);
        if (btnOpenRsaCryptoDialog != null) {
            btnOpenRsaCryptoDialog.setOnClickListener(v -> showRsaEncryptDecryptDialog());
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
            Toast.makeText(requireContext(), "Không mở được camera: " + e.getMessage(),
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
                return new AvatarUpdateResult(null, 0);
            }
            // Re-assert SmartCampusApplet selection & PIN state before writing to EEPROM (INS 0x22).
            ApduClient.getInstance().selectCampusApplet();
            String verifiedPin = pinSessionManager.getTransientVerifiedPin();
            if (verifiedPin != null && !verifiedPin.isEmpty()) {
                ApduClient.getInstance().sendApdu(ApduCommands.CLA_SMART_STUDENT,
                        ApduCommands.INS_VERIFY_PIN, (byte) 0x00, (byte) 0x00,
                        verifiedPin.getBytes(StandardCharsets.UTF_8));
            }
            int packets = ApduClient.getInstance().uploadAvatarInChunks(webpBytes);
            return new AvatarUpdateResult(webpBytes, packets);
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
                tvProfileSyncStatus.setText("❌ Cập nhật ảnh thất bại.");
                Toast.makeText(requireContext(), "Cập nhật ảnh thất bại!",
                        Toast.LENGTH_SHORT).show();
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

        AvatarUpdateResult(byte[] webpBytes, int packets) {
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
            String sessionPin = pinSessionManager.getTransientVerifiedPin();
            String verifiedPin = (sessionPin != null && !sessionPin.isEmpty()) ? sessionPin : "123456";
            LocalCacheManager.ProfileLoadResult res = localCacheManager.fetchStudentProfileFromCard(verifiedPin);
            byte[] downloadedAvatar = ApduClient.getInstance().downloadAvatarInChunks(
                    OptimizationConfig.isOptimizedModeEnabled()
            );
            if (downloadedAvatar == null || downloadedAvatar.length == 0) {
                Bitmap generated = ImageOptimizer.generateSampleStudentAvatar(
                        extractInitials(res.getRecord().getFullName()), 150);
                downloadedAvatar = ImageOptimizer.compressToOptimizedWebP(generated);
                ApduClient.getInstance().uploadAvatarInChunks(downloadedAvatar);
                generated.recycle();
            }
            encryptedCacheManager.saveAvatarBytes(downloadedAvatar);
            return new CardReloadPayload(res, downloadedAvatar);
        }, (payload, mainBlockedMs, totalMs) -> {
            if (!isAdded()) return;
            bindRecordToUi(payload.profileResult.getRecord());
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
        LinearLayout container = new LinearLayout(requireContext());
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        container.setPadding(pad, pad / 2, pad, 0);

        EditText etOldPin = createDialogInput("Mã PIN hiện tại (6 số)", "", true);
        etOldPin.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);

        EditText etNewPin = createDialogInput("Mã PIN mới (6 số)", "", true);
        etNewPin.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);

        container.addView(etOldPin);
        container.addView(etNewPin);

        AlertDialog dialog = new AlertDialog.Builder(requireContext())
                .setTitle("Đổi mã PIN thẻ sinh viên")
                .setView(container)
                .setPositiveButton("Đổi PIN", null)
                .setNegativeButton("Hủy", null)
                .create();
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String oldPin = etOldPin.getText().toString().trim();
            String newPin = etNewPin.getText().toString().trim();
            if (!oldPin.matches("\\d{4,8}") || !newPin.matches("\\d{4,8}")) {
                Toast.makeText(requireContext(), "Mã PIN phải gồm 4 đến 8 chữ số!", Toast.LENGTH_SHORT).show();
                return;
            }
            if ("123456".equals(newPin) || newPin.equals(oldPin)) {
                etNewPin.setError("PIN mới phải khác 123456 và PIN hiện tại!");
                return;
            }
            dialog.dismiss();
            executeChangePinOnCard(oldPin, newPin);
        }));
        dialog.show();
    }

    private void executeChangePinOnCard(String oldPin, String newPin) {
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient.getInstance().ensureCampusAppletSelected(oldPin);
            byte[] oldBytes = oldPin.getBytes(StandardCharsets.UTF_8);
            byte[] newBytes = newPin.getBytes(StandardCharsets.UTF_8);
            byte[] payload = new byte[2 + oldBytes.length + newBytes.length];
            payload[0] = (byte) oldBytes.length;
            System.arraycopy(oldBytes, 0, payload, 1, oldBytes.length);
            payload[1 + oldBytes.length] = (byte) newBytes.length;
            System.arraycopy(newBytes, 0, payload, 2 + oldBytes.length, newBytes.length);

            CardResponse chgResp = ApduClient.getInstance().sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_CHANGE_PIN,
                    (byte) 0x00,
                    (byte) 0x00,
                    payload
            );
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
                tvProfileSyncStatus.setText("❌ Thẻ đã bị khóa PIN (SW=6983)!");
                Toast.makeText(requireContext(),
                        "Thẻ đã bị khóa do nhập sai PIN 3 lần. Vui lòng mở bằng PUK ở mục Quản trị.",
                        Toast.LENGTH_LONG).show();
            } else {
                int rem = resp.getRemainingPinTries();
                String msg = rem >= 0
                        ? ("Mã PIN hiện tại không đúng! Còn " + rem + " lần thử.")
                        : ("Đổi mã PIN thất bại (SW=" + resp.getSwHex() + ").");
                tvProfileSyncStatus.setText("❌ " + msg);
                Toast.makeText(requireContext(), msg, Toast.LENGTH_SHORT).show();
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

        StudentCardRecord profile = encryptedCacheManager.getStudentProfile();
        String studentId = (profile != null && profile.getStudentId() != null) ? profile.getStudentId() : "CT070318";
        String fullName = (profile != null && profile.getFullName() != null) ? profile.getFullName() : "Vũ Ngọc Hải";
        String className = (profile != null && profile.getClassName() != null) ? profile.getClassName() : "CT7C";
        tvInfo.setText(fullName + " • " + studentId + " • Lớp " + className);

        if (getActivity() instanceof BaseSecureActivity) {
            BaseSecureActivity secureActivity = (BaseSecureActivity) getActivity();
            swFlagSecure.setChecked(secureActivity.isFlagSecureEnabled());
            swFlagSecure.setOnCheckedChangeListener((buttonView, isChecked) ->
                    secureActivity.applyFlagSecure(isChecked));
        } else {
            swFlagSecure.setEnabled(false);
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
                        "Không ký được mã QR định danh bằng chip thẻ (SW=" + sigResp.getSwHex() + ").");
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

    /**
     * Interactive Flow 3 demo & diagnostic dialog:
     * Side A encrypts plaintext with RSA-1024 Public Key (K_pub from ID DB / card),
     * Side B sends the 128-byte ciphertext to SmartCampusApplet INS 0x15 for K_priv decryption.
     */
    private void showRsaEncryptDecryptDialog() {
        if (!isAdded()) return;
        float density = getResources().getDisplayMetrics().density;
        int pad = Math.round(18 * density);

        ScrollView scroll = new ScrollView(requireContext());
        LinearLayout container = new LinearLayout(requireContext());
        container.setOrientation(LinearLayout.VERTICAL);
        container.setPadding(pad, pad / 2, pad, pad / 2);

        StudentCardRecord rec = encryptedCacheManager.getStudentProfile();
        String studentId = (rec != null && rec.getStudentId() != null && !rec.getStudentId().isEmpty())
                ? rec.getStudentId() : ApduClient.getInstance().getActiveCardId();

        TextView tvHeader = new TextView(requireContext());
        tvHeader.setText("Thẻ đích: " + studentId + " • RSA/ECB/PKCS1Padding (1024-bit)");
        tvHeader.setTextSize(12.5f);
        tvHeader.setTextColor(0xFF475569);
        tvHeader.setPadding(0, 0, 0, Math.round(8 * density));

        TextView tvPlainLabel = new TextView(requireContext());
        tvPlainLabel.setText("Dữ liệu rõ (Bên A, tối đa 117 byte UTF-8):");
        tvPlainLabel.setTextSize(12f);
        tvPlainLabel.setTypeface(null, Typeface.BOLD);
        tvPlainLabel.setTextColor(0xFF0F172A);

        EditText etPlaintext = new EditText(requireContext());
        etPlaintext.setText("tek4.vn");
        etPlaintext.setHint("Nhập thông điệp cần mã hóa");
        etPlaintext.setTextSize(14f);

        MaterialButton btnEncrypt = new MaterialButton(requireContext());
        btnEncrypt.setText("1. Bên A: Mã hóa bằng K_pub");
        btnEncrypt.setAllCaps(false);

        TextView tvCipherLabel = new TextView(requireContext());
        tvCipherLabel.setText("Dữ liệu mã RSA-1024 (128 byte Hex - có thể sửa thử để kiểm chứng):");
        tvCipherLabel.setTextSize(12f);
        tvCipherLabel.setTypeface(null, Typeface.BOLD);
        tvCipherLabel.setTextColor(0xFF0F172A);
        tvCipherLabel.setPadding(0, Math.round(10 * density), 0, 0);

        EditText etCipherHex = new EditText(requireContext());
        etCipherHex.setHint("Bản mã Hex 256 ký tự sẽ hiển thị tại đây...");
        etCipherHex.setTextSize(11.5f);
        etCipherHex.setTypeface(Typeface.MONOSPACE);
        etCipherHex.setMinLines(3);
        etCipherHex.setMaxLines(5);

        MaterialButton btnDecrypt = new MaterialButton(requireContext());
        btnDecrypt.setText("2. Bên B: Thẻ giải mã bằng K_priv (INS 0x15)");
        btnDecrypt.setAllCaps(false);

        TextView tvPinLabel = new TextView(requireContext());
        tvPinLabel.setText("PIN thẻ (chỉ cần nhập nếu phiên chưa giữ PIN):");
        tvPinLabel.setTextSize(11.5f);
        tvPinLabel.setTextColor(0xFF64748B);
        tvPinLabel.setPadding(0, Math.round(6 * density), 0, 0);

        EditText etPinOptional = new EditText(requireContext());
        etPinOptional.setHint("Để trống nếu vừa mở khóa bằng PIN");
        etPinOptional.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        etPinOptional.setTextSize(13f);

        TextView tvResult = new TextView(requireContext());
        tvResult.setText("Nhấn bước 1 để mã hóa bằng khóa công khai, sau đó bước 2 để chip giải mã.");
        tvResult.setTextSize(12.5f);
        tvResult.setTextColor(0xFF0F172A);
        tvResult.setBackgroundColor(0xFFF1F5F9);
        int resPad = Math.round(10 * density);
        tvResult.setPadding(resPad, resPad, resPad, resPad);

        container.addView(tvHeader);
        container.addView(tvPlainLabel);
        container.addView(etPlaintext);
        container.addView(btnEncrypt);
        container.addView(tvCipherLabel);
        container.addView(etCipherHex);
        container.addView(tvPinLabel);
        container.addView(etPinOptional);
        container.addView(btnDecrypt);
        container.addView(tvResult);
        scroll.addView(container);

        AlertDialog dlg = new AlertDialog.Builder(requireContext())
                .setTitle("Mã hóa & Giải mã bất đối xứng RSA-1024")
                .setView(scroll)
                .setNegativeButton("Đóng", null)
                .create();

        btnEncrypt.setOnClickListener(v -> {
            String plain = etPlaintext.getText().toString();
            byte[] plainBytes = plain.getBytes(StandardCharsets.UTF_8);
            if (plainBytes.length == 0 || plainBytes.length > 117) {
                etPlaintext.setError("Độ dài UTF-8 phải từ 1 đến 117 byte!");
                return;
            }
            btnEncrypt.setEnabled(false);
            tvResult.setText("Đang lấy khóa công khai K_pub của " + studentId + " và mã hóa...");
            ApduThreadPool.getInstance().execute(() -> {
                ApduClient client = ApduClient.getInstance();
                ApduClient.HttpJsonResult res = client.encryptPlaintextWithServerPublicKey(studentId, plain);
                if (res.isOk()) {
                    try {
                        com.google.gson.JsonObject obj = com.google.gson.JsonParser.parseString(res.body).getAsJsonObject();
                        String cipherHex = obj.has("ciphertextHex") ? obj.get("ciphertextHex").getAsString() : "";
                        String keySrc = obj.has("keySource") ? obj.get("keySource").getAsString() : "ID_DATABASE";
                        return new String[]{"OK", cipherHex, "Nguồn khóa: " + keySrc + " (" + plainBytes.length + "B)"};
                    } catch (Exception e) {
                        return new String[]{"ERR", "", "Lỗi đọc phản hồi mã hóa"};
                    }
                }
                if (!res.isNetworkError()) {
                    return new String[]{"ERR", "", res.extractMessage("Mã hóa trên máy chủ thất bại")};
                }
                client.selectCampusApplet();
                CardResponse modR = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_MODULUS, (byte) 0x00, null);
                CardResponse expR = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_EXPONENT, (byte) 0x00, null);
                byte[] encrypted = (modR.isSuccess() && expR.isSuccess())
                        ? new RsaCardVerifier().encryptWithPublicKey(modR.getData(), expR.getData(), plainBytes)
                        : null;
                if (encrypted != null && encrypted.length == 128) {
                    return new String[]{"OK", ApduCommands.bytesToHexCompact(encrypted), "Nguồn khóa: Offline Card K_pub (" + plainBytes.length + "B)"};
                }
                return new String[]{"ERR", "", "Không mã hóa được bằng K_pub (chip offline hoặc lỗi khóa)"};
            }, (out, m, t) -> {
                if (!isAdded() || !dlg.isShowing()) return;
                btnEncrypt.setEnabled(true);
                if ("OK".equals(out[0])) {
                    etCipherHex.setText(out[1]);
                    tvResult.setTextColor(0xFF065F46);
                    tvResult.setText("✓ Mã hóa thành công (" + out[2] + ").\nBây giờ nhấn Bước 2 để giải mã bằng K_priv trên thẻ.");
                } else {
                    tvResult.setTextColor(0xFF991B1B);
                    tvResult.setText("❌ " + out[2]);
                }
            });
        });

        btnDecrypt.setOnClickListener(v -> {
            String hex = etCipherHex.getText().toString().replaceAll("[^0-9A-Fa-f]", "");
            if (hex.length() != 256) {
                etCipherHex.setError("Bản mã RSA-1024 phải dài đúng 256 ký tự Hex (128 byte)!");
                return;
            }
            byte[] cipherBytes = ApduCommands.hexToBytes(hex);
            String manualPin = etPinOptional.getText().toString().trim();
            String sessionPin = manualPin.isEmpty() ? pinSessionManager.getTransientVerifiedPin() : manualPin;
            if (sessionPin == null || sessionPin.isEmpty()) {
                etPinOptional.setError("Vui lòng nhập PIN thẻ để mở khóa K_priv!");
                return;
            }
            String expectedPlain = etPlaintext.getText().toString();
            btnDecrypt.setEnabled(false);
            tvResult.setText("Đang gửi 128 byte bản mã xuống chip (APDU INS 0x15)...");
            ApduThreadPool.getInstance().execute(() -> {
                ApduClient client = ApduClient.getInstance();
                client.selectCampusApplet();
                CardResponse pinResp = client.sendApdu(
                        ApduCommands.CLA_SMART_STUDENT,
                        ApduCommands.INS_VERIFY_PIN,
                        (byte) 0x00,
                        (byte) 0x00,
                        sessionPin.getBytes(StandardCharsets.UTF_8)
                );
                if (!pinResp.isSuccess()) {
                    return new Object[]{false, pinResp};
                }
                CardResponse decResp = client.decryptWithCardRsaPrivateKey(cipherBytes);
                return new Object[]{true, decResp};
            }, (arr, m, t) -> {
                if (!isAdded() || !dlg.isShowing()) return;
                btnDecrypt.setEnabled(true);
                boolean pinStageOk = Boolean.TRUE.equals(arr[0]);
                CardResponse resp = (CardResponse) arr[1];
                if (!pinStageOk) {
                    if (resp != null && resp.isCardLocked()) {
                        pinSessionManager.clearSession();
                        tvResult.setTextColor(0xFF991B1B);
                        tvResult.setText("❌ Thẻ đã bị khóa do nhập sai PIN 3 lần (SW=6983). Phiên đăng nhập đã bị xóa.");
                    } else {
                        int rem = resp != null ? resp.getRemainingPinTries() : -1;
                        String pinErr = rem >= 0
                                ? ("❌ Mã PIN không chính xác! Còn " + rem + " lần thử.")
                                : ("❌ Xác thực PIN thất bại (SW=" + (resp != null ? resp.getSwHex() : "NONE") + ").");
                        tvResult.setTextColor(0xFF991B1B);
                        tvResult.setText(pinErr);
                    }
                    return;
                }
                if (resp != null && resp.isSuccess()) {
                    String recovered = new String(resp.getData(), StandardCharsets.UTF_8);
                    boolean exactMatch = recovered.equals(expectedPlain);
                    tvResult.setTextColor(exactMatch ? 0xFF065F46 : 0xFF1D4ED8);
                    tvResult.setText((exactMatch
                            ? "✓ Giải mã bằng K_priv trên thẻ thành công — Khớp 100% dữ liệu rõ!\n"
                            : "✓ Giải mã bằng K_priv trên thẻ thành công (SW=9000):\n")
                            + "Dữ liệu rõ khôi phục: \"" + recovered + "\"");
                } else {
                    String sw = resp != null ? resp.getSwHex() : "NONE";
                    tvResult.setTextColor(0xFF991B1B);
                    tvResult.setText("❌ Thẻ từ chối giải mã (SW=" + sw + "). Bản mã bị sai lệch hoặc dữ liệu không hợp lệ.");
                }
            });
        });

        dlg.show();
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
