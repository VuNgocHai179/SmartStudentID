package com.example.smartstudentid.ui.auth;

import android.content.Context;
import com.example.smartstudentid.ui.CardSnapshot;
import android.app.Dialog;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.core.content.ContextCompat;

import com.example.smartstudentid.R;
import com.example.smartstudentid.apdu.ApduClient;
import com.example.smartstudentid.apdu.ApduCommands;
import com.example.smartstudentid.apdu.CardResponse;
import com.example.smartstudentid.model.StudentCardRecord;
import com.example.smartstudentid.optimization.ApduThreadPool;
import com.example.smartstudentid.optimization.LocalCacheManager;
import com.example.smartstudentid.security.BaseSecureActivity;
import com.example.smartstudentid.security.CardPin;
import com.example.smartstudentid.security.EncryptedCacheManager;
import com.example.smartstudentid.security.PinSessionManager;
import com.example.smartstudentid.security.RsaCardVerifier;
import com.example.smartstudentid.ui.student.StudentMainActivity;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * NFC Smart Student Card Login Screen:
 * - State 1 (Card Session Bound): Displays Student Name • ID + Department, "Mở khóa ứng dụng" button,
 *   and "Đăng xuất thẻ" button.
 * - State 2 (No Card Bound / Logged Out): Displays the Contactless NFC Reader waiting zone
 *   ("Đưa thẻ NFC lại gần thiết bị") without any manual login button. Tapping the NFC zone
 *   simulates bringing the NFC card to the back of the phone and immediately pops up the PIN pad.
 */
public class LoginPinActivity extends BaseSecureActivity {

    private View layoutNfcScanZone;
    private View layoutSavedCardZone;
    private TextView tvNfcPromptTitle;
    private TextView tvNfcPromptSubtitle;
    private TextView tvSessionSubtitle;
    private TextView tvCardHolderName;
    private TextView tvRsaChallengeStatus;
    private TextView tvLoginFeedback;
    private Button btnPrimaryLogin;
    private Button btnLogoutSavedCard;

    private PinSessionManager pinSessionManager;
    private LocalCacheManager localCacheManager;
    private EncryptedCacheManager encryptedCacheManager;
    private RsaCardVerifier rsaCardVerifier;
    private boolean rsaChallengePassed = false;

    private Dialog activePinDialog;
    private final char[] currentPinInput = new char[CardPin.LENGTH];
    private int currentPinLength = 0;
    private boolean isSubmittingPin = false;
    private final android.os.Handler nfcPollHandler = new android.os.Handler(android.os.Looper.getMainLooper());
    private boolean isPollingActive = false;
    private boolean openingMainScreen = false;
    private boolean isForceChangePinDialogVisible = false;

    private final Runnable loginCardWaitRunnable = new Runnable() {
        @Override
        public void run() {
            if (!isPollingActive) return;
            com.example.smartstudentid.optimization.ApduThreadPool.getInstance().executeAsyncOnPool(() -> {
                ApduClient.getInstance().refreshPhoneCardWait("Đăng nhập");
                return null;
            }, null);
            nfcPollHandler.postDelayed(this, 60_000L);
        }
    };

    private final Runnable nfcBridgePollRunnable = new Runnable() {
        @Override
        public void run() {
            if (!isPollingActive) return;
            if (isForceChangePinDialogVisible) {
                nfcPollHandler.postDelayed(this, 750L);
                return;
            }
            ApduThreadPool.getInstance().execute(
                    () -> ApduClient.getInstance().pollBridgeCardTapEvent(),
                    (newCardTapped, mainBlockedMs, totalMs) -> {
                        if (!isPollingActive) return;
                        if (isForceChangePinDialogVisible) {
                            nfcPollHandler.postDelayed(this, 750L);
                            return;
                        }
                        if (Boolean.TRUE.equals(newCardTapped)) {
                            if (activePinDialog != null && activePinDialog.isShowing()) {
                                activePinDialog.dismiss();
                            }
                            pinSessionManager.clearSession();
                            rsaChallengePassed = false;
                            refreshSessionUiState();
                            if (ApduClient.getInstance().getReaderProblem() == null) {
                                hideMainFeedback();
                                showPinEntryPopup();
                            }
                        }
                        showReaderState();
                        nfcPollHandler.postDelayed(this, 750L);
                    }
            );
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_login_pin);
        applySafeAreaPadding(findViewById(R.id.loginRoot), true, true);
        findViewById(R.id.loginRoot).setVerticalScrollBarEnabled(false);

        pinSessionManager = new PinSessionManager(this);
        localCacheManager = new LocalCacheManager(this);
        encryptedCacheManager = EncryptedCacheManager.getInstance(this);
        rsaCardVerifier = new RsaCardVerifier();

        bindViews();
        refreshSessionUiState();
    }

    @Override
    protected void onResume() {
        super.onResume();
        rsaChallengePassed = false;
        refreshSessionUiState();
        isPollingActive = true;
        nfcPollHandler.removeCallbacks(nfcBridgePollRunnable);
        nfcPollHandler.postDelayed(nfcBridgePollRunnable, 500L);
        // The phone side of the virtual card wallet lights up while this screen waits for a card
        nfcPollHandler.removeCallbacks(loginCardWaitRunnable);
        nfcPollHandler.post(loginCardWaitRunnable);
    }

    @Override
    protected void onPause() {
        super.onPause();
        isPollingActive = false;
        nfcPollHandler.removeCallbacks(nfcBridgePollRunnable);
        nfcPollHandler.removeCallbacks(loginCardWaitRunnable);
        com.example.smartstudentid.optimization.ApduThreadPool.getInstance().executeAsyncOnPool(() -> {
            ApduClient.getInstance().finishPhoneCardWait(false);
            return null;
        }, null);
    }

    private void bindViews() {
        layoutNfcScanZone = findViewById(R.id.layoutNfcScanZone);
        layoutSavedCardZone = findViewById(R.id.layoutSavedCardZone);
        tvNfcPromptTitle = findViewById(R.id.tvNfcPromptTitle);
        tvNfcPromptSubtitle = findViewById(R.id.tvNfcPromptSubtitle);
        tvSessionSubtitle = findViewById(R.id.tvSessionSubtitle);
        tvCardHolderName = findViewById(R.id.tvCardHolderName);
        tvRsaChallengeStatus = findViewById(R.id.tvRsaChallengeStatus);
        tvLoginFeedback = findViewById(R.id.tvLoginFeedback);
        btnPrimaryLogin = findViewById(R.id.btnPrimaryLogin);
        btnLogoutSavedCard = findViewById(R.id.btnLogoutSavedCard);

        btnPrimaryLogin.setOnClickListener(v -> showPinEntryPopup());
        // A card already on the reader when the app opens gives no tap event.
        layoutNfcScanZone.setOnClickListener(v -> {
            if (!ApduClient.getInstance().getReaderStudentInfo().isEmpty()) {
                hideMainFeedback();
                showPinEntryPopup();
            }
        });

        btnLogoutSavedCard.setOnClickListener(v -> {
            pinSessionManager.clearSession();
            rsaChallengePassed = false;
            refreshSessionUiState();
            hideMainFeedback();
        });
    }

    private StudentCardRecord getActiveInsertedCardRecord() {
        String rawInfo = ApduClient.getInstance().getReaderStudentInfo();
        return StudentCardRecord.fromPipeDelimitedString(rawInfo);
    }

    private String resolveDepartmentForStudent(String studentId) {
        StudentCardRecord cached = encryptedCacheManager.getStudentProfile();
        if (cached != null && studentId.equalsIgnoreCase(cached.getStudentId())
                && cached.getDepartment() != null && !cached.getDepartment().isEmpty()) {
            return cached.getDepartment();
        }
        return getActiveInsertedCardRecord().getDepartment();
    }

    private void refreshSessionUiState() {
        tvSessionSubtitle.setText("Cổng định danh & tiện ích học vụ điện tử");
        if (pinSessionManager.hasActiveSession()) {
            layoutNfcScanZone.setVisibility(View.GONE);
            layoutSavedCardZone.setVisibility(View.VISIBLE);

            String name = pinSessionManager.getActiveStudentName();
            String id = pinSessionManager.getActiveStudentId();
            tvCardHolderName.setText(name + " • " + id);
            tvRsaChallengeStatus.setText(resolveDepartmentForStudent(id));
            btnPrimaryLogin.setText("Mở khóa ứng dụng");
        } else if (rsaChallengePassed) {
            layoutNfcScanZone.setVisibility(View.GONE);
            layoutSavedCardZone.setVisibility(View.VISIBLE);

            StudentCardRecord activeCard = getActiveInsertedCardRecord();
            tvCardHolderName.setText(activeCard.getFullName() + " • " + activeCard.getStudentId());
            tvRsaChallengeStatus.setText(activeCard.getDepartment());
            btnPrimaryLogin.setText("Mở khóa ứng dụng");
        } else {
            layoutSavedCardZone.setVisibility(View.GONE);
            layoutNfcScanZone.setVisibility(View.VISIBLE);
            tvNfcPromptTitle.setText("Đưa thẻ sinh viên lại gần NFC thiết bị");
            showReaderState();
        }
    }

    /** Under the "bring your card" prompt, tells what is on the reader. */
    private void showReaderState() {
        ApduClient client = ApduClient.getInstance();
        String problem = client.getReaderProblem();
        if (problem == null) {
            problem = client.getReaderStudentInfo().isEmpty()
                    ? "Áp mặt thẻ sinh viên vào lưng điện thoại để tự động nhận diện"
                    : "Thẻ đã ở trên đầu đọc. Chạm vào đây để nhập mã PIN.";
        }
        tvNfcPromptSubtitle.setText(problem);
    }

    private void clearCurrentPinInput() {
        java.util.Arrays.fill(currentPinInput, '\0');
        currentPinLength = 0;
    }

    /**
     * Displays the clean modal PIN keypad popup dialog showing the target student's name.
     */
    private void showPinEntryPopup() {
        if (activePinDialog != null && activePinDialog.isShowing()) {
            return;
        }

        clearCurrentPinInput();
        isSubmittingPin = false;
        View popupView = LayoutInflater.from(this).inflate(R.layout.dialog_pin_pad, null, false);

        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(popupView);
        dialog.setCancelable(true);

        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = (int) (getResources().getDisplayMetrics().widthPixels * 0.90f);
            dialog.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }

        TextView tvSubtitle = popupView.findViewById(R.id.tvPinPopupSubtitle);
        TextView tvError = popupView.findViewById(R.id.tvPinPopupError);
        LinearLayout dotsContainer = popupView.findViewById(R.id.pinDotsContainer);
        View btnClose = popupView.findViewById(R.id.btnClosePinPopup);

        String targetHolder;
        if (pinSessionManager.hasActiveSession()) {
            targetHolder = pinSessionManager.getActiveStudentName()
                    + " • " + pinSessionManager.getActiveStudentId();
        } else {
            StudentCardRecord activeCard = getActiveInsertedCardRecord();
            targetHolder = activeCard.getFullName() + " • " + activeCard.getStudentId();
        }
        tvSubtitle.setText(targetHolder);

        renderPinDots(dotsContainer, 0);

        int[] digitIds = {
                R.id.btnPin0, R.id.btnPin1, R.id.btnPin2, R.id.btnPin3, R.id.btnPin4,
                R.id.btnPin5, R.id.btnPin6, R.id.btnPin7, R.id.btnPin8, R.id.btnPin9
        };
        for (int i = 0; i < digitIds.length; i++) {
            final char digitChar = (char) ('0' + i);
            View keyBtn = popupView.findViewById(digitIds[i]);
            keyBtn.setOnClickListener(v -> {
                if (isSubmittingPin || currentPinLength >= CardPin.LENGTH) {
                    return;
                }
                currentPinInput[currentPinLength++] = digitChar;
                tvError.setText("");
                renderPinDots(dotsContainer, currentPinLength);

                if (currentPinLength == CardPin.LENGTH) {
                    submitTypedPin(dialog, dotsContainer, tvError);
                }
            });
        }

        View btnBackspace = popupView.findViewById(R.id.btnPinBackspace);
        btnBackspace.setOnClickListener(v -> {
            if (isSubmittingPin) {
                return;
            }
            if (currentPinLength > 0) {
                currentPinInput[--currentPinLength] = '\0';
                renderPinDots(dotsContainer, currentPinLength);
            }
        });

        btnClose.setOnClickListener(v -> dialog.dismiss());
        dialog.setOnDismissListener(d -> {
            isSubmittingPin = false;
            clearCurrentPinInput();
        });

        String holderId = pinSessionManager.hasActiveSession()
                ? pinSessionManager.getActiveStudentId() : getActiveInsertedCardRecord().getStudentId();
        TextView tvForgot = popupView.findViewById(R.id.tvPinForgot);
        if (holderId != null && !holderId.trim().isEmpty()) {
            tvForgot.setVisibility(View.VISIBLE);
            tvForgot.setOnClickListener(v -> {
                if (isSubmittingPin) return;
                dialog.dismiss();
                showForgotPin(holderId.trim());
            });
        }

        activePinDialog = dialog;
        applyDialogFlagSecure(dialog);
        dialog.show();
    }

    /** The card and a code sent to the student's email set a new PIN; the old local session goes with the old PIN. */
    private void showForgotPin(String studentId) {
        ForgotPinFlow.show(this, studentId, false, (newPin, message) -> {
            if (isFinishing() || isDestroyed()) return;
            pinSessionManager.clearSession();
            rsaChallengePassed = false;
            refreshSessionUiState();
            showMainFeedback(message + " Chạm vào thẻ để đăng nhập bằng mã PIN mới.");
        });
    }

    private void renderPinDots(LinearLayout container, int enteredLength) {
        if (container == null) return;
        int dotSize = Math.round(11 * getResources().getDisplayMetrics().density);
        int dotMargin = Math.round(7 * getResources().getDisplayMetrics().density);

        container.removeAllViews();
        for (int i = 0; i < CardPin.LENGTH; i++) {
            View dot = new View(this);
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(dotSize, dotSize);
            params.setMargins(dotMargin, 0, dotMargin, 0);
            dot.setLayoutParams(params);
            dot.setBackgroundResource(i < enteredLength
                    ? R.drawable.bg_pin_dot_filled
                    : R.drawable.bg_pin_dot_empty);
            container.addView(dot);
        }
    }

    /** Clears the typed digits first, so a second tap cannot send the same PIN again and cost another try. */
    private void submitTypedPin(Dialog dialog, LinearLayout dotsContainer, TextView tvError) {
        if (isSubmittingPin) {
            return;
        }
        isSubmittingPin = true;
        String pin = new String(currentPinInput, 0, currentPinLength);
        clearCurrentPinInput();
        submitPinFromPopup(pin, dialog, dotsContainer, tvError);
    }

    private void submitPinFromPopup(String pin, Dialog dialog, LinearLayout dotsContainer, TextView tvError) {
        // Mode B: PIN Session Unlock verified against Encrypted Cache AND Card Chip / Server Lifecycle
        if (pinSessionManager.hasActiveSession()) {
            long startNs = System.nanoTime();
            boolean unlocked = pinSessionManager.verifyLocalSessionPin(pin);
            long unlockMs = Math.max(1, (System.nanoTime() - startNs) / 1_000_000);

            if (unlocked) {
                tvError.setText("Đang xác thực thẻ...");
                final boolean needChallenge = !rsaChallengePassed;
                ApduThreadPool.getInstance().execute(() -> {
                    ApduClient client = ApduClient.getInstance();
                    StudentCardRecord cachedRec = encryptedCacheManager.getStudentProfile();
                    String sid = (cachedRec != null && cachedRec.getStudentId() != null)
                            ? cachedRec.getStudentId()
                            : pinSessionManager.getActiveStudentId();
                    boolean challengeOk = !needChallenge;
                    if (needChallenge) {
                        RsaCardVerifier.VerificationResult vr = rsaCardVerifier.performChallengeResponse(sid);
                        challengeOk = vr.isVerified();
                        if (!vr.isServerVerified()) {
                            return LoginAttemptOutcome.cardNotReached(vr.getMessage());
                        }
                        if (!challengeOk) {
                            return new LoginAttemptOutcome(false, null, null, false, null, vr.getMessage(), false);
                        }
                    }
                    CardResponse pinResp = client.selectCampusApplet();
                    if (pinResp.isSuccess()) {
                        pinResp = client.sendApdu(
                                ApduCommands.CLA_SMART_STUDENT,
                                ApduCommands.INS_VERIFY_PIN,
                                (byte) 0x00,
                                (byte) 0x00,
                                pin.getBytes(StandardCharsets.UTF_8)
                        );
                    }
                    if (pinResp.connectionError() != null) {
                        return LoginAttemptOutcome.cardNotReached(pinResp.connectionError());
                    }
                    if (!pinResp.isSuccess()) {
                        return new LoginAttemptOutcome(false, pinResp, null, false, null, null, challengeOk);
                    }
                    boolean mustChange = cachedRec != null && cachedRec.isMustChangePin();
                    String blockedStatus = null;
                    if (sid != null && !sid.isEmpty()) {
                        ApduClient.HttpJsonResult pinSt = client.fetchCardPinStatus(sid);
                        if (pinSt.isOk()) {
                            try {
                                com.google.gson.JsonObject obj = com.google.gson.JsonParser.parseString(pinSt.body).getAsJsonObject();
                                if (obj.has("mustChangePin") && !obj.get("mustChangePin").isJsonNull()) {
                                    mustChange = obj.get("mustChangePin").getAsBoolean();
                                }
                                if (obj.has("cardStatus") && !obj.get("cardStatus").isJsonNull()) {
                                    String st = obj.get("cardStatus").getAsString();
                                    if ("REVOKED".equalsIgnoreCase(st) || "EXPIRED".equalsIgnoreCase(st)
                                            || "PIN_LOCKED".equalsIgnoreCase(st)) {
                                        blockedStatus = st;
                                    }
                                }
                            } catch (Exception ignored) {
                            }
                        }
                    }
                    LocalCacheManager.ProfileLoadResult wrap = cachedRec != null
                            ? new LocalCacheManager.ProfileLoadResult(cachedRec, true, 0, unlockMs)
                            : localCacheManager.fetchStudentProfileFromCard(pin);
                    return new LoginAttemptOutcome(blockedStatus == null, pinResp, wrap, mustChange, blockedStatus, null, challengeOk);
                }, (outcome, mainBlockedMs, totalMs) -> {
                    isSubmittingPin = false;
                    if (isFinishing() || isDestroyed()) return;
                    rsaChallengePassed = outcome.challengeVerified;
                    if (outcome.cardNotReachedError != null) {
                        renderPinDots(dotsContainer, 0);
                        tvError.setText(outcome.cardNotReachedError);
                        return;
                    }
                    if (outcome.authError != null) {
                        pinSessionManager.clearSession();
                        rsaChallengePassed = false;
                        dialog.dismiss();
                        refreshSessionUiState();
                        showMainFeedback("❌ " + outcome.authError);
                        return;
                    }
                    if (outcome.blockedStatus != null) {
                        pinSessionManager.clearSession();
                        rsaChallengePassed = false;
                        dialog.dismiss();
                        refreshSessionUiState();
                        showMainFeedback(formatBlockedCardMessage(outcome.blockedStatus));
                        return;
                    }
                    if (!outcome.success || outcome.profileLoadResult == null || outcome.profileLoadResult.getRecord() == null) {
                        pinSessionManager.clearSession();
                        rsaChallengePassed = false;
                        dialog.dismiss();
                        refreshSessionUiState();
                        CardResponse resp = outcome.pinResponse;
                        if (resp != null && resp.isCardLocked()) {
                            showMainFeedback(PIN_LOCKED_MESSAGE);
                        } else {
                            showMainFeedback("Xác thực thẻ thất bại hoặc thẻ trên đầu đọc không khớp. Vui lòng đăng nhập lại.");
                        }
                        return;
                    }
                    StudentCardRecord record = outcome.profileLoadResult.getRecord();
                    if (outcome.mustChangePin) {
                        dialog.dismiss();
                        showForceChangePinDialog(record, pin);
                        return;
                    }
                    dialog.dismiss();
                    openStudentMainScreen();
                });
            } else {
                isSubmittingPin = false;
                clearCurrentPinInput();
                renderPinDots(dotsContainer, 0);
                if (!pinSessionManager.hasActiveSession()) {
                    // Auto-Wipe triggered after 3 failed attempts
                    rsaChallengePassed = false;
                    dialog.dismiss();
                    refreshSessionUiState();
                    showMainFeedback("Đã nhập sai mã PIN 3 lần. Dữ liệu đệm đã tự động xóa bảo vệ.");
                } else {
                    int remaining = pinSessionManager.getRemainingUnlockAttempts();
                    tvError.setText("Mã PIN không đúng • Còn " + remaining + " lần thử");
                }
            }
            return;
        }

        // Mode A: First-Time Card Login
        tvError.setText("Đang xác thực thẻ...");
        final boolean needChallenge = !rsaChallengePassed;
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            boolean challengeOk = !needChallenge;
            if (needChallenge) {
                String targetSid = client.fetchActiveReaderStudentId();
                RsaCardVerifier.VerificationResult vr = rsaCardVerifier.performChallengeResponse(targetSid);
                challengeOk = vr.isVerified();
                if (!vr.isServerVerified()) {
                    return LoginAttemptOutcome.cardNotReached(vr.getMessage());
                }
                if (!challengeOk) {
                    return new LoginAttemptOutcome(false, null, null, false, null, vr.getMessage(), false);
                }
            }
            CardResponse pinResp = client.sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00,
                    (byte) 0x00,
                    pin.getBytes(StandardCharsets.UTF_8)
            );
            if (pinResp.connectionError() != null) {
                return LoginAttemptOutcome.cardNotReached(pinResp.connectionError());
            }
            if (!pinResp.isSuccess()) {
                return new LoginAttemptOutcome(false, pinResp, null, false, null, null, challengeOk);
            }
            LocalCacheManager.ProfileLoadResult loadResult = localCacheManager.fetchStudentProfileFromCard(pin);
            if (loadResult.getCardError() != null) {
                // The cached profile may belong to another student, so it must not open a session.
                return LoginAttemptOutcome.cardNotReached(loadResult.getCardError());
            }

            // Fetch the portrait stored on THIS card so a previously cached student's photo never lingers.
            byte[] avatarBytes = client.downloadAvatarInChunks(true);
            if (avatarBytes != null && avatarBytes.length > 0) {
                encryptedCacheManager.saveAvatarBytes(avatarBytes);
            }
            boolean mustChangePin = false;
            String blockedStatus = null;
            if (loadResult != null && loadResult.getRecord() != null) {
                StudentCardRecord loadedRec = loadResult.getRecord();
                mustChangePin = loadedRec.isMustChangePin();
                ApduClient.HttpJsonResult pinSt = client.fetchCardPinStatus(loadedRec.getStudentId());
                if (pinSt.isOk()) {
                    try {
                        com.google.gson.JsonObject obj = com.google.gson.JsonParser.parseString(pinSt.body).getAsJsonObject();
                        if (obj.has("mustChangePin") && !obj.get("mustChangePin").isJsonNull()) {
                            mustChangePin = obj.get("mustChangePin").getAsBoolean();
                        }
                        if (obj.has("cardStatus") && !obj.get("cardStatus").isJsonNull()) {
                            String st = obj.get("cardStatus").getAsString();
                            if ("REVOKED".equalsIgnoreCase(st) || "EXPIRED".equalsIgnoreCase(st)
                                    || "PIN_LOCKED".equalsIgnoreCase(st)) {
                                blockedStatus = st;
                            }
                        }
                    } catch (Exception ignored) {
                    }
                }
            }
            return new LoginAttemptOutcome(blockedStatus == null, pinResp, loadResult, mustChangePin, blockedStatus, null, challengeOk);
        }, (outcome, mainBlockedMs, totalMs) -> {
            isSubmittingPin = false;
            if (isFinishing() || isDestroyed()) return;
            rsaChallengePassed = outcome.challengeVerified;
            if (outcome.cardNotReachedError != null) {
                renderPinDots(dotsContainer, 0);
                tvError.setText(outcome.cardNotReachedError);
                return;
            }
            if (outcome.authError != null) {
                pinSessionManager.clearSession();
                rsaChallengePassed = false;
                dialog.dismiss();
                refreshSessionUiState();
                showMainFeedback("❌ " + outcome.authError);
                return;
            }
            if (outcome.blockedStatus != null) {
                pinSessionManager.clearSession();
                rsaChallengePassed = false;
                dialog.dismiss();
                refreshSessionUiState();
                showMainFeedback(formatBlockedCardMessage(outcome.blockedStatus));
                return;
            }
            if (outcome.success && outcome.profileLoadResult != null) {
                StudentCardRecord record = outcome.profileLoadResult.getRecord();
                if (outcome.mustChangePin) {
                    dialog.dismiss();
                    showForceChangePinDialog(record, pin);
                    return;
                }
                pinSessionManager.createPinSession(record.getStudentId(), record.getFullName(), pin);
                dialog.dismiss();
                openStudentMainScreen();
            } else {
                CardResponse resp = outcome.pinResponse;
                clearCurrentPinInput();
                renderPinDots(dotsContainer, 0);
                if (resp != null && resp.isCardLocked()) {
                    rsaChallengePassed = false;
                    dialog.dismiss();
                    refreshSessionUiState();
                    showMainFeedback(PIN_LOCKED_MESSAGE);
                } else {
                    int tries = resp != null ? resp.getRemainingPinTries() : -1;
                    tvError.setText(tries >= 0 ? "Mã PIN không đúng • Còn " + tries + " lần thử"
                            : "Không xác thực được mã PIN. Vui lòng thử lại.");
                }
            }
        });
    }

    private static final String PIN_LOCKED_MESSAGE = "Thẻ đã bị khóa do nhập sai PIN 3 lần. Chạm vào thẻ, chọn "
            + "\"Quên mã PIN?\" để tự đặt lại bằng mã gửi về email, hoặc mang thẻ đến quầy quản trị để cán bộ mở khóa.";

    private String formatBlockedCardMessage(String status) {
        if ("REVOKED".equalsIgnoreCase(status)) {
            return "Thẻ sinh viên này đã bị thu hồi. Vui lòng liên hệ Phòng Đào tạo / Quản trị viên.";
        }
        if ("EXPIRED".equalsIgnoreCase(status)) {
            return "Thẻ sinh viên này đã hết hạn sử dụng. Vui lòng liên hệ Phòng Đào tạo để gia hạn.";
        }
        return PIN_LOCKED_MESSAGE;
    }

    private void showMainFeedback(String message) {
        if (tvLoginFeedback != null) {
            tvLoginFeedback.setText(message);
            tvLoginFeedback.setVisibility(View.VISIBLE);
        } else {
            Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
        }
    }

    private void hideMainFeedback() {
        if (tvLoginFeedback != null) {
            tvLoginFeedback.setText("");
            tvLoginFeedback.setVisibility(View.GONE);
        }
    }

    private void showForceChangePinDialog(StudentCardRecord record, String currentPin) {
        if (isFinishing() || isDestroyed()) return;
        isForceChangePinDialogVisible = true;
        View popupView = LayoutInflater.from(this).inflate(R.layout.dialog_change_pin, null, false);
        Dialog forceDlg = new Dialog(this);
        forceDlg.requestWindowFeature(Window.FEATURE_NO_TITLE);
        forceDlg.setContentView(popupView);
        forceDlg.setCancelable(false);
        forceDlg.setCanceledOnTouchOutside(false);
        if (forceDlg.getWindow() != null) {
            forceDlg.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = Math.round(getResources().getDisplayMetrics().widthPixels * 0.92f);
            forceDlg.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }
        applyDialogFlagSecure(forceDlg);

        // Same card as "Đổi mã PIN" on the profile screen, without the current PIN (just verified) and without
        // a way to close it: the card cannot be used until the default PIN is replaced.
        popupView.findViewById(R.id.llChangePinIconTile).setBackgroundResource(R.drawable.bg_icon_tile_amber);
        ImageView ivIcon = popupView.findViewById(R.id.ivChangePinIcon);
        ivIcon.setImageResource(R.drawable.ic_shield);
        ivIcon.setColorFilter(ContextCompat.getColor(this, R.color.amber_600));
        ((TextView) popupView.findViewById(R.id.tvChangePinTitle)).setText("Đặt mã PIN mới cho thẻ");
        ((TextView) popupView.findViewById(R.id.tvChangePinSubtitle)).setText(
                "Thẻ đang dùng PIN mặc định. Đặt PIN riêng 6 số (khác 123456) để tiếp tục.");
        popupView.findViewById(R.id.tilOldPin).setVisibility(View.GONE);
        popupView.findViewById(R.id.btnChangePinCloseIcon).setVisibility(View.GONE);
        popupView.findViewById(R.id.btnChangePinCancel).setVisibility(View.GONE);
        TextView tvError = popupView.findViewById(R.id.tvChangePinError);
        TextInputLayout tilNewPin = popupView.findViewById(R.id.tilNewPin);
        TextInputLayout tilConfirmPin = popupView.findViewById(R.id.tilConfirmNewPin);
        TextInputEditText etNewPin = popupView.findViewById(R.id.etNewPin);
        TextInputEditText etConfirmPin = popupView.findViewById(R.id.etConfirmNewPin);
        MaterialButton btnSubmit = popupView.findViewById(R.id.btnChangePinSubmit);
        tilNewPin.setHint("Mã PIN mới (6 số)");
        tilConfirmPin.setHint("Nhập lại mã PIN mới");
        btnSubmit.setText("Đổi PIN & tiếp tục");
        CardPin.configure(etNewPin);
        CardPin.configure(etConfirmPin);

        btnSubmit.setOnClickListener(v -> {
            String newPin = etNewPin.getText() != null ? etNewPin.getText().toString().trim() : "";
            String confirmPin = etConfirmPin.getText() != null ? etConfirmPin.getText().toString().trim() : "";
            String error = null;
            if (!CardPin.isValid(newPin)) {
                error = CardPin.FORMAT_ERROR;
            } else if ("123456".equals(newPin) || newPin.equals(currentPin)) {
                error = "Hãy chọn mã PIN khác 123456 và khác PIN hiện tại.";
            } else if (!newPin.equals(confirmPin)) {
                error = "Hai lần nhập mã PIN mới không khớp.";
            }
            if (error != null) {
                tvError.setText(error);
                tvError.setVisibility(View.VISIBLE);
                return;
            }
            tvError.setVisibility(View.GONE);
            if (etNewPin.getText() != null) etNewPin.getText().clear();
            if (etConfirmPin.getText() != null) etConfirmPin.getText().clear();
            forceDlg.dismiss();
            ApduThreadPool.getInstance().execute(() -> {
                ApduClient client = ApduClient.getInstance();
                CardResponse resp = client.changeCampusPin(currentPin, newPin);
                ApduClient.HttpJsonResult serverRes = null;
                if (resp.isSuccess()) {
                    serverRes = client.notifyPinChangedOnServer(record.getStudentId());
                }
                return new Object[]{resp, serverRes};
            }, (arr, m, t) -> {
                if (isFinishing() || isDestroyed()) return;
                CardResponse resp = (CardResponse) arr[0];
                ApduClient.HttpJsonResult serverRes = (ApduClient.HttpJsonResult) arr[1];
                boolean chipOk = resp != null && resp.isSuccess();
                boolean serverOk = serverRes != null && serverRes.isOk();
                if (chipOk && serverOk) {
                    isForceChangePinDialogVisible = false;
                    record.setMustChangePin(false);
                    encryptedCacheManager.saveStudentProfile(record);
                    pinSessionManager.createPinSession(record.getStudentId(), record.getFullName(), newPin);
                    Toast.makeText(this, "Đã cập nhật mã PIN mới thành công!", Toast.LENGTH_SHORT).show();
                    openStudentMainScreen();
                } else if (chipOk) {
                    pinSessionManager.createPinSession(record.getStudentId(), record.getFullName(), newPin);
                    String errMsg = serverRes != null
                            ? serverRes.extractMessage("Không thể xác nhận đổi PIN với máy chủ")
                            : "Không kết nối được máy chủ.";
                    showMainFeedback("Đã đổi PIN trên thẻ nhưng máy chủ chưa xác nhận: " + errMsg);
                    showForceChangePinDialog(record, newPin);
                } else {
                    String failed = "Đổi mã PIN bắt buộc thất bại, vui lòng thử lại.";
                    showMainFeedback(resp != null ? resp.failureMessage(failed) : failed);
                    showForceChangePinDialog(record, currentPin);
                }
            });
        });
        forceDlg.show();
    }

    private void openStudentMainScreen() {
        rsaChallengePassed = false;
        if (openingMainScreen) return;
        openingMainScreen = true;
        String pin = pinSessionManager.getTransientVerifiedPin();
        Context appContext = getApplicationContext();
        // A real card is only held to the phone for a moment: read what the screens show, then it comes off
        ApduThreadPool.getInstance().execute(() -> {
            CardSnapshot.readTappedCard(appContext, pin);
            ApduClient.getInstance().finishPhoneCardWait(true);
            return Boolean.TRUE;
        }, (done, m, t) -> {
            openingMainScreen = false;
            if (isFinishing() || isDestroyed()) return;
            startActivity(new Intent(this, StudentMainActivity.class));
        });
    }

    private static class LoginAttemptOutcome {
        final boolean success;
        final CardResponse pinResponse;
        final LocalCacheManager.ProfileLoadResult profileLoadResult;
        final boolean mustChangePin;
        final String blockedStatus;
        final String authError;
        final boolean challengeVerified;
        /** Set when the card or server could not be reached: nothing was decided, so the saved session is kept. */
        String cardNotReachedError;

        static LoginAttemptOutcome cardNotReached(String message) {
            LoginAttemptOutcome outcome = new LoginAttemptOutcome(false, null, null, false, null, null, false);
            outcome.cardNotReachedError = message;
            return outcome;
        }

        LoginAttemptOutcome(boolean success, CardResponse pinResponse,
                            LocalCacheManager.ProfileLoadResult profileLoadResult,
                            boolean mustChangePin, String blockedStatus,
                            String authError, boolean challengeVerified) {
            this.success = success;
            this.pinResponse = pinResponse;
            this.profileLoadResult = profileLoadResult;
            this.mustChangePin = mustChangePin;
            this.blockedStatus = blockedStatus;
            this.authError = authError;
            this.challengeVerified = challengeVerified;
        }
    }
}
