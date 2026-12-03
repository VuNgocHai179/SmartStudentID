package com.example.smartstudentid.ui.admin;

import android.app.AlertDialog;
import android.app.DatePickerDialog;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import android.os.Bundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.AutoCompleteTextView;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.PickVisualMediaRequest;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.core.content.FileProvider;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.example.smartstudentid.R;
import com.example.smartstudentid.apdu.ApduClient;
import com.example.smartstudentid.apdu.ApduCommands;
import com.example.smartstudentid.apdu.CardResponse;
import com.example.smartstudentid.model.AttendanceRecord;
import com.example.smartstudentid.model.BookLoanRecord;
import com.example.smartstudentid.model.StudentCardRecord;
import com.example.smartstudentid.optimization.ApduThreadPool;
import com.example.smartstudentid.optimization.ImageOptimizer;
import com.example.smartstudentid.security.AdminSessionManager;
import com.example.smartstudentid.security.BaseSecureActivity;
import com.example.smartstudentid.security.EncryptedCacheManager;
import com.example.smartstudentid.ui.student.QrScannerActivity;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.tabs.TabLayout;
import com.google.android.material.textfield.TextInputLayout;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Admin Role Dashboard Activity (Phòng Đào Tạo) implementing CN 1.1, 1.2, 1.3:
 * Communicates directly with the central Server SQLite Database (`bridge-server/data/smartcard.db`):
 * 1. Issue New Student Card: Encrypts profile with AES-128 (INS 0x20), generates on-card
 *    RSA-1024 key pair (INS 0x13, P1=00), compresses WebP avatar (INS 0x22), and inserts
 *    into the Server's `cards` table (`POST /api/cards`).
 * 2. Unblock Card by Admin PUK: Sends 8-digit PUK (INS 0x12) to invoke OwnerPIN.resetAndUnblock()
 *    and updates the Server's `cards` table (`POST /api/cards/unblock`).
 * 3. Card Action Sheet: Tapping an issued card opens 3 actions (edit student info, unlock with PUK,
 *    lock with PUK). The card is mounted on the reader automatically inside each action.
 * 4. Academic & Library Summary: Queries `cards`, `attendance_logs`, and `book_loans` from Server SQLite.
 */
public class AdminDashboardActivity extends BaseSecureActivity {

    private EditText etIssueStudentId;
    private EditText etIssueClassName;
    private EditText etIssueFullName;
    private EditText etIssueDob;
    private EditText etIssueInitialBalance;
    private AutoCompleteTextView actvIssueDepartment;
    private TextView tvIssueCardLog;
    private TextView tvCardActionStatus;
    private TextView tvIssuedCardsCount;
    private RecyclerView rvIssuedCards;

    private static final String[] DEPARTMENTS = new String[]{
            "An toàn thông tin",
            "Công nghệ thông tin",
            "Điện tử viễn thông",
            "Kỹ thuật phần mềm",
            "Khoa học máy tính"
    };

    private ImageView ivIssueAvatarPreview;
    private TextView tvIssueAvatarHint;
    private byte[] pendingIssueAvatarWebp;
    private boolean issueAvatarProcessing;
    private Uri pendingCameraUri;
    private ActivityResultLauncher<PickVisualMediaRequest> pickIssueAvatarLauncher;
    private ActivityResultLauncher<Uri> takeIssuePhotoLauncher;
    private ActivityResultLauncher<PickVisualMediaRequest> pickEditAvatarLauncher;
    private byte[] pendingEditAvatarWebp;
    private ImageView activeEditAvatarPreview;
    private TextView activeEditAvatarHint;

    private static final String CAMERA_CAPTURE_FILE = "issue_avatar_capture.jpg";

    private TabLayout tabLayoutAdmin;
    private View scrollTabManageCards;
    private View scrollTabCreateCard;

    private EncryptedCacheManager cacheManager;
    private final List<StudentCardRecord> allIssuedCards = new ArrayList<>();
    private final List<StudentCardRecord> issuedCards = new ArrayList<>();
    private IssuedCardAdapter adapter;
    private long lastInteractionTouchMs = 0L;

    private EditText etSearchCards;
    private MaterialButton btnFilterAll;
    private MaterialButton btnFilterActive;
    private MaterialButton btnFilterLocked;
    private MaterialButton btnFilterRevoked;
    private MaterialButton btnFilterExpired;
    private String activeStatusFilter = "ALL";
    private String searchQuery = "";
    private String activeReaderStudentId = "";
    private ActivityResultLauncher<Intent> scanIdentityQrLauncher;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // Register the photo pickers before the activity reaches STARTED
        pickIssueAvatarLauncher = registerForActivityResult(
                new ActivityResultContracts.PickVisualMedia(),
                uri -> {
                    if (uri != null) prepareIssueAvatar(uri);
                });
        takeIssuePhotoLauncher = registerForActivityResult(
                new ActivityResultContracts.TakePicture(),
                success -> {
                    if (Boolean.TRUE.equals(success) && pendingCameraUri != null) {
                        prepareIssueAvatar(pendingCameraUri);
                    }
                });
        pickEditAvatarLauncher = registerForActivityResult(
                new ActivityResultContracts.PickVisualMedia(),
                uri -> {
                    if (uri != null) prepareEditDialogAvatar(uri);
                });
        scanIdentityQrLauncher = registerForActivityResult(
                new ActivityResultContracts.StartActivityForResult(),
                result -> {
                    if (result.getResultCode() == RESULT_OK && result.getData() != null) {
                        String qrRaw = result.getData().getStringExtra(QrScannerActivity.EXTRA_QR_CONTENT);
                        if (qrRaw != null && !qrRaw.trim().isEmpty()) {
                            verifyScannedIdentityQr(qrRaw.trim());
                        }
                    }
                });

        // Security check: Verify active admin session & role from SQLite authentication
        AdminSessionManager sessionManager = AdminSessionManager.getInstance(this);
        if (!sessionManager.isLoggedIn() || !sessionManager.hasRole("SUPER_ADMIN", "CARD_ADMIN")) {
            redirectToAdminLogin("Yêu cầu đăng nhập tài khoản Quản trị hoặc Phòng Đào tạo");
            return;
        }
        ApduClient.getInstance().setAdminAuthToken(sessionManager.getToken());

        setContentView(R.layout.activity_admin_dashboard);
        applySafeAreaPadding(findViewById(R.id.adminRoot), true, true);
        findViewById(R.id.adminRoot).setVerticalScrollBarEnabled(false);

        cacheManager = EncryptedCacheManager.getInstance(this);

        bindViews();
        setupRecyclerView();
        loadCentralDatabaseFromServer();
    }

    @Override
    protected void onResume() {
        super.onResume();
        AdminSessionManager sessionManager = AdminSessionManager.getInstance(this);
        if (!sessionManager.isLoggedIn() || !sessionManager.hasRole("SUPER_ADMIN", "CARD_ADMIN")) {
            redirectToAdminLogin("Phiên làm việc quản trị đã hết hạn. Vui lòng đăng nhập lại.");
            return;
        }
        sessionManager.touchSession();
        ApduClient.getInstance().setAdminAuthToken(sessionManager.getToken());
    }

    @Override
    public void onUserInteraction() {
        super.onUserInteraction();
        long now = System.currentTimeMillis();
        if (now - lastInteractionTouchMs >= 30_000L) {
            lastInteractionTouchMs = now;
            AdminSessionManager sm = AdminSessionManager.getInstance(this);
            if (!sm.isLoggedIn()) {
                redirectToAdminLogin("Phiên làm việc đã hết hạn. Vui lòng đăng nhập lại.");
            } else {
                sm.touchSession();
            }
        }
    }

    private void redirectToAdminLogin(String message) {
        AdminSessionManager.getInstance(this).clearSession();
        ApduClient.getInstance().clearAdminAuthToken();
        if (message != null && !message.isEmpty()) {
            Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
        }
        startActivity(new Intent(this, AdminLoginActivity.class));
        finish();
    }

    private void bindViews() {
        etIssueStudentId = findViewById(R.id.etIssueStudentId);
        etIssueClassName = findViewById(R.id.etIssueClassName);
        etIssueFullName = findViewById(R.id.etIssueFullName);
        etIssueDob = findViewById(R.id.etIssueDob);
        etIssueInitialBalance = findViewById(R.id.etIssueInitialBalance);
        etIssueDob.setOnClickListener(v -> showDatePickerDialog());
        TextInputLayout tilIssueDob = findViewById(R.id.tilIssueDob);
        if (tilIssueDob != null) {
            tilIssueDob.setEndIconOnClickListener(v -> showDatePickerDialog());
        }

        actvIssueDepartment = findViewById(R.id.actvIssueDepartment);
        ArrayAdapter<String> deptAdapter = new ArrayAdapter<>(
                this,
                android.R.layout.simple_dropdown_item_1line,
                DEPARTMENTS
        );
        actvIssueDepartment.setAdapter(deptAdapter);
        actvIssueDepartment.setText(DEPARTMENTS[0], false);

        tvIssueCardLog = findViewById(R.id.tvIssueCardLog);
        tvCardActionStatus = findViewById(R.id.tvCardActionStatus);
        tvIssuedCardsCount = findViewById(R.id.tvIssuedCardsCount);
        rvIssuedCards = findViewById(R.id.rvIssuedCards);

        ivIssueAvatarPreview = findViewById(R.id.ivIssueAvatarPreview);
        tvIssueAvatarHint = findViewById(R.id.tvIssueAvatarHint);
        Button btnPickIssueAvatar = findViewById(R.id.btnPickIssueAvatar);
        if (btnPickIssueAvatar != null) {
            btnPickIssueAvatar.setOnClickListener(v -> showIssueAvatarSourceDialog());
        }

        TextView tvAdminIdentitySubtitle = findViewById(R.id.tvAdminIdentitySubtitle);
        if (tvAdminIdentitySubtitle != null) {
            AdminSessionManager adm = AdminSessionManager.getInstance(this);
            tvAdminIdentitySubtitle.setText(adm.getFullName());
        }

        Button btnBackToLogin = findViewById(R.id.btnBackToLogin);
        Button btnIssueNewCard = findViewById(R.id.btnIssueNewCard);

        tabLayoutAdmin = findViewById(R.id.tabLayoutAdmin);
        scrollTabManageCards = findViewById(R.id.scrollTabManageCards);
        scrollTabCreateCard = findViewById(R.id.scrollTabCreateCard);

        if (tabLayoutAdmin != null) {
            tabLayoutAdmin.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
                @Override
                public void onTabSelected(TabLayout.Tab tab) {
                    if (tab.getPosition() == 0) {
                        if (scrollTabManageCards != null) scrollTabManageCards.setVisibility(View.VISIBLE);
                        if (scrollTabCreateCard != null) scrollTabCreateCard.setVisibility(View.GONE);
                    } else {
                        if (scrollTabManageCards != null) scrollTabManageCards.setVisibility(View.GONE);
                        if (scrollTabCreateCard != null) scrollTabCreateCard.setVisibility(View.VISIBLE);
                    }
                }

                @Override
                public void onTabUnselected(TabLayout.Tab tab) {}

                @Override
                public void onTabReselected(TabLayout.Tab tab) {}
            });
        }

        btnBackToLogin.setOnClickListener(v -> {
            AdminSessionManager.getInstance(this).clearSession();
            ApduThreadPool.getInstance().execute(() -> {
                ApduClient.getInstance().logoutAdmin();
                return true;
            }, (ok, m, t) -> {
                if (isFinishing() || isDestroyed()) return;
                Toast.makeText(this, "Đã đăng xuất phiên làm việc quản trị", Toast.LENGTH_SHORT).show();
                finish();
            });
        });
        btnIssueNewCard.setOnClickListener(v -> handleIssueNewCard());

        etSearchCards = findViewById(R.id.etSearchCards);
        btnFilterAll = findViewById(R.id.btnFilterAll);
        btnFilterActive = findViewById(R.id.btnFilterActive);
        btnFilterLocked = findViewById(R.id.btnFilterLocked);
        btnFilterRevoked = findViewById(R.id.btnFilterRevoked);
        btnFilterExpired = findViewById(R.id.btnFilterExpired);

        View btnScanIdentityQr = findViewById(R.id.btnScanIdentityQr);
        View btnViewAuditLogs = findViewById(R.id.btnViewAuditLogs);
        View btnManageStaff = findViewById(R.id.btnManageStaff);
        View btnRefreshCards = findViewById(R.id.btnRefreshCards);

        if (btnScanIdentityQr != null) {
            btnScanIdentityQr.setOnClickListener(v -> {
                Intent i = new Intent(this, QrScannerActivity.class);
                i.putExtra(QrScannerActivity.EXTRA_SCAN_MODE, QrScannerActivity.MODE_IDENTITY);
                scanIdentityQrLauncher.launch(i);
            });
        }
        if (btnViewAuditLogs != null) btnViewAuditLogs.setOnClickListener(v -> showAuditLogsDialog());
        if (btnManageStaff != null) btnManageStaff.setOnClickListener(v -> showStaffAccountsDialog());
        if (btnRefreshCards != null) btnRefreshCards.setOnClickListener(v -> loadCentralDatabaseFromServer());

        if (etSearchCards != null) {
            etSearchCards.addTextChangedListener(new TextWatcher() {
                @Override
                public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

                @Override
                public void onTextChanged(CharSequence s, int start, int before, int count) {
                    searchQuery = s != null ? s.toString().trim() : "";
                    applyCardFilters();
                }

                @Override
                public void afterTextChanged(Editable s) {}
            });
        }
        if (btnFilterAll != null) btnFilterAll.setOnClickListener(v -> setStatusFilter("ALL"));
        if (btnFilterActive != null) btnFilterActive.setOnClickListener(v -> setStatusFilter("ACTIVE"));
        if (btnFilterLocked != null) btnFilterLocked.setOnClickListener(v -> setStatusFilter("PIN_LOCKED"));
        if (btnFilterRevoked != null) btnFilterRevoked.setOnClickListener(v -> setStatusFilter("REVOKED"));
        if (btnFilterExpired != null) btnFilterExpired.setOnClickListener(v -> setStatusFilter("EXPIRED"));
        updateFilterButtonsUi();
    }

    private void setupRecyclerView() {
        rvIssuedCards.setLayoutManager(new LinearLayoutManager(this));
        rvIssuedCards.setHasFixedSize(false);
        rvIssuedCards.setVerticalScrollBarEnabled(false);
        adapter = new IssuedCardAdapter();
        rvIssuedCards.setAdapter(adapter);
        updateIssuedCardsCount();
    }

    private void setStatusFilter(String status) {
        activeStatusFilter = status;
        updateFilterButtonsUi();
        applyCardFilters();
    }

    private void updateFilterButtonsUi() {
        MaterialButton[] btns = {btnFilterAll, btnFilterActive, btnFilterLocked, btnFilterRevoked, btnFilterExpired};
        String[] keys = {"ALL", "ACTIVE", "PIN_LOCKED", "REVOKED", "EXPIRED"};
        for (int i = 0; i < btns.length; i++) {
            if (btns[i] == null) continue;
            boolean active = keys[i].equals(activeStatusFilter);
            btns[i].setBackgroundTintList(android.content.res.ColorStateList.valueOf(
                    active ? 0xFF2563EB : 0xFFEFF6FF));
            btns[i].setTextColor(active ? 0xFFFFFFFF : 0xFF1D4ED8);
        }
    }

    private void applyCardFilters() {
        issuedCards.clear();
        String q = searchQuery != null ? searchQuery.toLowerCase(Locale.ROOT) : "";
        for (StudentCardRecord rec : allIssuedCards) {
            String eff = rec.getEffectiveStatus();
            if (!"ALL".equals(activeStatusFilter) && !activeStatusFilter.equals(eff)) {
                continue;
            }
            if (!q.isEmpty()) {
                boolean match = safeStr(rec.getStudentId()).toLowerCase(Locale.ROOT).contains(q)
                        || safeStr(rec.getFullName()).toLowerCase(Locale.ROOT).contains(q)
                        || safeStr(rec.getClassName()).toLowerCase(Locale.ROOT).contains(q)
                        || safeStr(rec.getDepartment()).toLowerCase(Locale.ROOT).contains(q)
                        || safeStr(rec.getCardSerial()).toLowerCase(Locale.ROOT).contains(q);
                if (!match) continue;
            }
            issuedCards.add(rec);
        }
        if (adapter != null) adapter.notifyDataSetChanged();
        updateIssuedCardsCount();
    }

    private void updateIssuedCardsCount() {
        if (tvIssuedCardsCount != null) {
            if (allIssuedCards.size() == issuedCards.size()) {
                tvIssuedCardsCount.setText(allIssuedCards.size() + " thẻ");
            } else {
                tvIssuedCardsCount.setText(issuedCards.size() + "/" + allIssuedCards.size() + " thẻ");
            }
        }
    }

    /**
     * Fetches `cards` directly from the central Server SQLite (`smartcard.db`) with Bearer token auth.
     */
    private void loadCentralDatabaseFromServer() {
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            ApduClient.HttpJsonResult res = client.fetchCardsWithResult();
            String readerSid = client.fetchActiveReaderStudentId();
            if (res.isOk()) {
                return new CardsFetchResult(res.statusCode, client.parseCardsList(res.body), null, readerSid);
            }
            return new CardsFetchResult(res.statusCode, null, res.extractMessage(null), readerSid);
        }, (result, mainBlockedMs, totalMs) -> {
            if (isFinishing() || isDestroyed()) return;
            if (result.statusCode == 401) {
                redirectToAdminLogin("Phiên quản trị trên máy chủ đã hết hạn. Vui lòng đăng nhập lại.");
                return;
            }
            activeReaderStudentId = result.activeReaderStudentId != null
                    ? result.activeReaderStudentId
                    : "";
            allIssuedCards.clear();
            if (result.cards == null) {
                issuedCards.clear();
                adapter.notifyDataSetChanged();
                updateIssuedCardsCount();
                String errMsg = result.errorMessage != null
                        ? result.errorMessage
                        : "Không kết nối được Máy chủ CSDL (BridgeServer cổng 8080)";
                Toast.makeText(this, errMsg, Toast.LENGTH_SHORT).show();
                return;
            }

            allIssuedCards.addAll(result.cards);
            applyCardFilters();
        });
    }

    private static class CardsFetchResult {
        final int statusCode;
        final List<StudentCardRecord> cards;
        final String errorMessage;
        final String activeReaderStudentId;

        CardsFetchResult(int statusCode, List<StudentCardRecord> cards, String errorMessage, String activeReaderStudentId) {
            this.statusCode = statusCode;
            this.cards = cards;
            this.errorMessage = errorMessage;
            this.activeReaderStudentId = activeReaderStudentId;
        }
    }

    /**
     * Shows a calendar DatePicker dialog and formats the selected date as dd/MM/yyyy.
     */
    private void showDatePickerDialog() {
        showDatePickerForInput(etIssueDob);
    }

    private void showDatePickerForInput(EditText targetInput) {
        Calendar c = Calendar.getInstance();
        c.set(Calendar.YEAR, 2003);
        c.set(Calendar.MONTH, Calendar.JANUARY);
        c.set(Calendar.DAY_OF_MONTH, 1);

        String currentText = targetInput.getText() != null ? targetInput.getText().toString().trim() : "";
        if (currentText.matches("^(0[1-9]|[12][0-9]|3[01])/(0[1-9]|1[012])/\\d{4}$")) {
            try {
                String[] parts = currentText.split("/");
                c.set(Calendar.DAY_OF_MONTH, Integer.parseInt(parts[0]));
                c.set(Calendar.MONTH, Integer.parseInt(parts[1]) - 1);
                c.set(Calendar.YEAR, Integer.parseInt(parts[2]));
            } catch (Exception ignored) {
            }
        }

        DatePickerDialog dpd = new DatePickerDialog(this, (view, year, month, dayOfMonth) -> {
            String formatted = String.format(Locale.getDefault(), "%02d/%02d/%04d", dayOfMonth, month + 1, year);
            targetInput.setText(formatted);
            targetInput.setError(null);
        }, c.get(Calendar.YEAR), c.get(Calendar.MONTH), c.get(Calendar.DAY_OF_MONTH));

        // Limit date to realistic student age (at least 15 years old)
        dpd.getDatePicker().setMaxDate(System.currentTimeMillis() - 15L * 365 * 24 * 3600 * 1000L);
        dpd.show();
    }

    private void prepareEditDialogAvatar(Uri uri) {
        if (uri == null) return;
        ApduThreadPool.getInstance().execute(
                () -> ImageOptimizer.decodeAndCompressAvatar(getApplicationContext(), uri),
                (webpBytes, mainBlockedMs, totalMs) -> {
                    if (isFinishing() || isDestroyed()) return;
                    if (webpBytes == null || webpBytes.length == 0) {
                        Toast.makeText(this, "Không thể đọc ảnh đã chọn!", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    pendingEditAvatarWebp = webpBytes;
                    if (activeEditAvatarPreview != null) {
                        Bitmap bmp = BitmapFactory.decodeByteArray(webpBytes, 0, webpBytes.length);
                        if (bmp != null) {
                            activeEditAvatarPreview.setImageTintList(null);
                            activeEditAvatarPreview.setScaleType(ImageView.ScaleType.CENTER_CROP);
                            activeEditAvatarPreview.setImageBitmap(bmp);
                        }
                    }
                    if (activeEditAvatarHint != null) {
                        activeEditAvatarHint.setText(String.format(Locale.US,
                                "Đã chọn ảnh mới (WebP %.1f KB • %d gói APDU)",
                                webpBytes.length / 1024.0,
                                ImageOptimizer.calculateApduPacketCount(webpBytes.length)));
                    }
                });
    }

    /**
     * Strictly validates that the date follows dd/MM/yyyy and corresponds to a realistic student age (16-70).
     */
    private boolean isValidDateOfBirth(String dob) {
        if (dob == null || !dob.matches("^(0[1-9]|[12][0-9]|3[01])/(0[1-9]|1[012])/(19[5-9][0-9]|20[0-2][0-9])$")) {
            return false;
        }
        SimpleDateFormat sdf = new SimpleDateFormat("dd/MM/yyyy", Locale.getDefault());
        sdf.setLenient(false);
        try {
            Date d = sdf.parse(dob);
            if (d == null) return false;
            Calendar birth = Calendar.getInstance();
            birth.setTime(d);
            Calendar now = Calendar.getInstance();
            int age = now.get(Calendar.YEAR) - birth.get(Calendar.YEAR);
            if (now.get(Calendar.DAY_OF_YEAR) < birth.get(Calendar.DAY_OF_YEAR)) {
                age--;
            }
            return age >= 16 && age <= 70;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Lets the admin pick the new card's portrait from the gallery or capture it with the camera.
     */
    private void showIssueAvatarSourceDialog() {
        String[] options = new String[]{"Chọn ảnh từ thư viện", "Chụp ảnh mới"};
        new AlertDialog.Builder(this)
                .setTitle("Ảnh chân dung thẻ sinh viên")
                .setItems(options, (dialog, which) -> {
                    if (which == 0) {
                        pickIssueAvatarLauncher.launch(new PickVisualMediaRequest.Builder()
                                .setMediaType(ActivityResultContracts.PickVisualMedia.ImageOnly.INSTANCE)
                                .build());
                    } else {
                        launchIssueCameraCapture();
                    }
                })
                .setNegativeButton("Hủy", null)
                .show();
    }

    private void launchIssueCameraCapture() {
        try {
            File captureFile = new File(getCacheDir(), CAMERA_CAPTURE_FILE);
            if (captureFile.exists() && !captureFile.delete()) {
                Toast.makeText(this, "Không thể tạo tệp ảnh tạm!", Toast.LENGTH_SHORT).show();
                return;
            }
            pendingCameraUri = FileProvider.getUriForFile(this,
                    getPackageName() + ".fileprovider", captureFile);
            takeIssuePhotoLauncher.launch(pendingCameraUri);
        } catch (Exception e) {
            Toast.makeText(this, "Không mở được camera: " + e.getMessage(),
                    Toast.LENGTH_SHORT).show();
        }
    }

    /**
     * Downsamples and compresses the chosen portrait right away so issuing the card stays fast.
     */
    private void prepareIssueAvatar(Uri uri) {
        if (uri == null) return;
        issueAvatarProcessing = true;
        if (tvIssueCardLog != null) {
            tvIssueCardLog.setVisibility(View.VISIBLE);
            tvIssueCardLog.setText("Đang xử lý ảnh: Resize 150×150 → WebP 75%...");
        }

        ApduThreadPool.getInstance().execute(
                () -> ImageOptimizer.decodeAndCompressAvatar(getApplicationContext(), uri),
                (webpBytes, mainBlockedMs, totalMs) -> {
                    issueAvatarProcessing = false;
                    if (isFinishing() || isDestroyed()) return;
                    if (webpBytes == null || webpBytes.length == 0) {
                        pendingIssueAvatarWebp = null;
                        if (tvIssueCardLog != null) {
                            tvIssueCardLog.setText("❌ Không đọc được ảnh đã chọn. Vui lòng chọn ảnh khác.");
                        }
                        Toast.makeText(this, "Không thể giải mã ảnh đã chọn!",
                                Toast.LENGTH_SHORT).show();
                        return;
                    }

                    pendingIssueAvatarWebp = webpBytes;
                    Bitmap preview = BitmapFactory.decodeByteArray(webpBytes, 0, webpBytes.length);
                    if (ivIssueAvatarPreview != null && preview != null) {
                        ivIssueAvatarPreview.setPadding(0, 0, 0, 0);
                        ivIssueAvatarPreview.setImageTintList(null);
                        ivIssueAvatarPreview.setScaleType(ImageView.ScaleType.CENTER_CROP);
                        ivIssueAvatarPreview.setImageBitmap(preview);
                    }
                    if (tvIssueAvatarHint != null) {
                        tvIssueAvatarHint.setText(String.format(Locale.US,
                                "WebP %.1f KB • %d gói APDU (240 B)",
                                webpBytes.length / 1024.0,
                                ImageOptimizer.calculateApduPacketCount(webpBytes.length)));
                    }
                    if (tvIssueCardLog != null) {
                        tvIssueCardLog.setText(String.format(Locale.US,
                                "✓ Đã nạp ảnh WebP %.1f KB sẵn sàng ghi lên thẻ.",
                                webpBytes.length / 1024.0));
                    }
                });
    }

    private void resetIssueAvatarPreview() {
        if (ivIssueAvatarPreview == null) return;
        int pad = Math.round(18 * getResources().getDisplayMetrics().density);
        ivIssueAvatarPreview.setImageTintList(android.content.res.ColorStateList.valueOf(
                getColor(R.color.slate_400)));
        ivIssueAvatarPreview.setImageResource(R.drawable.ic_person);
        ivIssueAvatarPreview.setPadding(pad, pad, pad, pad);
        ivIssueAvatarPreview.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        if (tvIssueAvatarHint != null) {
            tvIssueAvatarHint.setText("Tự động Resize 150×150 → WebP 75% (~3.5 KB)");
        }
    }

    /**
     * Issues a new student smart card asynchronously and stores it in Server SQLite (`smartcard.db`).
     */
    private void handleIssueNewCard() {
        String studentId = etIssueStudentId.getText().toString().trim();
        String className = etIssueClassName.getText().toString().trim();
        String fullName = etIssueFullName.getText().toString().trim();
        String dob = etIssueDob.getText().toString().trim();
        String dept = actvIssueDepartment.getText().toString().trim();

        if (issueAvatarProcessing) {
            Toast.makeText(this, "Ảnh chân dung đang được xử lý, vui lòng đợi trong giây lát!",
                    Toast.LENGTH_SHORT).show();
            return;
        }

        // 1. Strict validation: Student ID
        if (studentId.isEmpty()) {
            etIssueStudentId.setError("Vui lòng nhập Mã sinh viên!");
            etIssueStudentId.requestFocus();
            return;
        }
        if (!studentId.matches("^[a-zA-Z0-9_-]{4,20}$")) {
            etIssueStudentId.setError("Mã sinh viên phải từ 4-20 ký tự (chữ, số, gạch nối, không chứa ký tự đặc biệt)!");
            etIssueStudentId.requestFocus();
            return;
        }
        for (StudentCardRecord existing : allIssuedCards) {
            if (existing.getStudentId() != null && existing.getStudentId().equalsIgnoreCase(studentId)) {
                etIssueStudentId.setError("Mã sinh viên đã tồn tại! Hãy dùng chức năng Cấp lại thẻ nếu sinh viên làm mất/hỏng thẻ.");
                etIssueStudentId.requestFocus();
                return;
            }
        }

        // 2. Strict validation: Class Name
        if (className.isEmpty()) {
            etIssueClassName.setError("Vui lòng nhập Lớp!");
            etIssueClassName.requestFocus();
            return;
        }
        if (className.contains("|") || className.contains(";")) {
            etIssueClassName.setError("Tên lớp không hợp lệ!");
            etIssueClassName.requestFocus();
            return;
        }

        // 3. Strict validation: Full Name
        if (fullName.isEmpty()) {
            etIssueFullName.setError("Vui lòng nhập Họ và tên sinh viên!");
            etIssueFullName.requestFocus();
            return;
        }
        if (fullName.length() < 2 || fullName.contains("|") || fullName.matches(".*\\d.*")) {
            etIssueFullName.setError("Họ và tên không hợp lệ (không chứa số hoặc ký tự đặc biệt)!");
            etIssueFullName.requestFocus();
            return;
        }

        // 4. Strict validation: Date of Birth
        if (dob.isEmpty() || !isValidDateOfBirth(dob)) {
            etIssueDob.setError("Ngày sinh không hợp lệ! Vui lòng chọn ngày sinh chuẩn (dd/mm/yyyy, độ tuổi 16-70)");
            showDatePickerDialog();
            return;
        }

        // 5. Strict validation: Department
        if (dept.isEmpty()) {
            Toast.makeText(this, "Vui lòng chọn Khoa / Viện từ danh sách!", Toast.LENGTH_SHORT).show();
            return;
        }

        // 6. Optional initial balance (default 0 đ)
        int initialBalance = 0;
        String rawInitBal = (etIssueInitialBalance != null && etIssueInitialBalance.getText() != null)
                ? etIssueInitialBalance.getText().toString().trim()
                : "";
        if (!rawInitBal.isEmpty()) {
            try {
                long parsedBal = Long.parseLong(rawInitBal);
                if (parsedBal < 0 || parsedBal > 50_000_000L || (parsedBal > 0 && parsedBal % 1000L != 0)) {
                    etIssueInitialBalance.setError("Số dư phải từ 0 đến 50.000.000 đ (bội số 1.000 đ)!");
                    etIssueInitialBalance.requestFocus();
                    return;
                }
                initialBalance = (int) parsedBal;
            } catch (NumberFormatException e) {
                etIssueInitialBalance.setError("Số dư không hợp lệ!");
                etIssueInitialBalance.requestFocus();
                return;
            }
        }
        final int finalInitialBalance = initialBalance;

        tvIssueCardLog.setVisibility(View.VISIBLE);
        tvIssueCardLog.setText("Đang phát hành thẻ...");
        StudentCardRecord newCard = new StudentCardRecord(
                studentId, fullName, dob, className, dept, "123456", false, 85, 0
        );
        newCard.setWalletBalance(finalInitialBalance);
        final byte[] selectedPhoto = pendingIssueAvatarWebp;

        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();

            // 1. Activate blank card slot cleanly (reject duplicates on server before sending APDUs)
            ApduClient.HttpJsonResult actRes = client.activateVirtualCardForNewIssue(
                    studentId, newCard.toPipeDelimitedString(), "123456");
            if (!actRes.isOk()) {
                return new IssueCardOutcome(false, actRes.statusCode,
                        actRes.extractMessage("Không thể chuẩn bị phôi thẻ mới (Mã " + actRes.statusCode + ")"), null);
            }
            CardResponse selCampus = client.selectCampusApplet();
            if (!selCampus.isSuccess()) {
                return new IssueCardOutcome(false, 200, "Không chọn được SmartCampusApplet (SW=" + selCampus.getSwHex() + ")", null);
            }
            CardResponse pinResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, "123456".getBytes(StandardCharsets.UTF_8));
            if (!pinResp.isSuccess()) {
                return new IssueCardOutcome(false, 200, "Xác thực PIN khởi tạo thất bại (SW=" + pinResp.getSwHex() + ")", null);
            }

            // 2. Encrypt and store student profile in EEPROM using AES-128 (INS 0x20)
            byte[] utf8Info = newCard.toPipeDelimitedString().getBytes(StandardCharsets.UTF_8);
            CardResponse infoResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_SET_STUDENT_INFO,
                    (byte) 0x00, (byte) 0x00, utf8Info);
            if (!infoResp.isSuccess()) {
                return new IssueCardOutcome(false, 200, "Ghi thông tin AES xuống thẻ thất bại (SW=" + infoResp.getSwHex() + ")", null);
            }

            // 3. Generate a new on-card RSA-1024 key pair on SmartCampusApplet (INS 0x13)
            CardResponse modResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GEN_RSA_KEYPAIR, (byte) 0x00, null);
            CardResponse expResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_EXPONENT, (byte) 0x00, null);
            if (!modResp.isSuccess() || !expResp.isSuccess()) {
                return new IssueCardOutcome(false, 200, "Sinh cặp khóa RSA-1024 trên SmartCampusApplet thất bại", null);
            }

            newCard.setPublicKeyModulusHex(ApduCommands.bytesToHex(modResp.getData()));
            newCard.setPublicKeyExponentHex(ApduCommands.bytesToHex(expResp.getData()));

            // 4. Use the admin-picked portrait when available; otherwise generate a placeholder
            byte[] webpBytes = selectedPhoto;
            if (webpBytes == null || webpBytes.length == 0) {
                String initials = fullName.length() >= 2 ? fullName.substring(0, 2).toUpperCase() : "SV";
                Bitmap avatarBmp = ImageOptimizer.generateSampleStudentAvatar(initials, 150);
                webpBytes = ImageOptimizer.compressToOptimizedWebP(avatarBmp);
                avatarBmp.recycle();
            }
            int packets = client.uploadAvatarInChunks(webpBytes);
            if (packets < 0) {
                return new IssueCardOutcome(false, 200, "Ghi ảnh chân dung WebP lên thẻ thất bại", null);
            }

            // 5. Generate independent RSA-1024 key pair on BankWalletApplet (AID ...07 01)
            CardResponse selWallet = client.selectWalletApplet();
            if (!selWallet.isSuccess()) {
                return new IssueCardOutcome(false, 200, "Không chọn được BankWalletApplet (SW=" + selWallet.getSwHex() + ")", null);
            }
            CardResponse walletPinResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, "123456".getBytes(StandardCharsets.UTF_8));
            if (!walletPinResp.isSuccess()) {
                return new IssueCardOutcome(false, 200, "Xác thực PIN ví khởi tạo thất bại (SW=" + walletPinResp.getSwHex() + ")", null);
            }
            CardResponse walletModResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GEN_RSA_KEYPAIR, (byte) 0x00, null);
            CardResponse walletExpResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_EXPONENT, (byte) 0x00, null);
            if (!walletModResp.isSuccess() || !walletExpResp.isSuccess()) {
                return new IssueCardOutcome(false, 200, "Sinh cặp khóa RSA-1024 trên BankWalletApplet thất bại", null);
            }
            newCard.setWalletPublicKeyModulusHex(ApduCommands.bytesToHex(walletModResp.getData()));
            newCard.setWalletPublicKeyExponentHex(ApduCommands.bytesToHex(walletExpResp.getData()));
            CardResponse selCampusBack = client.selectCampusApplet();
            if (!selCampusBack.isSuccess()) {
                return new IssueCardOutcome(false, 200,
                        "Không chọn lại được SmartCampusApplet (SW=" + selCampusBack.getSwHex() + ")", null);
            }

            // 6. Persist new card record into Server SQLite (`smartcard.db`) with createOnly=true
            ApduClient.HttpJsonResult syncRes = client.syncCardToServerDbWithResult(newCard, true, finalInitialBalance);
            if (!syncRes.isOk()) {
                return new IssueCardOutcome(false, syncRes.statusCode,
                        syncRes.extractMessage("Không thể lưu thẻ lên Máy chủ CSDL (Mã " + syncRes.statusCode + ")"), null);
            }

            String summary = "Modulus(" + modResp.getData().length + "B) | WebP("
                    + (webpBytes.length / 1024.0) + "KB, " + packets + " APDU packets)";
            return new IssueCardOutcome(true, syncRes.statusCode, summary, summary);
        }, (outcome, mainBlockedMs, totalMs) -> {
            if (isFinishing() || isDestroyed()) return;
            if (outcome.statusCode == 401) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn. Vui lòng đăng nhập lại.");
                return;
            }
            if (!outcome.success) {
                tvIssueCardLog.setVisibility(View.VISIBLE);
                tvIssueCardLog.setText("❌ " + outcome.message);
                Toast.makeText(this, outcome.message, Toast.LENGTH_LONG).show();
                return;
            }

            loadCentralDatabaseFromServer();

            pendingIssueAvatarWebp = null;
            resetIssueAvatarPreview();

            tvIssueCardLog.setVisibility(View.VISIBLE);
            tvIssueCardLog.setText("✓ Đã phát hành thẻ cho " + newCard.getFullName());
            Toast.makeText(this, "Đã phát hành thẻ " + newCard.getStudentId() + "!",
                    Toast.LENGTH_SHORT).show();

            // Clear input fields
            etIssueStudentId.setText("");
            etIssueClassName.setText("");
            etIssueFullName.setText("");
            etIssueDob.setText("");
            if (etIssueInitialBalance != null) etIssueInitialBalance.setText("0");
            actvIssueDepartment.setText(DEPARTMENTS[0], false);

            // Automatically switch back to Tab 0 (Card Management) so admin sees the new card in the list
            if (tabLayoutAdmin != null) {
                tabLayoutAdmin.postDelayed(() -> {
                    TabLayout.Tab tab0 = tabLayoutAdmin.getTabAt(0);
                    if (tab0 != null) tab0.select();
                }, 1000);
            }
        });
    }

    private static class IssueCardOutcome {
        final boolean success;
        final int statusCode;
        final String message;
        final String summary;

        IssueCardOutcome(boolean success, int statusCode, String message, String summary) {
            this.success = success;
            this.statusCode = statusCode;
            this.message = message;
            this.summary = summary;
        }
    }

    private void setCardActionStatus(String message, boolean success) {
        if (tvCardActionStatus == null) return;
        tvCardActionStatus.setVisibility(View.VISIBLE);
        tvCardActionStatus.setText(message);
        tvCardActionStatus.setTextColor(success ? 0xFF059669 : 0xFFDC2626);
    }

    private String resolveCardPin(StudentCardRecord card) {
        return "";
    }

    private EditText createCardDialogInput(String hint, String value) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setText(value != null ? value : "");
        et.setTextSize(14f);
        et.setMaxLines(1);
        return et;
    }

    /**
     * Tapping a card in the list opens card lifecycle & management actions.
     */
    private void showCardActionsDialog(StudentCardRecord item) {
        String status = item.getEffectiveStatus();
        boolean isRevoked = "REVOKED".equals(status);
        boolean isExpired = "EXPIRED".equals(status);
        String title = item.getFullName() + " • " + item.getStudentId()
                + (isRevoked ? " [Đã thu hồi]"
                : (isExpired ? " [Hết hạn]" : (item.isCardLocked() ? " [Đang khóa]" : "")));

        List<String> actionList = new ArrayList<>();
        actionList.add("Xem chi tiết hồ sơ & lịch sử");
        actionList.add("Gắn thẻ lên đầu đọc");
        if (!isRevoked) {
            if (!isExpired) {
                actionList.add("Nạp tiền tại quầy (Cash-In)");
            }
            actionList.add("Sửa thông tin & ảnh thẻ");
            actionList.add("Mở thẻ bằng PUK quản trị");
            actionList.add("Khóa thẻ bằng PUK quản trị");
            if (!isExpired) {
                actionList.add("Mở khóa Ví riêng (BankWallet PUK)");
            }
            actionList.add("Thu hồi thẻ (Báo mất / Hỏng)");
        }
        actionList.add("Cấp lại thẻ mới (Re-issue)");
        String[] actions = actionList.toArray(new String[0]);

        new AlertDialog.Builder(this)
                .setTitle(title)
                .setItems(actions, (dialog, which) -> {
                    String chosen = actions[which];
                    if (chosen.startsWith("Xem chi tiết")) {
                        loadAndShowCardDetail(item);
                    } else if (chosen.startsWith("Gắn thẻ")) {
                        mountCardOnReader(item);
                    } else if (chosen.startsWith("Nạp tiền tại quầy")) {
                        showCounterTopUpDialog(item);
                    } else if (chosen.startsWith("Sửa thông tin")) {
                        if (item.isCardLocked()) {
                            setCardActionStatus("❌ Thẻ đang bị khóa. Hãy chọn \"Mở thẻ bằng PUK\" trước khi sửa thông tin.", false);
                            Toast.makeText(this, "Thẻ đang khóa, cần mở bằng PUK trước!", Toast.LENGTH_SHORT).show();
                            return;
                        }
                        showEditStudentInfoDialog(item);
                    } else if (chosen.startsWith("Mở khóa Ví riêng")) {
                        promptWalletUnlockDialog(item);
                    } else if (chosen.startsWith("Mở thẻ")) {
                        promptPukDialog(item, false);
                    } else if (chosen.startsWith("Khóa thẻ")) {
                        promptPukDialog(item, true);
                    } else if (chosen.startsWith("Thu hồi thẻ")) {
                        showRevokeCardDialog(item);
                    } else if (chosen.startsWith("Cấp lại thẻ")) {
                        showReissueCardDialog(item);
                    }
                })
                .setNegativeButton("Hủy", null)
                .show();
    }

    private void mountCardOnReader(StudentCardRecord item) {
        setCardActionStatus("Đang gắn thẻ " + item.getStudentId() + " lên đầu đọc...", true);
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            return client.activateVirtualCardWithResult(
                    item.getStudentId(), item.toPipeDelimitedString(), "");
        }, (res, m, t) -> {
            if (isFinishing() || isDestroyed()) return;
            if (res.isUnauthorized()) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                return;
            }
            if (res.isOk()) {
                activeReaderStudentId = item.getStudentId();
                if (adapter != null) adapter.notifyDataSetChanged();
                setCardActionStatus("✓ Đã gắn thẻ " + item.getStudentId() + " lên đầu đọc ảo.", true);
                Toast.makeText(this, "Đã gắn thẻ " + item.getStudentId() + " lên đầu đọc!", Toast.LENGTH_SHORT).show();
            } else {
                String msg = res.extractMessage("Không thể gắn thẻ (Mã " + res.statusCode + ")");
                setCardActionStatus("❌ " + msg, false);
                Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
            }
        });
    }

    private void loadAndShowCardDetail(StudentCardRecord item) {
        setCardActionStatus("Đang tải chi tiết thẻ " + item.getStudentId() + "...", true);
        ApduThreadPool.getInstance().execute(() -> ApduClient.getInstance().fetchCardDetail(item.getStudentId()),
                (res, m, t) -> {
                    if (isFinishing() || isDestroyed()) return;
                    if (res.isUnauthorized()) {
                        redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                        return;
                    }
                    if (!res.isOk()) {
                        String msg = res.extractMessage("Không tải được chi tiết thẻ (Mã " + res.statusCode + ")");
                        setCardActionStatus("❌ " + msg, false);
                        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    setCardActionStatus("✓ Đã tải chi tiết hồ sơ " + item.getStudentId(), true);
                    showCardDetailDialog(item, res.body);
                });
    }

    private void showCardDetailDialog(StudentCardRecord item, String jsonBody) {
        StringBuilder sb = new StringBuilder();
        try {
            JsonObject root = JsonParser.parseString(jsonBody).getAsJsonObject();
            JsonObject card = root.has("card") && root.get("card").isJsonObject()
                    ? root.getAsJsonObject("card") : new JsonObject();

            sb.append("HỌ TÊN: ").append(getStr(card, "fullName", item.getFullName())).append("\n");
            sb.append("MSSV: ").append(getStr(card, "studentId", item.getStudentId()))
                    .append(" • Lớp: ").append(getStr(card, "className", item.getClassName())).append("\n");
            sb.append("KHOA: ").append(getStr(card, "department", item.getDepartment())).append("\n");
            sb.append("NGÀY SINH: ").append(getStr(card, "dob", item.getDob())).append("\n");
            sb.append("SERIAL THẺ: ").append(getStr(card, "cardSerial", item.getCardSerial())).append("\n");
            sb.append("TRẠNG THÁI: ").append(getStr(card, "cardStatus", item.getEffectiveStatus())).append("\n");
            String revReason = getStr(card, "revokeReason", "");
            if (!revReason.isEmpty()) {
                sb.append("LÝ DO THU HỒI: ").append(revReason).append("\n");
            }
            sb.append("NGÀY CẤP: ").append(formatUnixTs(getLong(card, "issuedAt", item.getIssuedAt()))).append("\n");
            sb.append("HẾT HẠN: ").append(formatUnixTs(getLong(card, "expiresAt", item.getExpiresAt()))).append("\n");
            sb.append("SỐ DƯ VÍ: ").append(String.format(Locale.US, "%,d đ", getInt(card, "walletBalance", item.getWalletBalance()))).append("\n");
            sb.append("ĐIỂM RÈN LUYỆN: ").append(getInt(card, "trainingScore", item.getTrainingScore())).append("/100")
                    .append(" • ĐIỂM DANH: ").append(getInt(card, "attendanceCount", item.getAttendanceCount())).append(" buổi\n");
            sb.append("QUYỀN PHÒNG LAB: ").append(getBool(card, "labAccessGranted", item.isLabAccessGranted()) ? "Được phép" : "Bị khóa").append("\n\n");

            JsonArray wtx = root.has("walletTransactions") && root.get("walletTransactions").isJsonArray()
                    ? root.getAsJsonArray("walletTransactions") : new JsonArray();
            sb.append("═══ GIAO DỊCH VÍ GẦN ĐÂY (").append(wtx.size()).append(") ═══\n");
            if (wtx.size() == 0) sb.append("• Chưa có giao dịch\n");
            for (int i = 0; i < Math.min(8, wtx.size()); i++) {
                JsonObject o = wtx.get(i).getAsJsonObject();
                String sign = "CREDIT".equalsIgnoreCase(getStr(o, "txType", "")) ? "+" : "-";
                sb.append("• ").append(formatUnixTs(getLong(o, "timestampSeconds", 0)))
                        .append(" | ").append(sign).append(String.format(Locale.US, "%,d đ", getInt(o, "amount", 0)))
                        .append(" | ").append(getStr(o, "counterparty", ""))
                        .append("\n");
            }

            JsonArray books = root.has("bookLoans") && root.get("bookLoans").isJsonArray()
                    ? root.getAsJsonArray("bookLoans") : new JsonArray();
            sb.append("\n═══ SÁCH ĐANG MƯỢN (").append(books.size()).append(") ═══\n");
            if (books.size() == 0) sb.append("• Không mượn sách nào\n");
            for (JsonElement el : books) {
                JsonObject o = el.getAsJsonObject();
                sb.append("• ").append(getStr(o, "bookTitle", ""))
                        .append(getBool(o, "borrowed", false) ? " [Đang mượn]" : " [Đã trả]").append("\n");
            }

            JsonArray audits = root.has("auditLogs") && root.get("auditLogs").isJsonArray()
                    ? root.getAsJsonArray("auditLogs") : new JsonArray();
            sb.append("\n═══ NHẬT KÝ HOẠT ĐỘNG (").append(audits.size()).append(") ═══\n");
            if (audits.size() == 0) sb.append("• Chưa có nhật ký\n");
            for (int i = 0; i < Math.min(10, audits.size()); i++) {
                JsonObject o = audits.get(i).getAsJsonObject();
                sb.append("• [").append(getStr(o, "actionType", "")).append("] ")
                        .append(getStr(o, "description", ""))
                        .append(" (").append(getStr(o, "actor", "")).append(")\n");
            }
        } catch (Exception e) {
            sb.append("Lỗi phân tích chi tiết: ").append(e.getMessage());
        }

        TextView tv = new TextView(this);
        tv.setText(sb.toString());
        tv.setTextSize(12.5f);
        tv.setTextColor(0xFF0F172A);
        int pad = (int) (18 * getResources().getDisplayMetrics().density);
        tv.setPadding(pad, pad / 2, pad, pad);
        ScrollView sv = new ScrollView(this);
        sv.addView(tv);

        new AlertDialog.Builder(this)
                .setTitle("Chi tiết thẻ • " + item.getStudentId())
                .setView(sv)
                .setPositiveButton("Đóng", null)
                .show();
    }

    private void showAuditLogsDialog() {
        setCardActionStatus("Đang tải nhật ký hệ thống...", true);
        ApduThreadPool.getInstance().execute(() -> ApduClient.getInstance().fetchAuditLogs("", 60),
                (res, m, t) -> {
                    if (isFinishing() || isDestroyed()) return;
                    if (res.isUnauthorized()) {
                        redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                        return;
                    }
                    if (!res.isOk()) {
                        String err = res.extractMessage("Không tải được nhật ký");
                        setCardActionStatus("❌ " + err, false);
                        Toast.makeText(this, err, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    setCardActionStatus("✓ Đã tải nhật ký hệ thống.", true);
                    StringBuilder sb = new StringBuilder();
                    try {
                        JsonArray arr = JsonParser.parseString(res.body).getAsJsonArray();
                        for (int i = 0; i < arr.size(); i++) {
                            JsonObject o = arr.get(i).getAsJsonObject();
                            sb.append("• [").append(getStr(o, "source", "")).append("] ")
                                    .append(formatUnixTs(getLong(o, "timestampSeconds", 0))).append("\n  ")
                                    .append(getStr(o, "actionType", "")).append(" | ")
                                    .append(getStr(o, "actor", "")).append(" → ")
                                    .append(getStr(o, "studentId", "")).append("\n  ")
                                    .append(getStr(o, "description", "")).append("\n\n");
                        }
                        if (arr.size() == 0) sb.append("Chưa có dữ liệu nhật ký.");
                    } catch (Exception e) {
                        sb.append("Lỗi đọc nhật ký: ").append(e.getMessage());
                    }
                    TextView tv = new TextView(this);
                    tv.setText(sb.toString());
                    tv.setTextSize(12f);
                    tv.setTextColor(0xFF0F172A);
                    int pad = (int) (16 * getResources().getDisplayMetrics().density);
                    tv.setPadding(pad, pad / 2, pad, pad);
                    ScrollView sv = new ScrollView(this);
                    sv.addView(tv);
                    new AlertDialog.Builder(this)
                            .setTitle("Nhật ký Thẻ & Quản trị")
                            .setView(sv)
                            .setPositiveButton("Đóng", null)
                            .show();
                });
    }

    private void showStaffAccountsDialog() {
        AdminSessionManager sm = AdminSessionManager.getInstance(this);
        boolean isSuper = sm.isSuperAdmin();
        ApduThreadPool.getInstance().execute(() -> {
            if (!isSuper) return new ApduClient.HttpJsonResult(200, "[]");
            return ApduClient.getInstance().fetchAdminAccounts();
        }, (res, m, t) -> {
            if (isFinishing() || isDestroyed()) return;
            if (res.isUnauthorized()) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                return;
            }
            LinearLayout root = new LinearLayout(this);
            root.setOrientation(LinearLayout.VERTICAL);
            float d = getResources().getDisplayMetrics().density;
            int pad = (int) (18 * d);
            root.setPadding(pad, (int) (10 * d), pad, (int) (8 * d));

            TextView tvSelf = new TextView(this);
            tvSelf.setText("Tài khoản hiện tại: " + sm.getFullName() + " (" + sm.getRole() + ")");
            tvSelf.setTextColor(0xFF0F172A);
            tvSelf.setTextSize(13f);
            root.addView(tvSelf);

            if (isSuper && res.isOk()) {
                TextView tvStaffHeader = new TextView(this);
                tvStaffHeader.setText("\nDanh sách tài khoản cán bộ:");
                tvStaffHeader.setTextColor(0xFF1D4ED8);
                tvStaffHeader.setTextSize(12.5f);
                root.addView(tvStaffHeader);
                StringBuilder listSb = new StringBuilder();
                try {
                    JsonArray arr = JsonParser.parseString(res.body).getAsJsonArray();
                    for (JsonElement el : arr) {
                        JsonObject o = el.getAsJsonObject();
                        listSb.append("• ").append(getStr(o, "username", ""))
                                .append(" (").append(getStr(o, "role", "")).append(") - ")
                                .append(getStr(o, "fullName", "")).append("\n");
                    }
                } catch (Exception ignored) {
                }
                TextView tvList = new TextView(this);
                tvList.setText(listSb.toString());
                tvList.setTextSize(12f);
                tvList.setTextColor(0xFF334155);
                root.addView(tvList);
            }

            Button btnChangePass = new Button(this);
            btnChangePass.setText("Đổi mật khẩu cá nhân");
            btnChangePass.setOnClickListener(v -> showChangeOwnPasswordDialog());
            root.addView(btnChangePass);

            if (isSuper) {
                Button btnCreateStaff = new Button(this);
                btnCreateStaff.setText("Tạo tài khoản nhân sự mới");
                btnCreateStaff.setOnClickListener(v -> showCreateStaffAccountDialog());
                root.addView(btnCreateStaff);
            }

            ScrollView sv = new ScrollView(this);
            sv.addView(root);
            AlertDialog staffDlg = new AlertDialog.Builder(this)
                    .setTitle("Quản lý Nhân sự & Bảo mật")
                    .setView(sv)
                    .setPositiveButton("Đóng", null)
                    .create();
            if (isSuper) {
                for (int idx = 0; idx < root.getChildCount(); idx++) {
                    View child = root.getChildAt(idx);
                    if (child instanceof Button && "Tạo tài khoản nhân sự mới".equals(((Button) child).getText().toString())) {
                        child.setOnClickListener(v -> showCreateStaffAccountDialog(() -> {
                            staffDlg.dismiss();
                            showStaffAccountsDialog();
                        }));
                    }
                }
            }
            staffDlg.show();
        });
    }

    private void showChangeOwnPasswordDialog() {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (18 * getResources().getDisplayMetrics().density);
        container.setPadding(pad, pad / 2, pad, 0);
        EditText etOld = createCardDialogInput("Mật khẩu hiện tại", "");
        etOld.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        EditText etNew = createCardDialogInput("Mật khẩu mới (>= 6 ký tự)", "");
        etNew.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        container.addView(etOld);
        container.addView(etNew);

        AlertDialog dlg = new AlertDialog.Builder(this)
                .setTitle("Đổi mật khẩu cá nhân")
                .setView(container)
                .setPositiveButton("Cập nhật", null)
                .setNegativeButton("Hủy", null)
                .create();
        dlg.setOnShowListener(d -> dlg.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String oldP = etOld.getText().toString();
            String newP = etNew.getText().toString();
            if (newP.length() < 6) {
                Toast.makeText(this, "Mật khẩu mới tối thiểu 6 ký tự!", Toast.LENGTH_SHORT).show();
                return;
            }
            dlg.dismiss();
            ApduThreadPool.getInstance().execute(
                    () -> ApduClient.getInstance().changeAdminPassword(oldP, newP),
                    (res, m, t) -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (res.isUnauthorized()) {
                            redirectToAdminLogin("Phiên quản trị đã hết hạn. Vui lòng đăng nhập lại.");
                            return;
                        }
                        if (res.isOk()) {
                            Toast.makeText(this, "Đổi mật khẩu thành công!", Toast.LENGTH_SHORT).show();
                        } else {
                            Toast.makeText(this, res.extractMessage("Đổi mật khẩu thất bại"), Toast.LENGTH_LONG).show();
                        }
                    });
        }));
        dlg.show();
    }

    private void showCreateStaffAccountDialog() {
        showCreateStaffAccountDialog(null);
    }

    private void showCreateStaffAccountDialog(Runnable onCreated) {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (18 * getResources().getDisplayMetrics().density);
        container.setPadding(pad, pad / 2, pad, 0);
        EditText etUser = createCardDialogInput("Tên đăng nhập", "");
        EditText etPass = createCardDialogInput("Mật khẩu (>= 6 ký tự)", "");
        etPass.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        EditText etName = createCardDialogInput("Họ tên hiển thị", "");
        Spinner spRole = new Spinner(this);
        String[] roles = new String[]{"CARD_ADMIN", "LECTURER", "LIBRARIAN", "SUPER_ADMIN"};
        spRole.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, roles));
        container.addView(etUser);
        container.addView(etPass);
        container.addView(etName);
        container.addView(spRole);

        AlertDialog dlg = new AlertDialog.Builder(this)
                .setTitle("Tạo tài khoản nhân sự mới")
                .setView(container)
                .setPositiveButton("Tạo tài khoản", null)
                .setNegativeButton("Hủy", null)
                .create();
        dlg.setOnShowListener(d -> dlg.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String u = etUser.getText().toString().trim();
            String p = etPass.getText().toString();
            String fn = etName.getText().toString().trim();
            String r = spRole.getSelectedItem() != null ? spRole.getSelectedItem().toString() : "CARD_ADMIN";
            if (u.length() < 3 || p.length() < 6 || fn.isEmpty()) {
                Toast.makeText(this, "Kiểm tra lại thông tin tài khoản!", Toast.LENGTH_SHORT).show();
                return;
            }
            dlg.dismiss();
            ApduThreadPool.getInstance().execute(
                    () -> ApduClient.getInstance().createAdminAccount(u, p, fn, r),
                    (res, m, t) -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (res.isUnauthorized()) {
                            redirectToAdminLogin("Phiên quản trị đã hết hạn. Vui lòng đăng nhập lại.");
                            return;
                        }
                        if (res.isOk()) {
                            Toast.makeText(this, "Đã tạo tài khoản " + u + " (" + r + ")!", Toast.LENGTH_SHORT).show();
                            if (onCreated != null) onCreated.run();
                        } else {
                            Toast.makeText(this, res.extractMessage("Không tạo được tài khoản"), Toast.LENGTH_LONG).show();
                        }
                    });
        }));
        dlg.show();
    }

    private void verifyScannedIdentityQr(String qrRaw) {
        setCardActionStatus("Đang xác thực chữ ký RSA-1024 QR định danh...", true);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().verifyIdentityQrOnServer(qrRaw),
                (res, m, t) -> {
                    if (isFinishing() || isDestroyed()) return;
                    if (res.isUnauthorized()) {
                        redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                        return;
                    }
                    if (res.body == null || res.body.isEmpty()) {
                        String msg = res.extractMessage("Lỗi kết nối máy chủ xác thực QR");
                        setCardActionStatus("❌ " + msg, false);
                        Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
                        return;
                    }
                    try {
                        JsonObject o = JsonParser.parseString(res.body).getAsJsonObject();
                        boolean valid = getBool(o, "valid", false);
                        String st = getStr(o, "status", "");
                        String msg = getStr(o, "message", "");
                        String sid = getStr(o, "studentId", "");
                        String name = getStr(o, "fullName", "");
                        String serial = getStr(o, "cardSerial", "");
                        String cardStatus = getStr(o, "cardStatus", st);

                        setCardActionStatus((valid ? "✓ " : "❌ ") + msg, valid);
                        new AlertDialog.Builder(this)
                                .setTitle(valid ? "✓ THẺ SINH VIÊN HỢP LỆ" : "⚠ CẢNH BÁO XÁC THỰC (" + st + ")")
                                .setMessage("Trạng thái: " + cardStatus
                                        + (sid.isEmpty() ? "" : "\nMSSV: " + sid)
                                        + (name.isEmpty() ? "" : "\nHọ tên: " + name)
                                        + (serial.isEmpty() ? "" : "\nSerial: " + serial)
                                        + "\n\n" + msg)
                                .setPositiveButton("Đóng", null)
                                .show();
                    } catch (Exception e) {
                        Toast.makeText(this, "Phản hồi xác thực không hợp lệ!", Toast.LENGTH_SHORT).show();
                    }
                });
    }

    private String formatUnixTs(long tsSec) {
        if (tsSec <= 0) return "--";
        return new SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.getDefault()).format(new Date(tsSec * 1000L));
    }

    private static String safeStr(String s) { return s != null ? s : ""; }

    private static String getStr(JsonObject o, String k, String def) {
        return (o != null && o.has(k) && !o.get(k).isJsonNull()) ? o.get(k).getAsString() : def;
    }

    private static int getInt(JsonObject o, String k, int def) {
        try { return (o != null && o.has(k) && !o.get(k).isJsonNull()) ? o.get(k).getAsInt() : def; }
        catch (Exception e) { return def; }
    }

    private static long getLong(JsonObject o, String k, long def) {
        try { return (o != null && o.has(k) && !o.get(k).isJsonNull()) ? o.get(k).getAsLong() : def; }
        catch (Exception e) { return def; }
    }

    private static boolean getBool(JsonObject o, String k, boolean def) {
        try { return (o != null && o.has(k) && !o.get(k).isJsonNull()) ? o.get(k).getAsBoolean() : def; }
        catch (Exception e) { return def; }
    }

    private void showCounterTopUpDialog(StudentCardRecord item) {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (20 * density);
        container.setPadding(pad, (int) (12 * density), pad, 0);

        TextView tvCurrentBal = new TextView(this);
        tvCurrentBal.setText("Số dư hiện tại: " + String.format(Locale.US, "%,d đ", item.getWalletBalance())
                + "\nHạn mức tối đa ví: 50.000.000 đ");
        tvCurrentBal.setTextSize(13f);
        tvCurrentBal.setTextColor(0xFF0F172A);
        container.addView(tvCurrentBal);

        LinearLayout presetsRow = new LinearLayout(this);
        presetsRow.setOrientation(LinearLayout.HORIZONTAL);
        presetsRow.setPadding(0, (int) (10 * density), 0, (int) (8 * density));

        EditText etAmount = createCardDialogInput("Số tiền nạp (đ, bội số 1.000)", "100000");
        etAmount.setInputType(InputType.TYPE_CLASS_NUMBER);

        int[] presets = new int[]{50_000, 100_000, 200_000, 500_000};
        String[] presetLabels = new String[]{"50k", "100k", "200k", "500k"};
        for (int i = 0; i < presets.length; i++) {
            final int amt = presets[i];
            Button btnPreset = new Button(this);
            btnPreset.setText(presetLabels[i]);
            btnPreset.setTextSize(11f);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if (i > 0) lp.leftMargin = (int) (6 * density);
            btnPreset.setLayoutParams(lp);
            btnPreset.setOnClickListener(v -> etAmount.setText(String.valueOf(amt)));
            presetsRow.addView(btnPreset);
        }
        container.addView(presetsRow);
        container.addView(etAmount);

        EditText etNote = createCardDialogInput("Ghi chú thu ngân (tùy chọn)", "Nạp tiền mặt tại quầy quản trị");
        container.addView(etNote);

        EditText etWalletPin = createCardDialogInput("PIN ví của sinh viên (khi thẻ đặt trên đầu đọc)", "");
        etWalletPin.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        container.addView(etWalletPin);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Nạp tiền tại quầy • " + item.getStudentId())
                .setView(container)
                .setPositiveButton("Xác nhận nạp tiền", null)
                .setNegativeButton("Hủy", null)
                .create();

        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String raw = etAmount.getText().toString().trim();
            long amtLong;
            try {
                amtLong = Long.parseLong(raw);
            } catch (NumberFormatException e) {
                Toast.makeText(this, "Vui lòng nhập số tiền hợp lệ!", Toast.LENGTH_SHORT).show();
                return;
            }
            if (amtLong < 1000 || amtLong > 50_000_000L || amtLong % 1000L != 0) {
                Toast.makeText(this, "Số tiền nạp phải từ 1.000 đ và là bội số của 1.000 đ!", Toast.LENGTH_LONG).show();
                return;
            }
            if ((long) item.getWalletBalance() + amtLong > 50_000_000L) {
                Toast.makeText(this, "Số dư sau nạp vượt quá hạn mức 50.000.000 đ!", Toast.LENGTH_LONG).show();
                return;
            }
            String note = etNote.getText().toString().trim();
            dialog.dismiss();
            executeCounterTopUp(item, (int) amtLong, note, etWalletPin.getText().toString().trim());
        }));
        dialog.show();
    }

    private void executeCounterTopUp(StudentCardRecord item, int amount, String note, String walletPin) {
        setCardActionStatus("Đang nạp " + String.format(Locale.US, "%,d đ", amount)
                + " cho " + item.getStudentId() + "...", true);
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            return client.topUpCardOnServer(item.getStudentId(), amount, note, walletPin);
        }, (res, m, t) -> {
            if (isFinishing() || isDestroyed()) return;
            if (res.isUnauthorized()) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                return;
            }
            if (res.isOk()) {
                int balAfter = item.getWalletBalance() + amount;
                String txRef = "";
                try {
                    com.google.gson.JsonObject obj = com.google.gson.JsonParser.parseString(res.body).getAsJsonObject();
                    if (obj.has("balanceAfter")) balAfter = obj.get("balanceAfter").getAsInt();
                    if (obj.has("txRef")) txRef = obj.get("txRef").getAsString();
                } catch (Exception ignored) {
                }
                setCardActionStatus("✓ Đã nạp +" + String.format(Locale.US, "%,d đ", amount)
                        + " cho " + item.getStudentId()
                        + (txRef.isEmpty() ? "" : " (" + txRef + ")")
                        + ". Số dư mới: " + String.format(Locale.US, "%,d đ", balAfter), true);
                Toast.makeText(this, "Nạp tiền tại quầy thành công!", Toast.LENGTH_SHORT).show();
                loadCentralDatabaseFromServer();
            } else {
                String msg = res.extractMessage("Nạp tiền thất bại (Mã " + res.statusCode + ")");
                setCardActionStatus("❌ " + msg, false);
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            }
        });
    }

    /**
     * Edits the student identity fields, training score, lab access, and portrait,
     * writing them back to the selected card and Server SQLite.
     */
    private void showEditStudentInfoDialog(StudentCardRecord item) {
        pendingEditAvatarWebp = null;
        ScrollView scroll = new ScrollView(this);
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (20 * density);
        container.setPadding(pad, pad / 2, pad, (int) (8 * density));
        scroll.addView(container);

        LinearLayout avatarRow = new LinearLayout(this);
        avatarRow.setOrientation(LinearLayout.HORIZONTAL);
        avatarRow.setGravity(android.view.Gravity.CENTER_VERTICAL);
        avatarRow.setPadding(0, 0, 0, (int) (10 * density));

        ImageView ivPreview = new ImageView(this);
        int imgPx = (int) (56 * density);
        ivPreview.setLayoutParams(new LinearLayout.LayoutParams(imgPx, imgPx));
        ivPreview.setImageResource(R.drawable.ic_person);
        ivPreview.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        activeEditAvatarPreview = ivPreview;

        LinearLayout avatarMeta = new LinearLayout(this);
        avatarMeta.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams metaLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        metaLp.leftMargin = (int) (12 * density);
        avatarMeta.setLayoutParams(metaLp);

        TextView tvAvatarHint = new TextView(this);
        tvAvatarHint.setText("Giữ nguyên ảnh thẻ hiện tại (tối ưu WebP <= 8KB)");
        tvAvatarHint.setTextSize(11.5f);
        tvAvatarHint.setTextColor(0xFF64748B);
        activeEditAvatarHint = tvAvatarHint;

        Button btnPickPhoto = new Button(this);
        btnPickPhoto.setText("Chọn ảnh chân dung mới");
        btnPickPhoto.setTextSize(12f);
        btnPickPhoto.setOnClickListener(v -> pickEditAvatarLauncher.launch(new PickVisualMediaRequest.Builder()
                .setMediaType(ActivityResultContracts.PickVisualMedia.ImageOnly.INSTANCE)
                .build()));

        avatarMeta.addView(tvAvatarHint);
        avatarMeta.addView(btnPickPhoto);
        avatarRow.addView(ivPreview);
        avatarRow.addView(avatarMeta);
        container.addView(avatarRow);

        EditText etName = createCardDialogInput("Họ và tên", item.getFullName());
        EditText etDob = createCardDialogInput("Ngày sinh (dd/MM/yyyy)", item.getDob());
        etDob.setFocusable(false);
        etDob.setCursorVisible(false);
        etDob.setOnClickListener(v -> showDatePickerForInput(etDob));

        EditText etClass = createCardDialogInput("Lớp", item.getClassName());

        TextView tvDeptLabel = new TextView(this);
        tvDeptLabel.setText("Khoa / Viện");
        tvDeptLabel.setTextSize(12f);
        tvDeptLabel.setTextColor(0xFF64748B);
        tvDeptLabel.setPadding(0, (int) (6 * density), 0, 0);

        Spinner spDept = new Spinner(this);
        List<String> deptOptions = new ArrayList<>();
        int selectedDeptIdx = 0;
        for (int i = 0; i < DEPARTMENTS.length; i++) {
            deptOptions.add(DEPARTMENTS[i]);
            if (DEPARTMENTS[i].equalsIgnoreCase(item.getDepartment())) {
                selectedDeptIdx = i;
            }
        }
        if (item.getDepartment() != null && !item.getDepartment().trim().isEmpty()) {
            boolean found = false;
            for (String dOpt : deptOptions) {
                if (dOpt.equalsIgnoreCase(item.getDepartment().trim())) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                deptOptions.add(0, item.getDepartment().trim());
                selectedDeptIdx = 0;
            }
        }
        ArrayAdapter<String> spAdapter = new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_dropdown_item, deptOptions);
        spDept.setAdapter(spAdapter);
        spDept.setSelection(selectedDeptIdx);

        EditText etScore = createCardDialogInput("Điểm rèn luyện (0 - 100)",
                String.valueOf(item.getTrainingScore()));
        etScore.setInputType(InputType.TYPE_CLASS_NUMBER);

        CheckBox cbLabAccess = new CheckBox(this);
        cbLabAccess.setText("Cấp quyền vào Phòng Lab / Khu thực hành");
        cbLabAccess.setChecked(item.isLabAccessGranted());
        cbLabAccess.setPadding(0, (int) (8 * density), 0, 0);

        EditText etAdminPuk = createCardDialogInput("Mã PUK quản trị xác thực (8 chữ số)", "");
        etAdminPuk.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);

        container.addView(etName);
        container.addView(etDob);
        container.addView(etClass);
        container.addView(tvDeptLabel);
        container.addView(spDept);
        container.addView(etScore);
        container.addView(cbLabAccess);
        container.addView(etAdminPuk);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Sửa thông tin • " + item.getStudentId())
                .setView(scroll)
                .setPositiveButton("Lưu lên thẻ", null)
                .setNegativeButton("Hủy", null)
                .create();

        dialog.setOnDismissListener(d -> {
            activeEditAvatarPreview = null;
            activeEditAvatarHint = null;
        });

        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String fullName = etName.getText().toString().trim();
                    String dob = etDob.getText().toString().trim();
                    String className = etClass.getText().toString().trim();
                    String dept = spDept.getSelectedItem() != null
                            ? spDept.getSelectedItem().toString().trim() : "";

                    if (!validateCardInfoInputs(fullName, dob, className, dept)) {
                        return;
                    }
                    int score;
                    try {
                        score = Integer.parseInt(etScore.getText().toString().trim());
                    } catch (NumberFormatException e) {
                        Toast.makeText(this, "Điểm rèn luyện phải là số từ 0 đến 100!", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    if (score < 0 || score > 100) {
                        Toast.makeText(this, "Điểm rèn luyện phải trong khoảng 0 - 100!", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    String puk = etAdminPuk.getText().toString().trim();
                    if (!puk.matches("\\d{8}")) {
                        etAdminPuk.setError("Nhập đúng mã PUK 8 chữ số!");
                        return;
                    }
                    boolean labAccess = cbLabAccess.isChecked();
                    byte[] newAvatar = pendingEditAvatarWebp;
                    pendingEditAvatarWebp = null;
                    dialog.dismiss();
                    saveStudentInfoToCard(item, fullName, dob, className, dept, score, labAccess, newAvatar, puk);
                }));
        dialog.show();
    }

    private boolean validateCardInfoInputs(String fullName, String dob, String className, String dept) {
        if (fullName.length() < 2 || fullName.matches(".*\\d.*") || fullName.contains("|")) {
            Toast.makeText(this, "Họ tên không hợp lệ (tối thiểu 2 ký tự, không chứa số hoặc '|')!",
                    Toast.LENGTH_SHORT).show();
            return false;
        }
        if (!isValidDateOfBirth(dob)) {
            Toast.makeText(this, "Ngày sinh không hợp lệ (dd/MM/yyyy, độ tuổi 16-70)!",
                    Toast.LENGTH_SHORT).show();
            return false;
        }
        if (className.isEmpty() || className.contains("|")) {
            Toast.makeText(this, "Tên lớp không hợp lệ!", Toast.LENGTH_SHORT).show();
            return false;
        }
        if (dept.isEmpty() || dept.contains("|")) {
            Toast.makeText(this, "Khoa / Viện không hợp lệ!", Toast.LENGTH_SHORT).show();
            return false;
        }
        return true;
    }

    /**
     * Mounts the selected virtual card, authenticates via PUK admin session (INS 0x12 P1=0x02)
     * without requiring the student's PIN, writes encrypted profile (INS 0x20), and syncs to SQLite.
     */
    private void saveStudentInfoToCard(StudentCardRecord original, String fullName, String dob,
                                       String className, String dept, int trainingScore,
                                       boolean labAccessGranted, byte[] newAvatarWebp, String puk) {
        setCardActionStatus("Đang nạp thẻ " + original.getStudentId() + " và mở phiên PUK quản trị...", true);
        final String infoUtf8 = original.getStudentId() + "|" + fullName + "|" + dob
                + "|" + className + "|" + dept;

        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            String currentlyActive = client.fetchActiveReaderStudentId();
            if (!original.getStudentId().equalsIgnoreCase(currentlyActive)) {
                ApduClient.HttpJsonResult actRes = client.activateVirtualCardWithResult(
                        original.getStudentId(), original.toPipeDelimitedString(), "");
                if (!actRes.isOk() && !actRes.isNetworkError()) {
                    return new CardInfoUpdateResult(false, null, null, actRes.statusCode,
                            actRes.extractMessage("Không có quyền thao tác thẻ"));
                }
            }
            CardResponse selCampus = client.selectCampusApplet();
            if (!selCampus.isSuccess()) {
                return new CardInfoUpdateResult(false, selCampus, null, 200,
                        "Không chọn được SmartCampusApplet (SW=" + selCampus.getSwHex() + ")");
            }

            CardResponse adminAuth = client.openPukAdminSession(puk);
            if (!adminAuth.isSuccess()) {
                String pukErr = formatPukFailureMessage(adminAuth);
                return new CardInfoUpdateResult(false, adminAuth, null, 200, pukErr);
            }

            CardResponse writeResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_SET_STUDENT_INFO, (byte) 0x00, (byte) 0x00,
                    infoUtf8.getBytes(StandardCharsets.UTF_8));
            if (!writeResp.isSuccess()) {
                return new CardInfoUpdateResult(false, writeResp, null, 200, null);
            }

            if (newAvatarWebp != null && newAvatarWebp.length > 0) {
                int packets = client.uploadAvatarInChunks(newAvatarWebp);
                if (packets < 0) {
                    return new CardInfoUpdateResult(false, writeResp, null, 200,
                            "Ghi ảnh chân dung mới lên thẻ thất bại");
                }
            }

            StudentCardRecord updated = new StudentCardRecord(original.getStudentId(), fullName,
                    dob, className, dept, "", original.isCardLocked(),
                    trainingScore, original.getAttendanceCount());
            updated.setPublicKeyModulusHex(original.getPublicKeyModulusHex());
            updated.setPublicKeyExponentHex(original.getPublicKeyExponentHex());
            updated.setWalletPublicKeyModulusHex(original.getWalletPublicKeyModulusHex());
            updated.setWalletPublicKeyExponentHex(original.getWalletPublicKeyExponentHex());
            updated.setRawAesCiphertextHex(original.getRawAesCiphertextHex());
            updated.setWalletBalance(original.getWalletBalance());
            updated.setLabAccessGranted(labAccessGranted);
            updated.setCardSerial(original.getCardSerial());
            updated.setCardStatus(original.getCardStatus());
            updated.setIssuedAt(original.getIssuedAt());
            updated.setExpiresAt(original.getExpiresAt());
            ApduClient.HttpJsonResult syncRes = client.syncCardToServerDbWithResult(updated);
            if (!syncRes.isOk()) {
                return new CardInfoUpdateResult(false, writeResp, null, syncRes.statusCode,
                        syncRes.extractMessage("Lưu lên máy chủ CSDL thất bại"));
            }
            return new CardInfoUpdateResult(true, writeResp, updated, syncRes.statusCode, null);
        }, (result, mainBlockedMs, totalMs) -> {
            if (isFinishing() || isDestroyed()) return;
            if (result.httpStatus == 401) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn. Vui lòng đăng nhập lại.");
                return;
            }
            if (result.success) {
                setCardActionStatus("✓ Đã cập nhật thông tin thẻ " + original.getStudentId()
                        + " trên chip và CSDL trung tâm.", true);
                Toast.makeText(this, "Đã lưu thông tin sinh viên lên thẻ!",
                        Toast.LENGTH_SHORT).show();
                loadCentralDatabaseFromServer();
            } else if (result.errorMessage != null) {
                setCardActionStatus("❌ " + result.errorMessage, false);
                Toast.makeText(this, result.errorMessage, Toast.LENGTH_LONG).show();
            } else {
                String sw = result.response != null ? result.response.getSwHex() : "----";
                setCardActionStatus("❌ Ghi thông tin thất bại (SW=" + sw
                        + "). Kiểm tra thẻ đang khóa hoặc PIN đã thay đổi.", false);
                Toast.makeText(this, "Không ghi được thông tin lên thẻ!",
                        Toast.LENGTH_SHORT).show();
            }
        });
    }

    /**
     * Asks for the 8-digit Admin PUK before locking or unlocking the selected card.
     */
    private void promptPukDialog(StudentCardRecord item, boolean lock) {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        container.setPadding(pad, pad / 2, pad, 0);

        TextView hint = new TextView(this);
        hint.setText(lock
                ? "Nhập PUK quản trị để khóa thẻ. Sau khi khóa, mọi thao tác PIN đều bị từ chối."
                : "Nhập PUK quản trị để mở thẻ. PIN sẽ được khôi phục về mặc định 123456.");
        hint.setTextSize(12f);
        hint.setTextColor(0xFF64748B);
        hint.setPadding(0, 0, 0, (int) (8 * getResources().getDisplayMetrics().density));

        EditText etPuk = createCardDialogInput("Mã PUK quản trị (8 chữ số)", "");
        etPuk.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        container.addView(hint);
        container.addView(etPuk);

        String actionLabel = lock ? "Khóa thẻ" : "Mở thẻ";
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(actionLabel + " • " + item.getStudentId())
                .setView(container)
                .setPositiveButton(actionLabel, null)
                .setNegativeButton("Hủy", null)
                .create();

        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String puk = etPuk.getText().toString().trim();
                    if (puk.length() != 8 || !puk.matches("\\d{8}")) {
                        etPuk.setError("Mã PUK phải gồm đúng 8 chữ số!");
                        return;
                    }
                    dialog.dismiss();
                    executePukAction(item, puk, lock);
                }));
        dialog.show();
    }

    /**
     * Mounts the target card and sends INS 0x12 with P1=01 (lock) or P1=00 (unlock),
     * then persists the new lock state in Server SQLite.
     */
    private void executePukAction(StudentCardRecord item, String puk, boolean lock) {
        setCardActionStatus((lock ? "Đang khóa thẻ " : "Đang mở thẻ ")
                + item.getStudentId() + " bằng PUK quản trị...", true);
        final String pin = resolveCardPin(item);

        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            // An outdated BridgeServer ignores P1 on INS 0x12 and would report a false success.
            if (client.fetchBridgeApiVersion() == 1) {
                return new PukActionResult(null, true, 200, null);
            }

            String currentlyActive = client.fetchActiveReaderStudentId();
            if (!item.getStudentId().equalsIgnoreCase(currentlyActive)) {
                ApduClient.HttpJsonResult actRes = client.activateVirtualCardWithResult(
                        item.getStudentId(), item.toPipeDelimitedString(), "");
                if (!actRes.isOk() && !actRes.isNetworkError()) {
                    return new PukActionResult(null, false, actRes.statusCode,
                            actRes.extractMessage("Không có quyền thao tác thẻ"));
                }
            }
            CardResponse selCampus = client.selectCampusApplet();
            if (!selCampus.isSuccess()) {
                return new PukActionResult(selCampus, false, 200,
                        "Không chọn được SmartCampusApplet (SW=" + selCampus.getSwHex() + ")");
            }

            CardResponse resp = client.sendPukAdminAction(puk, lock);
            if (resp.isSuccess()) {
                // Apply PUK lock/unlock symmetrically to the independent BankWalletApplet
                CardResponse selWallet = client.selectWalletApplet();
                if (!selWallet.isSuccess()) {
                    client.syncPukLockStateOnServer(item.getStudentId(), lock);
                    return new PukActionResult(selWallet, false, 200,
                            "Đã cập nhật SmartCampusApplet & CSDL, nhưng không chọn được BankWalletApplet (SW="
                                    + selWallet.getSwHex() + "). Vui lòng dùng 'Mở khóa Ví riêng'.");
                }
                CardResponse walletResp = client.sendPukAdminAction(puk, lock);
                CardResponse selCampusBack = client.selectCampusApplet();
                if (!walletResp.isSuccess()) {
                    client.syncPukLockStateOnServer(item.getStudentId(), lock);
                    return new PukActionResult(walletResp, false, 200,
                            "Đã " + (lock ? "khóa" : "mở") + " SmartCampusApplet & đồng bộ CSDL, NHƯNG BankWalletApplet thất bại ("
                                    + formatPukFailureMessage(walletResp) + "). Vui lòng dùng 'Mở khóa Ví riêng'.");
                }
                if (!selCampusBack.isSuccess()) {
                    client.syncPukLockStateOnServer(item.getStudentId(), lock);
                    return new PukActionResult(selCampusBack, false, 200,
                            "Đã mở cả hai applet & đồng bộ CSDL, nhưng không chọn lại được SmartCampusApplet (SW="
                                    + selCampusBack.getSwHex() + ").");
                }

                ApduClient.HttpJsonResult syncRes = client.syncPukLockStateOnServer(item.getStudentId(), lock);
                if (!syncRes.isOk()) {
                    return new PukActionResult(resp, false, syncRes.statusCode,
                            syncRes.extractMessage("Không thể đồng bộ trạng thái thẻ lên máy chủ"));
                }
                return new PukActionResult(resp, false, syncRes.statusCode, null);
            }
            return new PukActionResult(resp, false, 200, null);
        }, (result, mainBlockedMs, totalMs) -> {
            if (isFinishing() || isDestroyed()) return;
            if (result.httpStatus == 401) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn. Vui lòng đăng nhập lại.");
                return;
            }
            if (result.outdatedServer) {
                setCardActionStatus("⚠ BridgeServer đang chạy bản cũ (chưa hỗ trợ khóa thẻ bằng PUK). "
                        + "Hãy dừng và chạy lại bridge-server/start-bridge-server.bat rồi thử lại.", false);
                Toast.makeText(this, "BridgeServer cần được khởi động lại để cập nhật!",
                        Toast.LENGTH_LONG).show();
                return;
            }
            if (result.errorMessage != null) {
                setCardActionStatus("❌ " + result.errorMessage, false);
                Toast.makeText(this, result.errorMessage, Toast.LENGTH_LONG).show();
                if (result.errorMessage.contains("CSDL")) {
                    loadCentralDatabaseFromServer();
                }
                return;
            }

            CardResponse resp = result.response;
            if (resp != null && resp.isSuccess()) {
                setCardActionStatus((lock ? "✓ Đã khóa thẻ " : "✓ Đã mở thẻ ")
                        + item.getStudentId() + " bằng PUK quản trị."
                        + (lock ? "" : " PIN được khôi phục về 123456."), true);
                Toast.makeText(this, lock ? "Đã khóa thẻ!" : "Đã mở khóa thẻ!",
                        Toast.LENGTH_SHORT).show();
                loadCentralDatabaseFromServer();
            } else {
                String err = formatPukFailureMessage(resp);
                setCardActionStatus("❌ " + err, false);
                Toast.makeText(this, err, Toast.LENGTH_LONG).show();
            }
        });
    }

    private String formatPukFailureMessage(CardResponse resp) {
        if (resp == null) return "Không nhận được phản hồi từ thẻ.";
        int sw = resp.getSw();
        if (sw == ApduCommands.SW_PUK_BLOCKED) {
            return "Mã PUK quản trị đã bị khóa vĩnh viễn do nhập sai 5 lần (SW=6984)!";
        }
        if ((sw & 0xFFF0) == ApduCommands.SW_PIN_TRIES_PREFIX) {
            int rem = sw & 0x0F;
            return "Sai mã PUK quản trị! Còn " + rem + " lần thử trước khi khóa PUK.";
        }
        if (sw == ApduCommands.SW_WRONG_PUK) {
            return "Mã PUK quản trị không đúng (SW=6300).";
        }
        return "Thao tác PUK thất bại (SW=" + resp.getSwHex() + ").";
    }

    private void promptWalletUnlockDialog(StudentCardRecord item) {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        container.setPadding(pad, pad / 2, pad, 0);

        TextView hint = new TextView(this);
        hint.setText("Chỉ mở khóa BankWalletApplet bằng PUK quản trị (khôi phục PIN Ví về 123456). PIN Thẻ sinh viên được giữ nguyên.");
        hint.setTextSize(12f);
        hint.setTextColor(0xFF64748B);
        hint.setPadding(0, 0, 0, (int) (8 * getResources().getDisplayMetrics().density));

        EditText etPuk = createCardDialogInput("Mã PUK quản trị (8 chữ số)", "");
        etPuk.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        container.addView(hint);
        container.addView(etPuk);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Mở khóa Ví riêng • " + item.getStudentId())
                .setView(container)
                .setPositiveButton("Mở khóa Ví", null)
                .setNegativeButton("Hủy", null)
                .create();

        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String puk = etPuk.getText().toString().trim();
                    if (!puk.matches("\\d{8}")) {
                        etPuk.setError("Mã PUK phải gồm đúng 8 chữ số!");
                        return;
                    }
                    dialog.dismiss();
                    executeWalletUnlockAction(item, puk);
                }));
        dialog.show();
    }

    private void executeWalletUnlockAction(StudentCardRecord item, String puk) {
        setCardActionStatus("Đang mở khóa BankWalletApplet cho " + item.getStudentId() + "...", true);
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            String currentlyActive = client.fetchActiveReaderStudentId();
            if (!item.getStudentId().equalsIgnoreCase(currentlyActive)) {
                ApduClient.HttpJsonResult actRes = client.activateVirtualCardWithResult(
                        item.getStudentId(), item.toPipeDelimitedString(), "");
                if (!actRes.isOk() && !actRes.isNetworkError()) {
                    return new PukActionResult(null, false, actRes.statusCode,
                            actRes.extractMessage("Không có quyền thao tác thẻ"));
                }
            }
            CardResponse wResp = client.unlockWalletOnlyWithPuk(puk);
            return new PukActionResult(wResp, false, 200, null);
        }, (result, mainBlockedMs, totalMs) -> {
            if (isFinishing() || isDestroyed()) return;
            if (result.httpStatus == 401) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                return;
            }
            if (result.errorMessage != null) {
                setCardActionStatus("❌ " + result.errorMessage, false);
                Toast.makeText(this, result.errorMessage, Toast.LENGTH_LONG).show();
                if (result.errorMessage.contains("CSDL")) {
                    loadCentralDatabaseFromServer();
                }
                return;
            }
            CardResponse resp = result.response;
            if (resp != null && resp.isSuccess()) {
                setCardActionStatus("✓ Đã mở khóa Ví riêng cho " + item.getStudentId()
                        + " (PIN Ví về 123456; PIN Thẻ SV giữ nguyên).", true);
                Toast.makeText(this, "Đã mở khóa BankWalletApplet!", Toast.LENGTH_SHORT).show();
            } else {
                String err = formatPukFailureMessage(resp);
                setCardActionStatus("❌ " + err, false);
                Toast.makeText(this, err, Toast.LENGTH_LONG).show();
            }
        });
    }

    private void showRevokeCardDialog(StudentCardRecord item) {
        String[] reasons = new String[]{"Mất thẻ", "Hỏng chip vật lý", "Thôi học / Tốt nghiệp", "Nghi ngờ giả mạo / Khác"};
        final int[] selected = new int[]{0};
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (20 * getResources().getDisplayMetrics().density);
        container.setPadding(pad, pad / 2, pad, 0);

        EditText etCustom = createCardDialogInput("Ghi chú lý do thu hồi", reasons[0]);
        container.addView(etCustom);

        new AlertDialog.Builder(this)
                .setTitle("Thu hồi thẻ • " + item.getStudentId())
                .setSingleChoiceItems(reasons, 0, (d, which) -> {
                    selected[0] = which;
                    etCustom.setText(reasons[which]);
                })
                .setView(container)
                .setPositiveButton("Xác nhận thu hồi", (d, w) -> {
                    String reason = etCustom.getText().toString().trim();
                    if (reason.isEmpty()) reason = reasons[selected[0]];
                    executeRevokeCard(item, reason);
                })
                .setNegativeButton("Hủy", null)
                .show();
    }

    private void executeRevokeCard(StudentCardRecord item, String reason) {
        setCardActionStatus("Đang thu hồi thẻ " + item.getStudentId() + "...", true);
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            return client.revokeCardOnServer(item.getStudentId(), reason);
        }, (res, m, t) -> {
            if (isFinishing() || isDestroyed()) return;
            if (res.isUnauthorized()) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                return;
            }
            if (res.isOk()) {
                setCardActionStatus("✓ Đã thu hồi thẻ " + item.getStudentId()
                        + " (" + reason + "). Lịch sử học vụ và số dư ví vẫn được giữ nguyên.", true);
                Toast.makeText(this, "Đã thu hồi thẻ " + item.getStudentId(), Toast.LENGTH_SHORT).show();
                loadCentralDatabaseFromServer();
            } else {
                String msg = res.extractMessage("Thu hồi thẻ thất bại (Mã " + res.statusCode + ")");
                setCardActionStatus("❌ " + msg, false);
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            }
        });
    }

    private void showReissueCardDialog(StudentCardRecord item) {
        new AlertDialog.Builder(this)
                .setTitle("Cấp lại thẻ mới • " + item.getStudentId())
                .setMessage("Thao tác này sẽ:\n"
                        + "• Cấp số Serial thẻ mới và đặt trạng thái Hoạt động\n"
                        + "• Sinh lại cặp khóa RSA-1024 mới trên cả 2 applet\n"
                        + "• Khôi phục PIN mặc định 123456 (bắt buộc đổi PIN khi đăng nhập)\n"
                        + "• Giữ nguyên số dư ví (" + String.format(Locale.US, "%,d", item.getWalletBalance()) + " đ) và toàn bộ lịch sử học vụ.")
                .setPositiveButton("Cấp lại thẻ", (d, w) -> executeReissueCard(item))
                .setNegativeButton("Hủy", null)
                .show();
    }

    private void executeReissueCard(StudentCardRecord item) {
        setCardActionStatus("Đang cấp lại thẻ mới cho " + item.getStudentId() + "...", true);
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            ApduClient.HttpJsonResult actRes = client.activateBlankCardForReissue(
                    item.getStudentId(), item.toPipeDelimitedString(), "123456");
            if (!actRes.isOk()) {
                return new ReissueOutcome(false, actRes.statusCode,
                        actRes.extractMessage("Không thể nạp phôi thẻ cấp lại (Mã " + actRes.statusCode + ")"), "");
            }

            CardResponse selCampus = client.selectCampusApplet();
            if (!selCampus.isSuccess()) {
                return new ReissueOutcome(false, 200, "Không chọn được SmartCampusApplet (SW=" + selCampus.getSwHex() + ")", "");
            }
            CardResponse pinResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, "123456".getBytes(StandardCharsets.UTF_8));
            if (!pinResp.isSuccess()) {
                return new ReissueOutcome(false, 200, "Xác thực PIN thẻ mới thất bại (SW=" + pinResp.getSwHex() + ")", "");
            }

            byte[] utf8Info = item.toPipeDelimitedString().getBytes(StandardCharsets.UTF_8);
            CardResponse infoResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_SET_STUDENT_INFO,
                    (byte) 0x00, (byte) 0x00, utf8Info);
            if (!infoResp.isSuccess()) {
                return new ReissueOutcome(false, 200, "Ghi hồ sơ lên phôi thẻ mới thất bại (SW=" + infoResp.getSwHex() + ")", "");
            }

            CardResponse modResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GEN_RSA_KEYPAIR, (byte) 0x00, null);
            CardResponse expResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_EXPONENT, (byte) 0x00, null);
            if (!modResp.isSuccess() || !expResp.isSuccess()) {
                return new ReissueOutcome(false, 200, "Sinh khóa RSA-1024 trên SmartCampusApplet thất bại", "");
            }

            CardResponse selWallet = client.selectWalletApplet();
            if (!selWallet.isSuccess()) {
                return new ReissueOutcome(false, 200, "Không chọn được BankWalletApplet (SW=" + selWallet.getSwHex() + ")", "");
            }
            CardResponse walletPinResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, "123456".getBytes(StandardCharsets.UTF_8));
            if (!walletPinResp.isSuccess()) {
                return new ReissueOutcome(false, 200, "Xác thực PIN ví khởi tạo thất bại (SW=" + walletPinResp.getSwHex() + ")", "");
            }
            CardResponse wModResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GEN_RSA_KEYPAIR, (byte) 0x00, null);
            CardResponse wExpResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_EXPONENT, (byte) 0x00, null);
            if (!wModResp.isSuccess() || !wExpResp.isSuccess()) {
                return new ReissueOutcome(false, 200, "Sinh khóa RSA-1024 trên BankWalletApplet thất bại", "");
            }
            CardResponse selCampusBack = client.selectCampusApplet();
            if (!selCampusBack.isSuccess()) {
                return new ReissueOutcome(false, 200,
                        "Không chọn lại được SmartCampusApplet (SW=" + selCampusBack.getSwHex() + ")", "");
            }

            ApduClient.HttpJsonResult res = client.reissueCardOnServer(
                    item.getStudentId(),
                    ApduCommands.bytesToHex(modResp.getData()),
                    ApduCommands.bytesToHex(expResp.getData()),
                    ApduCommands.bytesToHex(wModResp.getData()),
                    ApduCommands.bytesToHex(wExpResp.getData())
            );
            if (!res.isOk()) {
                return new ReissueOutcome(false, res.statusCode,
                        res.extractMessage("Cấp lại thẻ trên máy chủ thất bại (Mã " + res.statusCode + ")"), "");
            }
            String serial = "";
            try {
                com.google.gson.JsonObject obj = com.google.gson.JsonParser.parseString(res.body).getAsJsonObject();
                if (obj.has("cardSerial")) serial = obj.get("cardSerial").getAsString();
            } catch (Exception ignored) {
            }
            return new ReissueOutcome(true, res.statusCode, "Cấp lại thẻ thành công", serial);
        }, (out, m, t) -> {
            if (isFinishing() || isDestroyed()) return;
            if (out.statusCode == 401) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                return;
            }
            if (out.success) {
                setCardActionStatus("✓ Đã cấp lại thẻ cho " + item.getStudentId()
                        + (out.cardSerial.isEmpty() ? "" : " • Serial mới: " + out.cardSerial), true);
                Toast.makeText(this, "Cấp lại thẻ mới thành công!", Toast.LENGTH_SHORT).show();
                loadCentralDatabaseFromServer();
            } else {
                setCardActionStatus("❌ " + out.message, false);
                Toast.makeText(this, out.message, Toast.LENGTH_LONG).show();
            }
        });
    }

    private static class ReissueOutcome {
        final boolean success;
        final int statusCode;
        final String message;
        final String cardSerial;

        ReissueOutcome(boolean success, int statusCode, String message, String cardSerial) {
            this.success = success;
            this.statusCode = statusCode;
            this.message = message;
            this.cardSerial = cardSerial;
        }
    }

    private static class PukActionResult {
        final CardResponse response;
        final boolean outdatedServer;
        final int httpStatus;
        final String errorMessage;

        PukActionResult(CardResponse response, boolean outdatedServer, int httpStatus, String errorMessage) {
            this.response = response;
            this.outdatedServer = outdatedServer;
            this.httpStatus = httpStatus;
            this.errorMessage = errorMessage;
        }
    }

    private static class CardInfoUpdateResult {
        final boolean success;
        final CardResponse response;
        final StudentCardRecord updated;
        final int httpStatus;
        final String errorMessage;

        CardInfoUpdateResult(boolean success, CardResponse response, StudentCardRecord updated,
                             int httpStatus, String errorMessage) {
            this.success = success;
            this.response = response;
            this.updated = updated;
            this.httpStatus = httpStatus;
            this.errorMessage = errorMessage;
        }
    }

    private String initialBadge(String fullName) {
        if (fullName == null || fullName.trim().isEmpty()) {
            return "SV";
        }
        String[] parts = fullName.trim().split("\\s+");
        if (parts.length >= 2) {
            return ("" + parts[0].charAt(0) + parts[parts.length - 1].charAt(0)).toUpperCase();
        }
        return fullName.substring(0, Math.min(2, fullName.length())).toUpperCase();
    }

    private static class ServerDbSnapshot {
        final List<StudentCardRecord> cards;
        final List<AttendanceRecord> attendance;
        final List<BookLoanRecord> books;

        ServerDbSnapshot(List<StudentCardRecord> cards, List<AttendanceRecord> attendance, List<BookLoanRecord> books) {
            this.cards = cards;
            this.attendance = attendance;
            this.books = books;
        }
    }

    private class IssuedCardAdapter extends RecyclerView.Adapter<IssuedCardAdapter.ViewHolder> {

        @NonNull
        @Override
        public ViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext())
                    .inflate(R.layout.item_issued_card, parent, false);
            return new ViewHolder(v);
        }

        @Override
        public void onBindViewHolder(@NonNull ViewHolder holder, int position) {
            StudentCardRecord item = issuedCards.get(position);
            holder.tvAvatar.setText(initialBadge(item.getFullName()));
            holder.tvTitle.setText(item.getFullName());
            String serialPart = (item.getCardSerial() != null && !item.getCardSerial().isEmpty())
                    ? (" • " + item.getCardSerial()) : "";
            holder.tvSub.setText("MSSV " + item.getStudentId() + " • Lớp " + item.getClassName()
                    + serialPart + "\nVí: " + String.format(Locale.US, "%,d đ", item.getWalletBalance())
                    + " • " + item.getDepartment());

            String status = item.getEffectiveStatus();
            if ("REVOKED".equals(status)) {
                holder.tvStatus.setText("Đã thu hồi");
                holder.tvStatus.setTextColor(0xFFDC2626);
                holder.tvStatus.setBackgroundResource(R.drawable.bg_pill_red);
            } else if ("EXPIRED".equals(status)) {
                holder.tvStatus.setText("Hết hạn");
                holder.tvStatus.setTextColor(0xFF475569);
                holder.tvStatus.setBackgroundResource(R.drawable.bg_soft_panel);
            } else if ("PIN_LOCKED".equals(status) || item.isCardLocked()) {
                holder.tvStatus.setText("Đang khóa PIN");
                holder.tvStatus.setTextColor(0xFFD97706);
                holder.tvStatus.setBackgroundResource(R.drawable.bg_pill_amber);
            } else {
                holder.tvStatus.setText("Hoạt động");
                holder.tvStatus.setTextColor(0xFF059669);
                holder.tvStatus.setBackgroundResource(R.drawable.bg_pill_green);
            }

            holder.itemView.setOnClickListener(v -> showCardActionsDialog(item));
            if (holder.tvActiveBadge != null) {
                boolean isActiveOnReader = item.getStudentId() != null
                        && item.getStudentId().equalsIgnoreCase(activeReaderStudentId);
                holder.tvActiveBadge.setVisibility(isActiveOnReader ? View.VISIBLE : View.GONE);
            }
        }

        @Override
        public int getItemCount() {
            return issuedCards.size();
        }

        class ViewHolder extends RecyclerView.ViewHolder {
            final TextView tvAvatar;
            final TextView tvTitle;
            final TextView tvSub;
            final TextView tvStatus;
            final TextView tvActiveBadge;

            ViewHolder(@NonNull View itemView) {
                super(itemView);
                tvAvatar = itemView.findViewById(R.id.tvItemAvatarInitials);
                tvTitle = itemView.findViewById(R.id.tvItemStudentTitle);
                tvSub = itemView.findViewById(R.id.tvItemStudentSub);
                tvStatus = itemView.findViewById(R.id.tvItemCardStatus);
                tvActiveBadge = itemView.findViewById(R.id.tvItemActiveReaderBadge);
            }
        }
    }
}
