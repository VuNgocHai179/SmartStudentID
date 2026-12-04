package com.example.smartstudentid.ui.admin;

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
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.PickVisualMediaRequest;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.DrawableRes;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.core.content.ContextCompat;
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
import com.example.smartstudentid.security.CardPin;
import com.example.smartstudentid.security.BaseSecureActivity;
import com.example.smartstudentid.security.EncryptedCacheManager;
import com.example.smartstudentid.ui.student.QrScannerActivity;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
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
 * 3. Card Action Sheet: Tapping an issued card opens the actions its status allows. The card is mounted
 *    on the reader automatically inside each action that needs the chip.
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
    private View llCardActionBanner;
    private ImageView ivCardActionIcon;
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
    private TextView tvTotalCards;
    private LinearLayout llStatusBar;
    private View btnFilterAll;
    /** Overview tiles, indexed by {@link AdminCardStatus#ordinal()}. */
    private final MaterialCardView[] statusTiles = new MaterialCardView[AdminCardStatus.values().length];
    /** Status the list is limited to; null shows every card. */
    private AdminCardStatus activeStatusFilter;
    private View llListState;
    private boolean cardsLoading = true;
    private String cardsLoadError;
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
        llCardActionBanner = findViewById(R.id.llCardActionBanner);
        ivCardActionIcon = findViewById(R.id.ivCardActionIcon);
        tvCardActionStatus = findViewById(R.id.tvCardActionStatus);
        findViewById(R.id.btnCloseCardAction).setOnClickListener(v -> hideCardActionStatus());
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
            tvAdminIdentitySubtitle.setText(adm.getFullName() + " • " + AdminLabels.role(adm.getRole()));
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
                    hideCardActionStatus();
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
        tvTotalCards = findViewById(R.id.tvTotalCards);
        llStatusBar = findViewById(R.id.llStatusBar);
        llListState = findViewById(R.id.llListState);
        btnFilterAll = findViewById(R.id.btnFilterAll);
        btnFilterAll.setOnClickListener(v -> setStatusFilter(null));
        bindStatusTile(R.id.tileFilterActive, AdminCardStatus.ACTIVE);
        bindStatusTile(R.id.tileFilterLocked, AdminCardStatus.PIN_LOCKED);
        bindStatusTile(R.id.tileFilterRevoked, AdminCardStatus.REVOKED);
        bindStatusTile(R.id.tileFilterExpired, AdminCardStatus.EXPIRED);

        View btnScanIdentityQr = bindTool(R.id.btnScanIdentityQr, AdminUi.Tone.BLUE, R.drawable.ic_nav_qr, "Quét QR");
        View btnViewAuditLogs = bindTool(R.id.btnViewAuditLogs, AdminUi.Tone.VIOLET, R.drawable.ic_history, "Nhật ký");
        View btnManageStaff = bindTool(R.id.btnManageStaff, AdminUi.Tone.AMBER, R.drawable.ic_group, "Nhân sự");
        View btnRefreshCards = bindTool(R.id.btnRefreshCards, AdminUi.Tone.GREEN, R.drawable.ic_refresh, "Làm mới");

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
        updateOverview();
    }

    private void bindStatusTile(int tileId, AdminCardStatus status) {
        MaterialCardView tile = findViewById(tileId);
        ((TextView) tile.findViewById(R.id.tvStatLabel)).setText(status.label);
        tile.findViewById(R.id.vStatDot).setBackgroundTintList(
                ContextCompat.getColorStateList(this, status.markColor));
        tile.setOnClickListener(v -> setStatusFilter(activeStatusFilter == status ? null : status));
        statusTiles[status.ordinal()] = tile;
    }

    private View bindTool(int toolId, AdminUi.Tone tone, @DrawableRes int icon, String label) {
        View tool = findViewById(toolId);
        tool.findViewById(R.id.flToolTile).setBackgroundResource(tone.tile);
        ImageView iconView = tool.findViewById(R.id.ivToolIcon);
        iconView.setImageResource(icon);
        AdminUi.tint(iconView, tone.color);
        ((TextView) tool.findViewById(R.id.tvToolLabel)).setText(label);
        return tool;
    }

    private void setupRecyclerView() {
        rvIssuedCards.setLayoutManager(new LinearLayoutManager(this));
        rvIssuedCards.setHasFixedSize(false);
        rvIssuedCards.setVerticalScrollBarEnabled(false);
        adapter = new IssuedCardAdapter();
        rvIssuedCards.setAdapter(adapter);
        updateIssuedCardsCount();
    }

    private void setStatusFilter(AdminCardStatus status) {
        activeStatusFilter = status;
        updateOverview();
        applyCardFilters();
    }

    /** Counts per status, their shares in the bar, and which tile is the active filter. */
    private void updateOverview() {
        boolean known = !cardsLoading && cardsLoadError == null || !allIssuedCards.isEmpty();
        int[] counts = AdminCardStatus.count(allIssuedCards);
        tvTotalCards.setText(known ? String.valueOf(allIssuedCards.size()) : "–");
        btnFilterAll.setVisibility(activeStatusFilter != null ? View.VISIBLE : View.INVISIBLE);

        llStatusBar.removeAllViews();
        for (AdminCardStatus status : AdminCardStatus.values()) {
            int count = counts[status.ordinal()];
            boolean selected = status == activeStatusFilter;
            MaterialCardView tile = statusTiles[status.ordinal()];
            ((TextView) tile.findViewById(R.id.tvStatValue)).setText(known ? String.valueOf(count) : "–");
            tile.setCardBackgroundColor(getColor(selected ? R.color.brand_50 : R.color.slate_50));
            tile.setStrokeColor(getColor(selected ? R.color.brand_600 : R.color.slate_200));
            tile.setStrokeWidth(AdminUi.dp(this, selected ? 2 : 1));
            tile.setContentDescription(status.label + ": " + (known ? count + " thẻ" : "chưa có dữ liệu")
                    + (selected ? ", đang lọc" : ""));
            if (count > 0) addStatusBarSegment(status.markColor, count);
        }
        if (llStatusBar.getChildCount() == 0) addStatusBarSegment(R.color.slate_200, 1);
    }

    private void addStatusBarSegment(int color, int weight) {
        View segment = new View(this);
        android.graphics.drawable.GradientDrawable shape = new android.graphics.drawable.GradientDrawable();
        shape.setColor(getColor(color));
        shape.setCornerRadius(AdminUi.dp(this, 4));
        segment.setBackground(shape);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.MATCH_PARENT, weight);
        if (llStatusBar.getChildCount() > 0) lp.setMarginStart(AdminUi.dp(this, 2));
        llStatusBar.addView(segment, lp);
    }

    private void applyCardFilters() {
        issuedCards.clear();
        String q = searchQuery != null ? searchQuery.toLowerCase(Locale.ROOT) : "";
        for (StudentCardRecord rec : allIssuedCards) {
            if (activeStatusFilter != null && activeStatusFilter != AdminCardStatus.of(rec)) {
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
        updateListState();
    }

    /** Explains an empty list: still loading, server error, nothing issued yet, or nothing matches. */
    private void updateListState() {
        tvIssuedCardsCount.setVisibility(allIssuedCards.isEmpty() ? View.GONE : View.VISIBLE);
        if (!issuedCards.isEmpty()) {
            llListState.setVisibility(View.GONE);
            return;
        }
        if (cardsLoading && allIssuedCards.isEmpty()) {
            showListState(R.drawable.ic_cached, "Đang tải danh sách thẻ...", "", null, null);
        } else if (cardsLoadError != null) {
            showListState(R.drawable.ic_info, "Không tải được danh sách thẻ", cardsLoadError,
                    "Thử lại", this::loadCentralDatabaseFromServer);
        } else if (allIssuedCards.isEmpty()) {
            showListState(R.drawable.ic_nav_card, "Chưa có thẻ nào", "Phát hành thẻ đầu tiên cho sinh viên.",
                    "Tạo thẻ mới", () -> {
                        TabLayout.Tab tab = tabLayoutAdmin.getTabAt(1);
                        if (tab != null) tab.select();
                    });
        } else {
            showListState(R.drawable.ic_search, "Không có thẻ phù hợp",
                    "Thử từ khóa khác hoặc bỏ bộ lọc trạng thái.", "Xóa tìm kiếm và bộ lọc", () -> {
                        etSearchCards.setText("");
                        setStatusFilter(null);
                    });
        }
    }

    private void showListState(@DrawableRes int icon, String title, String subtitle, String action, Runnable onAction) {
        llListState.setVisibility(View.VISIBLE);
        ((ImageView) findViewById(R.id.ivListStateIcon)).setImageResource(icon);
        ((TextView) findViewById(R.id.tvListStateTitle)).setText(title);
        AdminUi.setTextOrHide(findViewById(R.id.tvListStateSub), subtitle);
        MaterialButton button = findViewById(R.id.btnListState);
        AdminUi.setTextOrHide(button, action);
        button.setOnClickListener(onAction == null ? null : v -> onAction.run());
    }

    /**
     * Fetches `cards` directly from the central Server SQLite (`smartcard.db`) with Bearer token auth.
     */
    private void loadCentralDatabaseFromServer() {
        cardsLoading = true;
        cardsLoadError = null;
        updateListState();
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
            cardsLoading = false;
            allIssuedCards.clear();
            if (result.cards == null) {
                cardsLoadError = result.errorMessage != null
                        ? result.errorMessage
                        : "Không kết nối được máy chủ. Vui lòng kiểm tra mạng rồi thử lại.";
                Toast.makeText(this, cardsLoadError, Toast.LENGTH_SHORT).show();
            } else {
                allIssuedCards.addAll(result.cards);
            }
            updateOverview();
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
                        activeEditAvatarHint.setText("Đã chọn ảnh mới");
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
        AdminUi.dialog(this)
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
            Toast.makeText(this, "Không mở được camera.", Toast.LENGTH_SHORT).show();
        }
    }

    /**
     * Downsamples and compresses the chosen portrait right away so issuing the card stays fast.
     */
    private void prepareIssueAvatar(Uri uri) {
        if (uri == null) return;
        issueAvatarProcessing = true;
        if (tvIssueCardLog != null) {
            setIssueLog("Đang xử lý ảnh...");
        }

        ApduThreadPool.getInstance().execute(
                () -> ImageOptimizer.decodeAndCompressAvatar(getApplicationContext(), uri),
                (webpBytes, mainBlockedMs, totalMs) -> {
                    issueAvatarProcessing = false;
                    if (isFinishing() || isDestroyed()) return;
                    if (webpBytes == null || webpBytes.length == 0) {
                        pendingIssueAvatarWebp = null;
                        if (tvIssueCardLog != null) {
                            setIssueLog("❌ Không đọc được ảnh đã chọn. Vui lòng chọn ảnh khác.");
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
                        tvIssueAvatarHint.setText("Đã chọn ảnh");
                    }
                    if (tvIssueCardLog != null) {
                        setIssueLog("✓ Ảnh đã sẵn sàng để ghi lên thẻ.");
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
            tvIssueAvatarHint.setText("Ảnh được tự thu nhỏ để ghi vừa lên thẻ");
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
            AdminUi.setFieldError(etIssueStudentId, "Vui lòng nhập Mã sinh viên!");
            etIssueStudentId.requestFocus();
            return;
        }
        if (!studentId.matches("^[a-zA-Z0-9_-]{4,20}$")) {
            AdminUi.setFieldError(etIssueStudentId, "Mã sinh viên phải từ 4-20 ký tự (chữ, số, gạch nối, không chứa ký tự đặc biệt)!");
            etIssueStudentId.requestFocus();
            return;
        }
        for (StudentCardRecord existing : allIssuedCards) {
            if (existing.getStudentId() != null && existing.getStudentId().equalsIgnoreCase(studentId)) {
                AdminUi.setFieldError(etIssueStudentId, "Mã sinh viên đã tồn tại! Hãy dùng chức năng Cấp lại thẻ nếu sinh viên làm mất/hỏng thẻ.");
                etIssueStudentId.requestFocus();
                return;
            }
        }

        // 2. Strict validation: Class Name
        if (className.isEmpty()) {
            AdminUi.setFieldError(etIssueClassName, "Vui lòng nhập Lớp!");
            etIssueClassName.requestFocus();
            return;
        }
        if (className.contains("|") || className.contains(";")) {
            AdminUi.setFieldError(etIssueClassName, "Tên lớp không hợp lệ!");
            etIssueClassName.requestFocus();
            return;
        }

        // 3. Strict validation: Full Name
        if (fullName.isEmpty()) {
            AdminUi.setFieldError(etIssueFullName, "Vui lòng nhập Họ và tên sinh viên!");
            etIssueFullName.requestFocus();
            return;
        }
        if (fullName.length() < 2 || fullName.contains("|") || fullName.matches(".*\\d.*")) {
            AdminUi.setFieldError(etIssueFullName, "Họ và tên không hợp lệ (không chứa số hoặc ký tự đặc biệt)!");
            etIssueFullName.requestFocus();
            return;
        }

        // 4. Strict validation: Date of Birth
        if (dob.isEmpty() || !isValidDateOfBirth(dob)) {
            AdminUi.setFieldError(etIssueDob, "Ngày sinh không hợp lệ! Vui lòng chọn ngày sinh chuẩn (dd/mm/yyyy, độ tuổi 16-70)");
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
                    AdminUi.setFieldError(etIssueInitialBalance, "Số dư phải từ 0 đến 50.000.000 đ (bội số 1.000 đ)!");
                    etIssueInitialBalance.requestFocus();
                    return;
                }
                initialBalance = (int) parsedBal;
            } catch (NumberFormatException e) {
                AdminUi.setFieldError(etIssueInitialBalance, "Số dư không hợp lệ!");
                etIssueInitialBalance.requestFocus();
                return;
            }
        }
        final int finalInitialBalance = initialBalance;

        setIssueLog("Đang phát hành thẻ...");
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
                        actRes.extractMessage("Không thể chuẩn bị phôi thẻ mới. Vui lòng thử lại."));
            }
            CardResponse selCampus = client.selectCampusApplet();
            if (!selCampus.isSuccess()) {
                return new IssueCardOutcome(false, 200,
                        selCampus.failureMessage("Không đọc được thẻ sinh viên. Vui lòng thử lại."));
            }
            CardResponse pinResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, "123456".getBytes(StandardCharsets.UTF_8));
            if (!pinResp.isSuccess()) {
                return new IssueCardOutcome(false, 200,
                        pinResp.failureMessage("Không xác thực được PIN mặc định của thẻ mới."));
            }

            // 2. Encrypt and store student profile in EEPROM using AES-128 (INS 0x20)
            byte[] utf8Info = newCard.toPipeDelimitedString().getBytes(StandardCharsets.UTF_8);
            CardResponse infoResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_SET_STUDENT_INFO,
                    (byte) 0x00, (byte) 0x00, utf8Info);
            if (!infoResp.isSuccess()) {
                return new IssueCardOutcome(false, 200,
                        infoResp.failureMessage("Ghi thông tin sinh viên lên thẻ thất bại."));
            }

            // 3. Generate a new on-card RSA-1024 key pair on SmartCampusApplet (INS 0x13)
            CardResponse modResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GEN_RSA_KEYPAIR, (byte) 0x00, null);
            CardResponse expResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_EXPONENT, (byte) 0x00, null);
            if (!modResp.isSuccess() || !expResp.isSuccess()) {
                return new IssueCardOutcome(false, 200, "Không tạo được khóa bảo mật cho thẻ.");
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
                return new IssueCardOutcome(false, 200, "Ghi ảnh chân dung lên thẻ thất bại.");
            }

            // 5. Generate independent RSA-1024 key pair on BankWalletApplet (AID ...07 01)
            CardResponse selWallet = client.selectWalletApplet();
            if (!selWallet.isSuccess()) {
                return new IssueCardOutcome(false, 200,
                        selWallet.failureMessage("Không đọc được ví trên thẻ. Vui lòng thử lại."));
            }
            CardResponse walletPinResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, "123456".getBytes(StandardCharsets.UTF_8));
            if (!walletPinResp.isSuccess()) {
                return new IssueCardOutcome(false, 200,
                        walletPinResp.failureMessage("Không xác thực được PIN mặc định của ví."));
            }
            CardResponse walletModResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GEN_RSA_KEYPAIR, (byte) 0x00, null);
            CardResponse walletExpResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_EXPONENT, (byte) 0x00, null);
            if (!walletModResp.isSuccess() || !walletExpResp.isSuccess()) {
                return new IssueCardOutcome(false, 200, "Không tạo được khóa bảo mật cho ví.");
            }
            newCard.setWalletPublicKeyModulusHex(ApduCommands.bytesToHex(walletModResp.getData()));
            newCard.setWalletPublicKeyExponentHex(ApduCommands.bytesToHex(walletExpResp.getData()));
            CardResponse selCampusBack = client.selectCampusApplet();
            if (!selCampusBack.isSuccess()) {
                return new IssueCardOutcome(false, 200,
                        "Mất kết nối với thẻ khi đang phát hành. Vui lòng thử lại.");
            }

            // 6. Persist new card record into Server SQLite (`smartcard.db`) with createOnly=true
            ApduClient.HttpJsonResult syncRes = client.syncCardToServerDbWithResult(newCard, true, finalInitialBalance);
            if (!syncRes.isOk()) {
                return new IssueCardOutcome(false, syncRes.statusCode,
                        syncRes.extractMessage("Không lưu được thẻ lên máy chủ. Vui lòng thử lại."));
            }

            return new IssueCardOutcome(true, syncRes.statusCode, null);
        }, (outcome, mainBlockedMs, totalMs) -> {
            if (isFinishing() || isDestroyed()) return;
            if (outcome.statusCode == 401) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn. Vui lòng đăng nhập lại.");
                return;
            }
            if (!outcome.success) {
                setIssueLog("❌ " + outcome.message);
                Toast.makeText(this, outcome.message, Toast.LENGTH_LONG).show();
                return;
            }

            loadCentralDatabaseFromServer();

            pendingIssueAvatarWebp = null;
            resetIssueAvatarPreview();

            setIssueLog("✓ Đã phát hành thẻ cho " + newCard.getFullName());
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

        IssueCardOutcome(boolean success, int statusCode, String message) {
            this.success = success;
            this.statusCode = statusCode;
            this.message = message;
        }
    }

    private void setIssueLog(String message) {
        AdminUi.Tone tone = AdminUi.noticeTone(message);
        tvIssueCardLog.setVisibility(View.VISIBLE);
        tvIssueCardLog.setText(message);
        tvIssueCardLog.setTextColor(getColor(tone.color));
        tvIssueCardLog.setBackgroundResource(tone.tile);
    }

    private void setCardActionStatus(String message, boolean success) {
        if (tvCardActionStatus == null) return;
        AdminUi.Tone tone = success ? AdminUi.noticeTone(message) : AdminUi.Tone.RED;
        llCardActionBanner.setVisibility(View.VISIBLE);
        llCardActionBanner.setBackgroundResource(tone.tile);
        ivCardActionIcon.setImageResource(tone == AdminUi.Tone.GREEN ? R.drawable.ic_verified
                : tone == AdminUi.Tone.RED ? R.drawable.ic_info : R.drawable.ic_cached);
        AdminUi.tint(ivCardActionIcon, tone.color);
        // The icon already says success or failure
        tvCardActionStatus.setText(message.replaceFirst("^[✓❌⚠]\\s*", ""));
        tvCardActionStatus.setTextColor(getColor(tone.color));
    }

    private void hideCardActionStatus() {
        llCardActionBanner.setVisibility(View.GONE);
    }

    private String resolveCardPin(StudentCardRecord card) {
        return "";
    }

    private static final int INPUT_TEXT = InputType.TYPE_CLASS_TEXT;
    private static final int INPUT_PASSWORD = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;
    private static final int INPUT_NUMBER = InputType.TYPE_CLASS_NUMBER;
    private static final int INPUT_PIN = InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD;

    /**
     * Tapping a card in the list opens card lifecycle & management actions.
     */
    private void showCardActionsDialog(StudentCardRecord item) {
        AdminCardStatus status = AdminCardStatus.of(item);
        boolean isRevoked = status == AdminCardStatus.REVOKED;
        boolean isExpired = status == AdminCardStatus.EXPIRED;

        AdminUi.Sheet sheet = AdminUi.sheet(this, "Thao tác với thẻ", "");
        AdminUi.addCardSummary(sheet.content, item);
        if (isRevoked && !safeStr(item.getRevokeReason()).isEmpty()) {
            addGap(sheet.content);
            AdminUi.addNote(sheet.content, AdminUi.Tone.RED, "Lý do thu hồi: " + item.getRevokeReason());
        }

        AdminUi.addSection(sheet.content, "Thường dùng");
        LinearLayout common = AdminUi.addPanel(sheet.content);
        addSheetAction(sheet, common, AdminUi.Tone.BLUE, R.drawable.ic_person, "Xem chi tiết",
                "Hồ sơ, giao dịch ví, sách mượn, nhật ký", () -> loadAndShowCardDetail(item));
        if (!isRevoked && !isExpired) {
            addSheetAction(sheet, common, AdminUi.Tone.GREEN, R.drawable.ic_nav_wallet, "Nạp tiền tại quầy",
                    "Thu tiền mặt và cộng vào ví", () -> showCounterTopUpDialog(item));
        }
        if (!isRevoked) {
            addSheetAction(sheet, common, AdminUi.Tone.BLUE, R.drawable.ic_edit, "Sửa thông tin và ảnh",
                    item.isCardLocked() ? "Thẻ đang khóa, cần mở bằng PUK trước" : "Ghi lại hồ sơ lên chip, cần mã PUK",
                    () -> {
                        if (item.isCardLocked()) {
                            setCardActionStatus("❌ Thẻ đang bị khóa. Hãy chọn \"Mở thẻ bằng PUK\" trước khi sửa thông tin.", false);
                            Toast.makeText(this, "Thẻ đang khóa, cần mở bằng PUK trước!", Toast.LENGTH_SHORT).show();
                            return;
                        }
                        showEditStudentInfoDialog(item);
                    });
        }
        addSheetAction(sheet, common, AdminUi.Tone.SLATE, R.drawable.ic_nav_card, "Gắn thẻ lên đầu đọc",
                "Chọn thẻ này làm thẻ đang dùng trên đầu đọc ảo", () -> mountCardOnReader(item));

        if (!isRevoked) {
            AdminUi.addSection(sheet.content, "Bảo mật");
            LinearLayout security = AdminUi.addPanel(sheet.content);
            addSheetAction(sheet, security, AdminUi.Tone.GREEN, R.drawable.ic_lock_open, "Mở thẻ bằng PUK",
                    "Đưa PIN về mặc định 123456", () -> promptPukDialog(item, false));
            if (!isExpired) {
                addSheetAction(sheet, security, AdminUi.Tone.GREEN, R.drawable.ic_key, "Mở khóa riêng ví",
                        "Chỉ đặt lại PIN ví, giữ nguyên PIN thẻ", () -> promptWalletUnlockDialog(item));
            }
            addSheetAction(sheet, security, AdminUi.Tone.AMBER, R.drawable.ic_lock, "Khóa thẻ bằng PUK",
                    "Tạm chặn mọi thao tác cần PIN", () -> promptPukDialog(item, true));
        }

        AdminUi.addSection(sheet.content, "Vòng đời thẻ");
        LinearLayout lifecycle = AdminUi.addPanel(sheet.content);
        addSheetAction(sheet, lifecycle, AdminUi.Tone.VIOLET, R.drawable.ic_cached, "Cấp lại thẻ mới",
                "Serial và khóa mới, giữ số dư và lịch sử", () -> showReissueCardDialog(item));
        if (!isRevoked) {
            addSheetAction(sheet, lifecycle, AdminUi.Tone.RED, R.drawable.ic_block, "Thu hồi thẻ",
                    "Khi mất thẻ, hỏng chip hoặc thôi học", () -> showRevokeCardDialog(item));
        }
        sheet.show();
    }

    private void addSheetAction(AdminUi.Sheet sheet, LinearLayout panel, AdminUi.Tone tone, @DrawableRes int icon,
                                String title, String subtitle, Runnable action) {
        AdminUi.addActionRow(panel, tone, icon, title, subtitle, () -> {
            sheet.dismiss();
            action.run();
        });
    }

    private void addGap(LinearLayout parent) {
        parent.addView(new View(this), new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, AdminUi.dp(this, 10)));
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
                setCardActionStatus("✓ Đã gắn thẻ " + item.getStudentId() + " lên đầu đọc.", true);
                Toast.makeText(this, "Đã gắn thẻ " + item.getStudentId() + " lên đầu đọc!", Toast.LENGTH_SHORT).show();
            } else {
                String msg = res.extractMessage("Không thể gắn thẻ. Vui lòng thử lại.");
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
                        String msg = res.extractMessage("Không tải được chi tiết thẻ. Vui lòng thử lại.");
                        setCardActionStatus("❌ " + msg, false);
                        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    hideCardActionStatus();
                    showCardDetailDialog(item, res.body);
                });
    }

    private void showCardDetailDialog(StudentCardRecord item, String jsonBody) {
        JsonObject root;
        StudentCardRecord card = item;
        try {
            root = JsonParser.parseString(jsonBody).getAsJsonObject();
            if (root.has("card") && root.get("card").isJsonObject()) {
                List<StudentCardRecord> fresh = ApduClient.getInstance().parseCardsList("[" + root.get("card") + "]");
                if (fresh != null && !fresh.isEmpty() && fresh.get(0).getStudentId() != null) card = fresh.get(0);
            }
        } catch (RuntimeException e) {
            setCardActionStatus("❌ Không đọc được chi tiết thẻ.", false);
            return;
        }

        AdminUi.Sheet sheet = AdminUi.sheet(this, "Chi tiết thẻ", "");
        AdminUi.addCardSummary(sheet.content, card);

        AdminUi.addSection(sheet.content, "Hồ sơ");
        LinearLayout profile = AdminUi.addPanel(sheet.content);
        AdminUi.addKeyValue(profile, "Khoa / Viện", card.getDepartment());
        AdminUi.addKeyValue(profile, "Ngày sinh", card.getDob());
        AdminUi.addKeyValue(profile, "Điểm rèn luyện", card.getTrainingScore() + "/100");
        AdminUi.addKeyValue(profile, "Điểm danh", card.getAttendanceCount() + " buổi");
        AdminUi.addKeyValue(profile, "Phòng Lab", card.isLabAccessGranted() ? "Được phép vào" : "Không được vào");
        AdminUi.addKeyValue(profile, "Ngày cấp", AdminLabels.dateTime(card.getIssuedAt()));
        AdminUi.addKeyValue(profile, "Hết hạn", AdminLabels.dateTime(card.getExpiresAt()));
        AdminUi.addKeyValue(profile, "Lý do thu hồi", card.getRevokeReason());

        JsonArray transactions = getArray(root, "walletTransactions");
        LinearLayout wallet = addListSection(sheet.content, "Giao dịch ví", transactions.size(), 8, "Chưa có giao dịch");
        for (int i = 0; i < Math.min(8, transactions.size()); i++) {
            JsonObject o = transactions.get(i).getAsJsonObject();
            boolean credit = "CREDIT".equalsIgnoreCase(getStr(o, "txType", ""));
            View row = AdminUi.addRow(wallet, credit ? AdminUi.Tone.GREEN : AdminUi.Tone.SLATE,
                    R.drawable.ic_nav_wallet, credit ? "Nạp tiền" : "Thanh toán",
                    joinLines(getStr(o, "counterparty", ""), AdminLabels.dateTime(getLong(o, "timestampSeconds", 0))));
            AdminUi.setTrailing(row, (credit ? "+" : "-") + AdminLabels.money(getInt(o, "amount", 0)),
                    credit ? R.color.emerald_700 : R.color.slate_900);
        }

        JsonArray books = getArray(root, "bookLoans");
        LinearLayout loans = addListSection(sheet.content, "Sách mượn", books.size(), books.size(), "Chưa mượn sách nào");
        for (JsonElement el : books) {
            JsonObject o = el.getAsJsonObject();
            boolean borrowed = getBool(o, "borrowed", false);
            View row = AdminUi.addRow(loans, AdminUi.Tone.VIOLET, R.drawable.ic_book, getStr(o, "bookTitle", ""), "");
            AdminUi.setTrailingPill(row, borrowed ? "Đang mượn" : "Đã trả",
                    borrowed ? AdminUi.Tone.AMBER : AdminUi.Tone.GREEN);
        }

        JsonArray audits = withoutTechnicalRows(getArray(root, "auditLogs"), Integer.MAX_VALUE);
        LinearLayout logs = addListSection(sheet.content, "Nhật ký", audits.size(), 10, "Chưa có nhật ký");
        for (int i = 0; i < Math.min(10, audits.size()); i++) {
            JsonObject o = audits.get(i).getAsJsonObject();
            addAuditRow(logs, o, joinLines(getStr(o, "description", ""),
                    joinDot(getStr(o, "actor", ""), AdminLabels.dateTime(getLong(o, "timestampSeconds", 0)))));
        }
        sheet.show();
    }

    /** Titled panel; says how many entries are shown when the list is cut short. */
    private LinearLayout addListSection(LinearLayout parent, String title, int total, int limit, String emptyText) {
        AdminUi.addSection(parent, total > limit ? title + " (" + limit + " gần nhất / " + total + ")"
                : total > 0 ? title + " (" + total + ")" : title);
        LinearLayout panel = AdminUi.addPanel(parent);
        if (total == 0) AdminUi.addEmptyText(panel, emptyText);
        return panel;
    }

    /** An older server still returns its internal protocol rows; keeps the first {@code limit} real ones. */
    private static JsonArray withoutTechnicalRows(JsonArray entries, int limit) {
        JsonArray visible = new JsonArray();
        for (JsonElement el : entries) {
            if (visible.size() >= limit) break;
            if (!AdminLabels.isTechnicalAudit(getStr(el.getAsJsonObject(), "actionType", ""))) visible.add(el);
        }
        return visible;
    }

    private View addAuditRow(LinearLayout panel, JsonObject entry, String subtitle) {
        String action = getStr(entry, "actionType", "");
        return AdminUi.addRow(panel, AdminUi.auditTone(action), AdminUi.auditIcon(action),
                AdminLabels.auditAction(action), subtitle);
    }

    private static String joinLines(String a, String b) {
        return a.isEmpty() ? b : b.isEmpty() ? a : a + "\n" + b;
    }

    private static String joinDot(String a, String b) {
        return a.isEmpty() ? b : b.isEmpty() ? a : a + " • " + b;
    }

    private static JsonArray getArray(JsonObject o, String key) {
        return o.has(key) && o.get(key).isJsonArray() ? o.getAsJsonArray(key) : new JsonArray();
    }

    private void showAuditLogsDialog() {
        setCardActionStatus("Đang tải nhật ký hệ thống...", true);
        ApduThreadPool.getInstance().execute(() -> ApduClient.getInstance().fetchAuditLogs("", 200),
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
                    hideCardActionStatus();
                    JsonArray entries;
                    try {
                        entries = withoutTechnicalRows(JsonParser.parseString(res.body).getAsJsonArray(), 60);
                    } catch (RuntimeException e) {
                        setCardActionStatus("❌ Không đọc được nhật ký.", false);
                        return;
                    }
                    showAuditLogsSheet(entries);
                });
    }

    private void showAuditLogsSheet(JsonArray entries) {
        AdminUi.Sheet sheet = AdminUi.sheet(this, "Nhật ký hệ thống",
                entries.size() == 0 ? "" : entries.size() + " hoạt động gần nhất");
        if (entries.size() == 0) {
            AdminUi.addEmptyText(AdminUi.addPanel(sheet.content), "Chưa có hoạt động nào");
        }
        long now = System.currentTimeMillis();
        String currentDay = null;
        LinearLayout panel = null;
        for (JsonElement el : entries) {
            JsonObject o = el.getAsJsonObject();
            long at = getLong(o, "timestampSeconds", 0);
            String day = AdminLabels.day(at, now);
            if (!day.equals(currentDay)) {
                currentDay = day;
                AdminUi.addSection(sheet.content, day);
                panel = AdminUi.addPanel(sheet.content);
            }
            String actor = getStr(o, "actor", "");
            String studentId = getStr(o, "studentId", "");
            String who = actor.equals(studentId) ? actor : joinDot(actor, studentId);
            View row = addAuditRow(panel, o, joinLines(getStr(o, "description", ""), who));
            AdminUi.setTrailing(row, AdminLabels.time(at), R.color.slate_500);
        }
        sheet.show();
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
            AdminUi.Sheet sheet = AdminUi.sheet(this, isSuper ? "Nhân sự và bảo mật" : "Tài khoản của tôi", "");

            AdminUi.addSection(sheet.content, "Tài khoản của tôi");
            LinearLayout self = AdminUi.addPanel(sheet.content);
            View selfRow = AdminUi.addRow(self, AdminUi.Tone.BLUE, R.drawable.ic_shield, sm.getFullName(), sm.getUsername());
            AdminUi.setTrailingPill(selfRow, AdminLabels.role(sm.getRole()), AdminUi.Tone.BLUE);
            AdminUi.addActionRow(self, AdminUi.Tone.AMBER, R.drawable.ic_key, "Đổi mật khẩu",
                    "Mật khẩu đăng nhập quản trị của bạn", this::showChangeOwnPasswordDialog);

            if (isSuper) {
                addStaffList(sheet, res);
            }
            sheet.show();
        });
    }

    private void addStaffList(AdminUi.Sheet sheet, ApduClient.HttpJsonResult res) {
        JsonArray accounts = null;
        if (res.isOk()) {
            try {
                accounts = JsonParser.parseString(res.body).getAsJsonArray();
            } catch (RuntimeException ignored) {
                // Shown as a load failure below
            }
        }
        AdminUi.addSection(sheet.content, accounts == null ? "Cán bộ" : "Cán bộ (" + accounts.size() + ")");
        LinearLayout staff = AdminUi.addPanel(sheet.content);
        AdminUi.addActionRow(staff, AdminUi.Tone.GREEN, R.drawable.ic_add, "Tạo tài khoản mới",
                "Cho quản lý thẻ, giảng viên hoặc thủ thư", () -> showCreateStaffAccountDialog(() -> {
                    sheet.dismiss();
                    showStaffAccountsDialog();
                }));
        if (accounts == null) {
            AdminUi.addEmptyText(staff, res.extractMessage("Không tải được danh sách cán bộ"));
            return;
        }
        for (JsonElement el : accounts) {
            JsonObject o = el.getAsJsonObject();
            String role = getStr(o, "role", "");
            View row = AdminUi.addRow(staff, AdminUi.roleTone(role), R.drawable.ic_person,
                    getStr(o, "fullName", ""), getStr(o, "username", ""));
            AdminUi.setTrailingPill(row, AdminLabels.role(role), AdminUi.roleTone(role));
        }
    }

    private void showChangeOwnPasswordDialog() {
        LinearLayout form = AdminUi.form(this);
        EditText etOld = AdminUi.addInput(form, "Mật khẩu hiện tại", "", INPUT_PASSWORD);
        EditText etNew = AdminUi.addInput(form, "Mật khẩu mới", "", INPUT_PASSWORD);
        AdminUi.setHelper(etNew, "Ít nhất 6 ký tự");

        AlertDialog dlg = AdminUi.dialog(this)
                .setTitle("Đổi mật khẩu")
                .setView(AdminUi.scroll(form))
                .setPositiveButton("Cập nhật", null)
                .setNegativeButton("Hủy", null)
                .create();
        dlg.setOnShowListener(d -> dlg.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String oldP = etOld.getText().toString();
            String newP = etNew.getText().toString();
            if (newP.length() < 6) {
                AdminUi.setFieldError(etNew, "Mật khẩu mới tối thiểu 6 ký tự!");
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

    private void showCreateStaffAccountDialog(Runnable onCreated) {
        String[] roles = new String[]{"CARD_ADMIN", "LECTURER", "LIBRARIAN", "SUPER_ADMIN"};
        List<String> roleLabels = new ArrayList<>();
        for (String role : roles) roleLabels.add(AdminLabels.role(role));

        LinearLayout form = AdminUi.form(this);
        EditText etName = AdminUi.addInput(form, "Họ tên hiển thị", "", INPUT_TEXT);
        EditText etUser = AdminUi.addInput(form, "Tên đăng nhập", "", INPUT_TEXT);
        EditText etPass = AdminUi.addInput(form, "Mật khẩu", "", INPUT_PASSWORD);
        AdminUi.setHelper(etPass, "Ít nhất 6 ký tự");
        AutoCompleteTextView acRole = AdminUi.addDropdown(form, "Vai trò", roleLabels, 0);

        AlertDialog dlg = AdminUi.dialog(this)
                .setTitle("Tạo tài khoản cán bộ")
                .setView(AdminUi.scroll(form))
                .setPositiveButton("Tạo tài khoản", null)
                .setNegativeButton("Hủy", null)
                .create();
        dlg.setOnShowListener(d -> dlg.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String u = etUser.getText().toString().trim();
            String p = etPass.getText().toString();
            String fn = etName.getText().toString().trim();
            String r = roles[Math.max(0, roleLabels.indexOf(acRole.getText().toString()))];
            if (fn.isEmpty()) AdminUi.setFieldError(etName, "Vui lòng nhập họ tên!");
            if (u.length() < 3) AdminUi.setFieldError(etUser, "Tên đăng nhập tối thiểu 3 ký tự!");
            if (p.length() < 6) AdminUi.setFieldError(etPass, "Mật khẩu tối thiểu 6 ký tự!");
            if (u.length() < 3 || p.length() < 6 || fn.isEmpty()) return;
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
                            Toast.makeText(this, "Đã tạo tài khoản " + u + " (" + AdminLabels.role(r) + ")!",
                                    Toast.LENGTH_SHORT).show();
                            if (onCreated != null) onCreated.run();
                        } else {
                            Toast.makeText(this, res.extractMessage("Không tạo được tài khoản"), Toast.LENGTH_LONG).show();
                        }
                    });
        }));
        dlg.show();
    }

    private void verifyScannedIdentityQr(String qrRaw) {
        setCardActionStatus("Đang xác thực QR định danh...", true);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().verifyIdentityQrOnServer(qrRaw),
                (res, m, t) -> {
                    if (isFinishing() || isDestroyed()) return;
                    if (res.isUnauthorized()) {
                        redirectToAdminLogin("Phiên quản trị đã hết hạn.");
                        return;
                    }
                    if (res.isNetworkError() || res.body.isEmpty()) {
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
                        AdminUi.Sheet sheet = AdminUi.sheet(this,
                                valid ? "Thẻ sinh viên hợp lệ" : "Cảnh báo xác thực", "");
                        AdminUi.addNote(sheet.content, valid ? AdminUi.Tone.GREEN : AdminUi.Tone.RED, msg);
                        addGap(sheet.content);
                        LinearLayout info = AdminUi.addPanel(sheet.content);
                        AdminUi.addKeyValue(info, "Họ tên", name);
                        AdminUi.addKeyValue(info, "MSSV", sid);
                        AdminUi.addKeyValue(info, "Serial", serial);
                        AdminUi.addKeyValue(info, "Trạng thái thẻ", AdminCardStatus.labelOf(cardStatus));
                        if (!valid) AdminUi.addKeyValue(info, "Mã kết quả", st);
                        sheet.show();
                    } catch (Exception e) {
                        Toast.makeText(this, "Phản hồi xác thực không hợp lệ!", Toast.LENGTH_SHORT).show();
                    }
                });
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
        LinearLayout form = AdminUi.form(this);
        AdminUi.addNote(form, AdminUi.Tone.GREEN, item.getFullName()
                + "\nSố dư hiện tại: " + AdminLabels.money(item.getWalletBalance())
                + "\nHạn mức ví: " + AdminLabels.money(50_000_000));

        LinearLayout presetsRow = new LinearLayout(this);
        presetsRow.setPadding(0, AdminUi.dp(this, 12), 0, 0);
        form.addView(presetsRow);
        EditText etAmount = AdminUi.addInput(form, "Số tiền nạp (đ)", "100000", INPUT_NUMBER);
        AdminUi.setHelper(etAmount, "Bội số của 1.000 đ");
        int[] presets = new int[]{50_000, 100_000, 200_000, 500_000};
        for (int i = 0; i < presets.length; i++) {
            final int amt = presets[i];
            MaterialButton preset = (MaterialButton) getLayoutInflater()
                    .inflate(R.layout.view_admin_preset_button, presetsRow, false);
            preset.setText((amt / 1000) + "k");
            preset.setOnClickListener(v -> etAmount.setText(String.valueOf(amt)));
            if (i > 0) ((LinearLayout.LayoutParams) preset.getLayoutParams()).setMarginStart(AdminUi.dp(this, 6));
            presetsRow.addView(preset);
        }
        EditText etNote = AdminUi.addInput(form, "Ghi chú (tùy chọn)", "Nạp tiền mặt tại quầy quản trị", INPUT_TEXT);
        EditText etWalletPin = AdminUi.addInput(form, "PIN ví của sinh viên", "", INPUT_PIN);
        CardPin.configure(etWalletPin);
        AdminUi.setHelper(etWalletPin, "Chỉ cần khi thẻ đang đặt trên đầu đọc");

        AlertDialog dialog = AdminUi.dialog(this)
                .setTitle("Nạp tiền • " + item.getStudentId())
                .setView(AdminUi.scroll(form))
                .setPositiveButton("Nạp tiền", null)
                .setNegativeButton("Hủy", null)
                .create();

        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String raw = etAmount.getText().toString().trim();
            long amtLong;
            try {
                amtLong = Long.parseLong(raw);
            } catch (NumberFormatException e) {
                AdminUi.setFieldError(etAmount, "Vui lòng nhập số tiền hợp lệ!");
                return;
            }
            if (amtLong < 1000 || amtLong > 50_000_000L || amtLong % 1000L != 0) {
                AdminUi.setFieldError(etAmount, "Số tiền phải từ 1.000 đ đến 50.000.000 đ và là bội số của 1.000 đ!");
                return;
            }
            if ((long) item.getWalletBalance() + amtLong > 50_000_000L) {
                AdminUi.setFieldError(etAmount, "Số dư sau nạp vượt quá hạn mức 50.000.000 đ!");
                return;
            }
            String walletPin = etWalletPin.getText().toString().trim();
            if (!walletPin.isEmpty() && !CardPin.isValid(walletPin)) {
                AdminUi.setFieldError(etWalletPin, CardPin.FORMAT_ERROR);
                return;
            }
            String note = etNote.getText().toString().trim();
            dialog.dismiss();
            executeCounterTopUp(item, (int) amtLong, note, walletPin);
        }));
        dialog.show();
    }

    private void executeCounterTopUp(StudentCardRecord item, int amount, String note, String walletPin) {
        setCardActionStatus("Đang nạp " + AdminLabels.money(amount)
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
                setCardActionStatus("✓ Đã nạp +" + AdminLabels.money(amount)
                        + " cho " + item.getStudentId()
                        + (txRef.isEmpty() ? "" : " (" + txRef + ")")
                        + ". Số dư mới: " + AdminLabels.money(balAfter), true);
                Toast.makeText(this, "Nạp tiền tại quầy thành công!", Toast.LENGTH_SHORT).show();
                loadCentralDatabaseFromServer();
            } else {
                String msg = res.extractMessage("Nạp tiền thất bại. Vui lòng thử lại.");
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
        LinearLayout form = AdminUi.form(this);

        View avatarRow = getLayoutInflater().inflate(R.layout.view_admin_avatar_picker, form, false);
        activeEditAvatarPreview = avatarRow.findViewById(R.id.ivEditAvatarPreview);
        activeEditAvatarHint = avatarRow.findViewById(R.id.tvEditAvatarHint);
        avatarRow.findViewById(R.id.btnPickEditAvatar).setOnClickListener(v ->
                pickEditAvatarLauncher.launch(new PickVisualMediaRequest.Builder()
                        .setMediaType(ActivityResultContracts.PickVisualMedia.ImageOnly.INSTANCE)
                        .build()));
        form.addView(avatarRow);

        EditText etName = AdminUi.addInput(form, "Họ và tên", item.getFullName(), INPUT_TEXT);
        EditText etDob = AdminUi.addInput(form, "Ngày sinh", item.getDob(), InputType.TYPE_NULL);
        etDob.setFocusable(false);
        etDob.setCursorVisible(false);
        etDob.setOnClickListener(v -> showDatePickerForInput(etDob));
        TextInputLayout dobLayout = AdminUi.inputLayoutOf(etDob);
        dobLayout.setEndIconMode(TextInputLayout.END_ICON_CUSTOM);
        dobLayout.setEndIconDrawable(R.drawable.ic_event);
        dobLayout.setEndIconContentDescription("Chọn ngày sinh");
        dobLayout.setEndIconOnClickListener(v -> showDatePickerForInput(etDob));
        EditText etClass = AdminUi.addInput(form, "Lớp", item.getClassName(), INPUT_TEXT);

        List<String> deptOptions = new ArrayList<>(java.util.Arrays.asList(DEPARTMENTS));
        String currentDept = safeStr(item.getDepartment()).trim();
        int selectedDeptIdx = 0;
        boolean found = currentDept.isEmpty();
        for (int i = 0; i < deptOptions.size(); i++) {
            if (deptOptions.get(i).equalsIgnoreCase(currentDept)) {
                selectedDeptIdx = i;
                found = true;
            }
        }
        if (!found) deptOptions.add(0, currentDept);
        AutoCompleteTextView acDept = AdminUi.addDropdown(form, "Khoa / Viện", deptOptions, selectedDeptIdx);

        EditText etScore = AdminUi.addInput(form, "Điểm rèn luyện (0 - 100)",
                String.valueOf(item.getTrainingScore()), INPUT_NUMBER);

        CheckBox cbLabAccess = new CheckBox(this);
        cbLabAccess.setText("Cho phép vào phòng Lab / khu thực hành");
        cbLabAccess.setChecked(item.isLabAccessGranted());
        AdminUi.styleChoice(cbLabAccess);
        form.addView(cbLabAccess);

        EditText etAdminPuk = AdminUi.addInput(form, "Mã PUK quản trị", "", INPUT_PIN);
        AdminUi.setHelper(etAdminPuk, "8 chữ số, dùng để xác nhận việc ghi thẻ");

        AlertDialog dialog = AdminUi.dialog(this)
                .setTitle("Sửa thông tin • " + item.getStudentId())
                .setView(AdminUi.scroll(form))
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
                    String dept = acDept.getText().toString().trim();

                    if (!validateCardInfoInputs(etName, etDob, etClass, dept)) {
                        return;
                    }
                    int score;
                    try {
                        score = Integer.parseInt(etScore.getText().toString().trim());
                    } catch (NumberFormatException e) {
                        showFieldError(etScore, "Điểm rèn luyện phải là số từ 0 đến 100!");
                        return;
                    }
                    if (score < 0 || score > 100) {
                        showFieldError(etScore, "Điểm rèn luyện phải trong khoảng 0 - 100!");
                        return;
                    }
                    String puk = etAdminPuk.getText().toString().trim();
                    if (!puk.matches("\\d{8}")) {
                        showFieldError(etAdminPuk, "Nhập đúng mã PUK 8 chữ số!");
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

    private boolean validateCardInfoInputs(EditText etName, EditText etDob, EditText etClass, String dept) {
        String fullName = etName.getText().toString().trim();
        String className = etClass.getText().toString().trim();
        if (fullName.length() < 2 || fullName.matches(".*\\d.*") || fullName.contains("|")) {
            showFieldError(etName, "Họ tên không hợp lệ (tối thiểu 2 ký tự, không chứa số hoặc '|')!");
            return false;
        }
        if (!isValidDateOfBirth(etDob.getText().toString().trim())) {
            showFieldError(etDob, "Ngày sinh không hợp lệ (dd/MM/yyyy, độ tuổi 16-70)!");
            return false;
        }
        if (className.isEmpty() || className.contains("|")) {
            showFieldError(etClass, "Tên lớp không hợp lệ!");
            return false;
        }
        if (dept.isEmpty() || dept.contains("|")) {
            Toast.makeText(this, "Khoa / Viện không hợp lệ!", Toast.LENGTH_SHORT).show();
            return false;
        }
        return true;
    }

    /** The field may be scrolled out of view in a long dialog, so bring it back with its error. */
    private void showFieldError(EditText input, String message) {
        AdminUi.setFieldError(input, message);
        View field = AdminUi.inputLayoutOf(input);
        field.post(() -> field.requestRectangleOnScreen(
                new android.graphics.Rect(0, 0, field.getWidth(), field.getHeight())));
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
                if (!actRes.isOk()) {
                    return new CardInfoUpdateResult(false, null, actRes.statusCode,
                            actRes.extractMessage("Không có quyền thao tác thẻ"));
                }
            }
            CardResponse selCampus = client.selectCampusApplet();
            if (!selCampus.isSuccess()) {
                return new CardInfoUpdateResult(false, null, 200,
                        selCampus.failureMessage("Không đọc được thẻ sinh viên. Vui lòng thử lại."));
            }

            CardResponse adminAuth = client.openPukAdminSession(puk);
            if (!adminAuth.isSuccess()) {
                String pukErr = formatPukFailureMessage(adminAuth);
                return new CardInfoUpdateResult(false, null, 200, pukErr);
            }

            CardResponse writeResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_SET_STUDENT_INFO, (byte) 0x00, (byte) 0x00,
                    infoUtf8.getBytes(StandardCharsets.UTF_8));
            if (!writeResp.isSuccess()) {
                return new CardInfoUpdateResult(false, null, 200, writeResp.connectionError());
            }

            if (newAvatarWebp != null && newAvatarWebp.length > 0) {
                int packets = client.uploadAvatarInChunks(newAvatarWebp);
                if (packets < 0) {
                    return new CardInfoUpdateResult(false, null, 200,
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
                return new CardInfoUpdateResult(false, null, syncRes.statusCode,
                        syncRes.extractMessage("Đã ghi lên thẻ nhưng chưa lưu được lên máy chủ."));
            }
            return new CardInfoUpdateResult(true, updated, syncRes.statusCode, null);
        }, (result, mainBlockedMs, totalMs) -> {
            if (isFinishing() || isDestroyed()) return;
            if (result.httpStatus == 401) {
                redirectToAdminLogin("Phiên quản trị đã hết hạn. Vui lòng đăng nhập lại.");
                return;
            }
            if (result.success) {
                setCardActionStatus("✓ Đã cập nhật thông tin thẻ " + original.getStudentId()
                        + ".", true);
                Toast.makeText(this, "Đã lưu thông tin sinh viên lên thẻ!",
                        Toast.LENGTH_SHORT).show();
                loadCentralDatabaseFromServer();
            } else if (result.errorMessage != null) {
                setCardActionStatus("❌ " + result.errorMessage, false);
                Toast.makeText(this, result.errorMessage, Toast.LENGTH_LONG).show();
            } else {
                setCardActionStatus("❌ Ghi thông tin thất bại. Kiểm tra thẻ đang khóa hoặc PIN đã thay đổi.", false);
                Toast.makeText(this, "Không ghi được thông tin lên thẻ!",
                        Toast.LENGTH_SHORT).show();
            }
        });
    }

    /**
     * Asks for the 8-digit Admin PUK before locking or unlocking the selected card.
     */
    private void promptPukDialog(StudentCardRecord item, boolean lock) {
        LinearLayout form = AdminUi.form(this);
        AdminUi.addNote(form, lock ? AdminUi.Tone.AMBER : AdminUi.Tone.BLUE, lock
                ? "Nhập PUK quản trị để khóa thẻ. Sau khi khóa, mọi thao tác PIN đều bị từ chối."
                : "Nhập PUK quản trị để mở thẻ. PIN sẽ được khôi phục về mặc định 123456.");
        EditText etPuk = AdminUi.addInput(form, "Mã PUK quản trị", "", INPUT_PIN);
        AdminUi.setHelper(etPuk, "8 chữ số. Nhập sai 5 lần PUK sẽ bị khóa vĩnh viễn.");

        String actionLabel = lock ? "Khóa thẻ" : "Mở thẻ";
        AlertDialog dialog = (lock ? AdminUi.dangerDialog(this) : AdminUi.dialog(this))
                .setTitle(actionLabel + " • " + item.getStudentId())
                .setView(AdminUi.scroll(form))
                .setPositiveButton(actionLabel, null)
                .setNegativeButton("Hủy", null)
                .create();

        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String puk = etPuk.getText().toString().trim();
                    if (puk.length() != 8 || !puk.matches("\\d{8}")) {
                        AdminUi.setFieldError(etPuk, "Mã PUK phải gồm đúng 8 chữ số!");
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
                if (!actRes.isOk()) {
                    return new PukActionResult(null, false, actRes.statusCode,
                            actRes.extractMessage("Không có quyền thao tác thẻ"));
                }
            }
            CardResponse selCampus = client.selectCampusApplet();
            if (!selCampus.isSuccess()) {
                return new PukActionResult(selCampus, false, 200,
                        selCampus.failureMessage("Không đọc được thẻ sinh viên. Vui lòng thử lại."));
            }

            CardResponse resp = client.sendPukAdminAction(puk, lock);
            if (resp.isSuccess()) {
                // Apply PUK lock/unlock symmetrically to the independent BankWalletApplet
                CardResponse selWallet = client.selectWalletApplet();
                if (!selWallet.isSuccess()) {
                    client.syncPukLockStateOnServer(item.getStudentId(), lock);
                    return PukActionResult.partlyDone(selWallet, "Đã " + (lock ? "khóa" : "mở")
                            + " thẻ sinh viên nhưng không đọc được ví."
                            + (lock ? "" : " Vui lòng dùng 'Mở khóa riêng ví'."));
                }
                CardResponse walletResp = client.sendPukAdminAction(puk, lock);
                CardResponse selCampusBack = client.selectCampusApplet();
                if (!walletResp.isSuccess()) {
                    client.syncPukLockStateOnServer(item.getStudentId(), lock);
                    return PukActionResult.partlyDone(walletResp, "Đã " + (lock ? "khóa" : "mở")
                            + " thẻ sinh viên nhưng chưa " + (lock ? "khóa" : "mở") + " được ví: "
                            + formatPukFailureMessage(walletResp)
                            + (lock ? "" : " Vui lòng dùng 'Mở khóa riêng ví'."));
                }
                if (!selCampusBack.isSuccess()) {
                    client.syncPukLockStateOnServer(item.getStudentId(), lock);
                    return PukActionResult.partlyDone(selCampusBack, "Đã " + (lock ? "khóa" : "mở")
                            + " thẻ và ví nhưng mất kết nối với thẻ. Vui lòng gắn lại thẻ.");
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
                setCardActionStatus("⚠ Máy chủ đang chạy phiên bản cũ, chưa hỗ trợ khóa thẻ bằng PUK. "
                        + "Vui lòng khởi động lại máy chủ rồi thử lại.", false);
                Toast.makeText(this, "Máy chủ cần được khởi động lại để cập nhật!",
                        Toast.LENGTH_LONG).show();
                return;
            }
            if (result.errorMessage != null) {
                setCardActionStatus("❌ " + result.errorMessage, false);
                Toast.makeText(this, result.errorMessage, Toast.LENGTH_LONG).show();
                if (result.cardChanged) {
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
        if (resp.connectionError() != null) return resp.connectionError();
        int sw = resp.getSw();
        if (sw == ApduCommands.SW_PUK_BLOCKED) {
            return "Mã PUK quản trị đã bị khóa vĩnh viễn do nhập sai 5 lần!";
        }
        if ((sw & 0xFFF0) == ApduCommands.SW_PIN_TRIES_PREFIX) {
            int rem = sw & 0x0F;
            return "Sai mã PUK quản trị! Còn " + rem + " lần thử trước khi khóa PUK.";
        }
        if (sw == ApduCommands.SW_WRONG_PUK) {
            return "Mã PUK quản trị không đúng.";
        }
        return "Thao tác PUK thất bại. Vui lòng thử lại.";
    }

    private void promptWalletUnlockDialog(StudentCardRecord item) {
        LinearLayout form = AdminUi.form(this);
        AdminUi.addNote(form, AdminUi.Tone.BLUE, "Chỉ mở khóa ví và đưa PIN ví về mặc định 123456. PIN thẻ sinh viên được giữ nguyên.");
        EditText etPuk = AdminUi.addInput(form, "Mã PUK quản trị", "", INPUT_PIN);
        AdminUi.setHelper(etPuk, "8 chữ số. Nhập sai 5 lần PUK sẽ bị khóa vĩnh viễn.");

        AlertDialog dialog = AdminUi.dialog(this)
                .setTitle("Mở khóa riêng ví • " + item.getStudentId())
                .setView(AdminUi.scroll(form))
                .setPositiveButton("Mở khóa ví", null)
                .setNegativeButton("Hủy", null)
                .create();

        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String puk = etPuk.getText().toString().trim();
                    if (!puk.matches("\\d{8}")) {
                        AdminUi.setFieldError(etPuk, "Mã PUK phải gồm đúng 8 chữ số!");
                        return;
                    }
                    dialog.dismiss();
                    executeWalletUnlockAction(item, puk);
                }));
        dialog.show();
    }

    private void executeWalletUnlockAction(StudentCardRecord item, String puk) {
        setCardActionStatus("Đang mở khóa ví cho " + item.getStudentId() + "...", true);
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            String currentlyActive = client.fetchActiveReaderStudentId();
            if (!item.getStudentId().equalsIgnoreCase(currentlyActive)) {
                ApduClient.HttpJsonResult actRes = client.activateVirtualCardWithResult(
                        item.getStudentId(), item.toPipeDelimitedString(), "");
                if (!actRes.isOk()) {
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
                return;
            }
            CardResponse resp = result.response;
            if (resp != null && resp.isSuccess()) {
                setCardActionStatus("✓ Đã mở khóa Ví riêng cho " + item.getStudentId()
                        + " (PIN Ví về 123456; PIN Thẻ SV giữ nguyên).", true);
                Toast.makeText(this, "Đã mở khóa ví!", Toast.LENGTH_SHORT).show();
            } else {
                String err = formatPukFailureMessage(resp);
                setCardActionStatus("❌ " + err, false);
                Toast.makeText(this, err, Toast.LENGTH_LONG).show();
            }
        });
    }

    private void showRevokeCardDialog(StudentCardRecord item) {
        String[] reasons = new String[]{"Mất thẻ", "Hỏng chip vật lý", "Thôi học / Tốt nghiệp", "Nghi ngờ giả mạo / Khác"};
        LinearLayout form = AdminUi.form(this);
        AdminUi.addNote(form, AdminUi.Tone.RED, "Thẻ của " + item.getFullName()
                + " sẽ ngừng hoạt động. Số dư ví và lịch sử học vụ vẫn được giữ.");

        RadioGroup group = new RadioGroup(this);
        group.setPadding(0, AdminUi.dp(this, 8), 0, 0);
        form.addView(group);
        EditText etCustom = AdminUi.addInput(form, "Lý do ghi vào hồ sơ", reasons[0], INPUT_TEXT);
        for (int i = 0; i < reasons.length; i++) {
            RadioButton option = new RadioButton(this);
            option.setId(i + 1);
            option.setText(reasons[i]);
            AdminUi.styleChoice(option);
            group.addView(option);
        }
        group.check(1);
        group.setOnCheckedChangeListener((g, id) -> etCustom.setText(reasons[id - 1]));

        AdminUi.dangerDialog(this)
                .setTitle("Thu hồi thẻ • " + item.getStudentId())
                .setView(AdminUi.scroll(form))
                .setPositiveButton("Thu hồi", (d, w) -> {
                    String reason = etCustom.getText().toString().trim();
                    if (reason.isEmpty()) reason = reasons[group.getCheckedRadioButtonId() - 1];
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
                String msg = res.extractMessage("Thu hồi thẻ thất bại. Vui lòng thử lại.");
                setCardActionStatus("❌ " + msg, false);
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            }
        });
    }

    private void showReissueCardDialog(StudentCardRecord item) {
        LinearLayout form = AdminUi.form(this);
        AdminUi.addNote(form, AdminUi.Tone.BLUE, "Thẻ mới có số serial mới và ở trạng thái Hoạt động."
                + "\n\nPIN trở về mặc định 123456, sinh viên phải đổi khi đăng nhập.");
        addGap(form);
        AdminUi.addNote(form, AdminUi.Tone.GREEN, "Giữ nguyên số dư ví "
                + AdminLabels.money(item.getWalletBalance()) + " và toàn bộ lịch sử học vụ.");
        AdminUi.dialog(this)
                .setTitle("Cấp lại thẻ • " + item.getStudentId())
                .setView(AdminUi.scroll(form))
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
                        actRes.extractMessage("Không thể chuẩn bị phôi thẻ cấp lại. Vui lòng thử lại."), "");
            }

            CardResponse selCampus = client.selectCampusApplet();
            if (!selCampus.isSuccess()) {
                return new ReissueOutcome(false, 200,
                        selCampus.failureMessage("Không đọc được thẻ sinh viên. Vui lòng thử lại."), "");
            }
            CardResponse pinResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, "123456".getBytes(StandardCharsets.UTF_8));
            if (!pinResp.isSuccess()) {
                return new ReissueOutcome(false, 200,
                        pinResp.failureMessage("Không xác thực được PIN mặc định của thẻ mới."), "");
            }

            byte[] utf8Info = item.toPipeDelimitedString().getBytes(StandardCharsets.UTF_8);
            CardResponse infoResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_SET_STUDENT_INFO,
                    (byte) 0x00, (byte) 0x00, utf8Info);
            if (!infoResp.isSuccess()) {
                return new ReissueOutcome(false, 200,
                        infoResp.failureMessage("Ghi thông tin sinh viên lên thẻ mới thất bại."), "");
            }

            CardResponse modResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GEN_RSA_KEYPAIR, (byte) 0x00, null);
            CardResponse expResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_EXPONENT, (byte) 0x00, null);
            if (!modResp.isSuccess() || !expResp.isSuccess()) {
                return new ReissueOutcome(false, 200, "Không tạo được khóa bảo mật cho thẻ.", "");
            }

            CardResponse selWallet = client.selectWalletApplet();
            if (!selWallet.isSuccess()) {
                return new ReissueOutcome(false, 200,
                        selWallet.failureMessage("Không đọc được ví trên thẻ. Vui lòng thử lại."), "");
            }
            CardResponse walletPinResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00, (byte) 0x00, "123456".getBytes(StandardCharsets.UTF_8));
            if (!walletPinResp.isSuccess()) {
                return new ReissueOutcome(false, 200,
                        walletPinResp.failureMessage("Không xác thực được PIN mặc định của ví."), "");
            }
            CardResponse wModResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GEN_RSA_KEYPAIR, (byte) 0x00, null);
            CardResponse wExpResp = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_PUBLIC_KEY, ApduCommands.P1_GET_EXPONENT, (byte) 0x00, null);
            if (!wModResp.isSuccess() || !wExpResp.isSuccess()) {
                return new ReissueOutcome(false, 200, "Không tạo được khóa bảo mật cho ví.", "");
            }
            CardResponse selCampusBack = client.selectCampusApplet();
            if (!selCampusBack.isSuccess()) {
                return new ReissueOutcome(false, 200,
                        "Mất kết nối với thẻ khi đang cấp lại. Vui lòng thử lại.", "");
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
                        res.extractMessage("Cấp lại thẻ thất bại. Vui lòng thử lại."), "");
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
        /** The card was changed although the action did not finish, so the list must be reloaded. */
        final boolean cardChanged;

        PukActionResult(CardResponse response, boolean outdatedServer, int httpStatus, String errorMessage) {
            this(response, outdatedServer, httpStatus, errorMessage, false);
        }

        private PukActionResult(CardResponse response, boolean outdatedServer, int httpStatus,
                                String errorMessage, boolean cardChanged) {
            this.response = response;
            this.outdatedServer = outdatedServer;
            this.httpStatus = httpStatus;
            this.errorMessage = errorMessage;
            this.cardChanged = cardChanged;
        }

        static PukActionResult partlyDone(CardResponse response, String errorMessage) {
            return new PukActionResult(response, false, 200, errorMessage, true);
        }
    }

    private static class CardInfoUpdateResult {
        final boolean success;
        final StudentCardRecord updated;
        final int httpStatus;
        final String errorMessage;

        CardInfoUpdateResult(boolean success, StudentCardRecord updated,
                             int httpStatus, String errorMessage) {
            this.success = success;
            this.updated = updated;
            this.httpStatus = httpStatus;
            this.errorMessage = errorMessage;
        }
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
            holder.tvAvatar.setText(AdminUi.initials(item.getFullName()));
            holder.tvTitle.setText(item.getFullName());
            holder.tvSub.setText(item.getStudentId() + " • Lớp " + item.getClassName()
                    + "\n" + item.getDepartment());
            holder.tvBalance.setText(AdminLabels.money(item.getWalletBalance()));
            AdminCardStatus status = AdminCardStatus.of(item);
            AdminUi.bindStatus(holder.tvStatus, status);
            holder.vStrip.setBackgroundResource(status.markColor);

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
            final TextView tvBalance;
            final View vStrip;

            ViewHolder(@NonNull View itemView) {
                super(itemView);
                tvAvatar = itemView.findViewById(R.id.tvItemAvatarInitials);
                tvTitle = itemView.findViewById(R.id.tvItemStudentTitle);
                tvSub = itemView.findViewById(R.id.tvItemStudentSub);
                tvStatus = itemView.findViewById(R.id.tvItemCardStatus);
                tvActiveBadge = itemView.findViewById(R.id.tvItemActiveReaderBadge);
                tvBalance = itemView.findViewById(R.id.tvItemBalance);
                vStrip = itemView.findViewById(R.id.vItemStatusStrip);
            }
        }
    }
}
