package com.example.smartstudentid.ui.student;

import com.example.smartstudentid.ui.CardSnapshot;
import com.example.smartstudentid.ui.CardTapPrompt;
import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.example.smartstudentid.R;
import com.example.smartstudentid.ui.SmartDialog;
import com.example.smartstudentid.apdu.ApduClient;
import com.example.smartstudentid.apdu.ApduCommands;
import com.example.smartstudentid.apdu.CardResponse;
import com.example.smartstudentid.model.StudentCardRecord;
import com.example.smartstudentid.model.WalletTransactionRecord;
import com.example.smartstudentid.optimization.ApduThreadPool;
import com.example.smartstudentid.security.CardPin;
import com.example.smartstudentid.security.EncryptedCacheManager;
import com.example.smartstudentid.wallet.MerchantPaymentQr;
import com.example.smartstudentid.wallet.OnlineTopUp;
import com.example.smartstudentid.wallet.StudentAccount;
import com.example.smartstudentid.wallet.WalletHistoryGroups;
import com.example.smartstudentid.wallet.WalletMonthlySummary;
import com.example.smartstudentid.wallet.WalletPendingStore;
import com.example.smartstudentid.wallet.WalletRules;
import com.example.smartstudentid.wallet.WalletServerState;
import com.example.smartstudentid.wallet.WalletTxRef;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import java.text.DecimalFormat;
import java.text.DecimalFormatSymbols;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/**
 * E-Wallet tab (Phân hệ Ví điện tử chuẩn Nghiệp vụ Ngân hàng & EMV Smart Card).
 * Two balances: the account, which the bridge keeps and which a merchant QR or a fee is paid from with the wallet
 * PIN alone, and the card, which is spent at the POS. Bank money goes into the account; the student moves some of it
 * to the card with the card on the phone.
 */
public class SecurityOptLabFragment extends Fragment {

    private static final String NO_MERCHANT_TEXT =
            "Quét mã QR tại căng-tin, nhà xe, thư viện… để biết đơn vị nhận tiền.";

    private static final String FILTER_ALL = "ALL";
    private static final String FILTER_CREDIT = "CREDIT";
    private static final String FILTER_DEBIT = "DEBIT";

    private TextView tvWalletAccountNumber;
    private TextView tvWalletBalance;
    private TextView tvWalletOwnerInfo;
    private TextView tvWalletSyncBadge;
    private TextView tvWalletStatus;
    private TextView tvWalletTotalCredit;
    private TextView tvWalletTotalDebit;
    private TextView tvWalletMonthLabel;
    private TextView tvWalletMonthPrev;
    private TextView tvWalletMonthNext;
    private int summaryYear;
    private int summaryMonth;
    private MaterialButton btnToggleBalanceMask;
    private MaterialButton btnSyncWalletBalance;
    private MaterialButton btnChangeWalletPin;

    private TextView tvAccountBalance;
    private TextView tvAccountEntriesEmpty;
    private LinearLayout llAccountEntries;
    private MaterialCardView cardInvoices;
    private LinearLayout llInvoices;
    private EditText etToCardAmount;
    private MaterialButton btnToCard;
    private MaterialButton btnCheckToCard;
    /** The balance the bridge keeps, apart from the one on the card; null until the bridge has answered. */
    @Nullable
    private StudentAccount.State account;
    /** A card operation has the card; its own end takes the card off the phone, not the PIN dialog closing. */
    private boolean cardOpInFlight;
    private EditText etTopUpAmount;
    private MaterialButton btnCreateTopUpOrder;
    private TextView tvTopUpOrdersEmpty;
    private LinearLayout llTopUpOrders;
    private boolean topUpBusy = false;

    private MaterialButton btnScanPaymentQr;
    private TextView tvSelectedMerchant;
    private EditText etWalletDebitAmount;
    private EditText etWalletDebitNote;
    private MaterialButton btnWalletDebit;
    private MaterialButton btnBankPay;

    private MaterialButton btnFilterAll;
    private MaterialButton btnFilterCredit;
    private MaterialButton btnFilterDebit;
    private MaterialButton btnRefreshWalletHistory;
    private TextView tvWalletTxEmpty;
    private LinearLayout llWalletTransactions;

    private EncryptedCacheManager encryptedCacheManager;
    private WalletPendingStore pendingStore;
    private final List<WalletTransactionRecord> currentDisplaySource = new ArrayList<>();
    private ActivityResultLauncher<Intent> paymentScanLauncher;

    /** The payment request read from the merchant's QR; nothing can be paid before one is scanned. */
    @Nullable
    private MerchantPaymentQr scannedPayment;
    private String activeFilter = FILTER_ALL;
    private boolean balanceMasked = false;
    private int currentLiveBalance = 0;
    private boolean isProcessing = false;

    /** How often the visible wallet screen asks the bridge whether the card paid somewhere else (the POS). */
    private static final long WALLET_POLL_MS = 2000L;
    private final Handler walletPollHandler = new Handler(Looper.getMainLooper());
    private final Runnable walletPollTask = this::pollWalletState;
    private boolean walletPolling;
    private boolean walletPollInFlight;
    /** Newest transaction id the screen has shown, -1 before the first answer. */
    private long lastSeenWalletTxId = -1L;
    /** Bumped whenever the card itself gave the balance, so an answer asked for before that is dropped. */
    private int localBalanceGen;

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        paymentScanLauncher = registerForActivityResult(
                new ActivityResultContracts.StartActivityForResult(),
                result -> {
                    if (result.getResultCode() != Activity.RESULT_OK || result.getData() == null || !isAdded()) {
                        return;
                    }
                    MerchantPaymentQr qr = MerchantPaymentQr.parse(
                            result.getData().getStringExtra(QrScannerActivity.EXTRA_QR_CONTENT));
                    if (qr == null) {
                        Toast.makeText(requireContext(),
                                "Đây không phải mã QR thanh toán hợp lệ của Học viện.", Toast.LENGTH_LONG).show();
                        return;
                    }
                    applyScannedPayment(qr);
                });
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_security_opt_lab, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        encryptedCacheManager = EncryptedCacheManager.getInstance(requireContext());
        pendingStore = new WalletPendingStore(encryptedCacheManager.getRawSharedPreferences());

        bindViews(view);
        setupListeners(view);
        resetPaymentForm();
        updateFilterButtonStyles();
        bindCachedHeader();
        showCachedBalanceState();
        loadWalletTransactions();
    }

    @Override
    public void onResume() {
        super.onResume();
        if (encryptedCacheManager != null) {
            bindCachedHeader();
            showCachedBalanceState();
            loadWalletTransactions();
            // Coming back from the payment page: show whether the gateway confirmed the payment
            loadTopUpOrders(false);
            loadAccount();
            startWalletPolling();
        }
    }

    @Override
    public void onPause() {
        stopWalletPolling();
        super.onPause();
    }

    // ---------------------------------------------------------------- live balance (payments away from the phone)

    private void startWalletPolling() {
        if (walletPolling) return;
        walletPolling = true;
        lastSeenWalletTxId = -1L;
        walletPollHandler.post(walletPollTask);
    }

    private void stopWalletPolling() {
        walletPolling = false;
        walletPollHandler.removeCallbacks(walletPollTask);
    }

    /**
     * A POS payment is made by the bridge with the card on the POS, so the phone hears of it only from the bridge,
     * which has already checked the card's signed receipt. Ask for the balance and newest transaction and show any
     * change right away. Skipped while this screen has the card itself, which reads the balance from the chip.
     */
    private void pollWalletState() {
        if (!walletPolling || !isAdded()) return;
        String studentId = getCurrentStudentId();
        if (walletPollInFlight || isProcessing || cardOpInFlight || studentId.isEmpty()) {
            walletPollHandler.postDelayed(walletPollTask, WALLET_POLL_MS);
            return;
        }
        walletPollInFlight = true;
        final int gen = localBalanceGen;
        // Always off the main thread: this is network I/O, whatever the optimisation mode
        ApduThreadPool.getInstance().executeAsyncOnPool(
                () -> ApduClient.getInstance().fetchWalletState(studentId),
                new ApduThreadPool.TaskCallback<WalletServerState>() {
                    @Override
                    public void onComplete(WalletServerState state, long mainBlockedMs, long totalMs) {
                        walletPollInFlight = false;
                        if (walletPolling && isAdded()) {
                            applyWalletState(state, studentId, gen);
                            walletPollHandler.postDelayed(walletPollTask, WALLET_POLL_MS);
                        }
                    }

                    @Override
                    public void onError(Exception e) {
                        walletPollInFlight = false;
                        if (walletPolling && isAdded()) walletPollHandler.postDelayed(walletPollTask, WALLET_POLL_MS);
                    }
                });
    }

    private void applyWalletState(@Nullable WalletServerState state, String studentId, int gen) {
        if (state == null || !studentId.equals(getCurrentStudentId())) return;
        // The card gave a balance while this answer was on its way, or the screen has the card now
        if (gen != localBalanceGen || isProcessing || cardOpInFlight) return;
        WalletServerState.Decision d = state.decide(studentId, lastSeenWalletTxId,
                currentLiveBalance, pendingStore.forStudent(studentId).size());
        // Money came in or went out of the account, such as a transfer the bridge has just found on the statement
        if (account != null && state.accountBalance >= 0 && state.accountBalance != account.balance) {
            loadAccount();
            loadTopUpOrders(false);
        }
        boolean firstAnswer = lastSeenWalletTxId < 0;
        lastSeenWalletTxId = state.lastTxId;
        if (d.adoptBalance) {
            int before = currentLiveBalance;
            currentLiveBalance = state.balance;
            StudentCardRecord cached = encryptedCacheManager.getStudentProfile();
            if (cached != null) {
                cached.setWalletBalance(state.balance);
                encryptedCacheManager.saveStudentProfile(cached);
            }
            renderBalanceText();
            tvWalletSyncBadge.setText("● Đã cập nhật theo giao dịch mới nhất");
            if (!firstAnswer && d.reloadHistory) {
                int diff = state.balance - before;
                Toast.makeText(requireContext(), "Số dư trên thẻ vừa thay đổi " + (diff < 0 ? "-" : "+")
                        + formatVnd(Math.abs(diff)) + ", còn " + formatVnd(state.balance) + ".",
                        Toast.LENGTH_SHORT).show();
            }
        }
        if (d.reloadHistory) {
            loadWalletTransactions();
        }
    }

    private void bindViews(View view) {
        tvWalletAccountNumber = view.findViewById(R.id.tvWalletAccountNumber);
        tvWalletBalance = view.findViewById(R.id.tvWalletBalance);
        tvWalletOwnerInfo = view.findViewById(R.id.tvWalletOwnerInfo);
        tvWalletSyncBadge = view.findViewById(R.id.tvWalletSyncBadge);
        tvWalletStatus = view.findViewById(R.id.tvWalletStatus);
        tvWalletTotalCredit = view.findViewById(R.id.tvWalletTotalCredit);
        tvWalletTotalDebit = view.findViewById(R.id.tvWalletTotalDebit);
        tvWalletMonthLabel = view.findViewById(R.id.tvWalletMonthLabel);
        tvWalletMonthPrev = view.findViewById(R.id.tvWalletMonthPrev);
        tvWalletMonthNext = view.findViewById(R.id.tvWalletMonthNext);
        int[] thisMonth = WalletMonthlySummary.monthOf(nowSeconds(), TimeZone.getDefault());
        summaryYear = thisMonth[0];
        summaryMonth = thisMonth[1];
        tvWalletMonthPrev.setOnClickListener(v -> shiftSummaryMonth(-1));
        tvWalletMonthNext.setOnClickListener(v -> shiftSummaryMonth(1));
        btnToggleBalanceMask = view.findViewById(R.id.btnToggleBalanceMask);
        btnSyncWalletBalance = view.findViewById(R.id.btnSyncWalletBalance);
        btnChangeWalletPin = view.findViewById(R.id.btnChangeWalletPin);

        tvAccountBalance = view.findViewById(R.id.tvAccountBalance);
        tvAccountEntriesEmpty = view.findViewById(R.id.tvAccountEntriesEmpty);
        llAccountEntries = view.findViewById(R.id.llAccountEntries);
        cardInvoices = view.findViewById(R.id.cardInvoices);
        llInvoices = view.findViewById(R.id.llInvoices);
        etToCardAmount = view.findViewById(R.id.etToCardAmount);
        btnToCard = view.findViewById(R.id.btnToCard);
        btnCheckToCard = view.findViewById(R.id.btnCheckToCard);
        etTopUpAmount = view.findViewById(R.id.etTopUpAmount);
        btnCreateTopUpOrder = view.findViewById(R.id.btnCreateTopUpOrder);
        tvTopUpOrdersEmpty = view.findViewById(R.id.tvTopUpOrdersEmpty);
        llTopUpOrders = view.findViewById(R.id.llTopUpOrders);

        btnScanPaymentQr = view.findViewById(R.id.btnScanPaymentQr);
        tvSelectedMerchant = view.findViewById(R.id.tvSelectedMerchant);
        etWalletDebitAmount = view.findViewById(R.id.etWalletDebitAmount);
        etWalletDebitNote = view.findViewById(R.id.etWalletDebitNote);
        btnWalletDebit = view.findViewById(R.id.btnWalletDebit);
        btnBankPay = view.findViewById(R.id.btnBankPay);

        btnFilterAll = view.findViewById(R.id.btnFilterAll);
        btnFilterCredit = view.findViewById(R.id.btnFilterCredit);
        btnFilterDebit = view.findViewById(R.id.btnFilterDebit);
        btnRefreshWalletHistory = view.findViewById(R.id.btnRefreshWalletHistory);
        tvWalletTxEmpty = view.findViewById(R.id.tvWalletTxEmpty);
        llWalletTransactions = view.findViewById(R.id.llWalletTransactions);
    }

    private void setupListeners(View view) {
        btnToggleBalanceMask.setOnClickListener(v -> {
            balanceMasked = !balanceMasked;
            btnToggleBalanceMask.setText(balanceMasked ? "Hiện số dư" : "Ẩn số dư");
            renderBalanceText();
        });

        btnSyncWalletBalance.setOnClickListener(v -> CardTapPrompt.require(requireContext(),
                "Đọc số dư ví trên thẻ", () -> syncBalanceFromCard(true, true)));
        btnChangeWalletPin.setOnClickListener(v -> showChangeWalletPinDialog());
        view.findViewById(R.id.tvForgotWalletPin).setOnClickListener(v -> showForgotWalletPin());

        int[][] quick = {
                {R.id.btnTopUpQuick50, 50_000}, {R.id.btnTopUpQuick100, 100_000},
                {R.id.btnTopUpQuick200, 200_000}, {R.id.btnTopUpQuick500, 500_000}
        };
        for (int[] q : quick) {
            final int quickAmount = q[1];
            view.findViewById(q[0]).setOnClickListener(v -> {
                etTopUpAmount.setText(String.valueOf(quickAmount));
                etTopUpAmount.setSelection(etTopUpAmount.getText().length());
            });
        }
        btnCreateTopUpOrder.setOnClickListener(v -> handleCreateTopUpOrder());
        view.findViewById(R.id.btnRefreshTopUpOrders).setOnClickListener(v -> loadTopUpOrders(true));
        btnToCard.setOnClickListener(v -> handleToCardClick());
        btnCheckToCard.setOnClickListener(v -> askPinForCard(0));
        btnScanPaymentQr.setOnClickListener(v -> {
            Intent intent = new Intent(requireContext(), QrScannerActivity.class);
            intent.putExtra(QrScannerActivity.EXTRA_SCAN_MODE, QrScannerActivity.MODE_PAYMENT);
            paymentScanLauncher.launch(intent);
        });
        btnWalletDebit.setOnClickListener(v -> handlePayClick());
        btnBankPay.setOnClickListener(v -> handleBankPayClick());

        btnFilterAll.setOnClickListener(v -> setHistoryFilter(FILTER_ALL));
        btnFilterCredit.setOnClickListener(v -> setHistoryFilter(FILTER_CREDIT));
        btnFilterDebit.setOnClickListener(v -> setHistoryFilter(FILTER_DEBIT));
        btnRefreshWalletHistory.setOnClickListener(v -> loadWalletTransactions());
    }

    // ---------------------------------------------------------------- online top-up (bank transfer)

    private void handleCreateTopUpOrder() {
        if (topUpBusy) return;
        if (getCurrentStudentId().isEmpty()) {
            Toast.makeText(requireContext(), StudentCardRecord.NO_PROFILE_MESSAGE, Toast.LENGTH_LONG).show();
            return;
        }
        long amount = parseAmountInput(etTopUpAmount);
        String invalid = amount < 0 ? "Hãy nhập số tiền cần nạp." : OnlineTopUp.validateAmount(amount);
        if (invalid != null) {
            etTopUpAmount.setError(invalid);
            return;
        }
        setTopUpBusy(true);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().createTopUpOrder(amount),
                (res, mainBlockedMs, totalMs) -> {
                    if (!isAdded()) return;
                    setTopUpBusy(false);
                    OnlineTopUp.Order order = res != null && res.isOk() ? OnlineTopUp.parseCreatedOrder(res.body) : null;
                    if (order == null) {
                        Toast.makeText(requireContext(), res != null
                                ? res.extractMessage("Không tạo được lệnh nạp, vui lòng thử lại.")
                                : "Không tạo được lệnh nạp, vui lòng thử lại.", Toast.LENGTH_LONG).show();
                        return;
                    }
                    etTopUpAmount.setText("");
                    loadTopUpOrders(false);
                    showTopUpOrderDialog(order);
                });
    }

    private void showTopUpOrderDialog(OnlineTopUp.Order order) {
        if (!isAdded()) return;
        String expires = new SimpleDateFormat("HH:mm dd/MM", Locale.getDefault())
                .format(new Date(order.expiresAt * 1000L));
        SmartDialog d = SmartDialog.create(requireContext())
                .icon(R.drawable.ic_nav_wallet, SmartDialog.Tone.BLUE)
                .title("Lệnh nạp " + formatVnd(order.amount))
                .subtitle("Đang chờ thanh toán")
                .infoRow("Mã lệnh", order.orderId, false)
                .infoRow("Nội dung chuyển khoản", order.transferContent, true)
                .infoRow("Số tiền", formatVnd(order.amount), true)
                .infoRow("Hạn thanh toán", expires, false)
                .message("Chuyển khoản xong, tiền tự vào số dư tài khoản.");
        if (order.canOpenPaymentPage()) {
            if (!order.isRealBank()) d.note("Cổng thanh toán THỬ NGHIỆM, không chuyển tiền thật.");
            d.secondary("Đóng", null)
                    .primary(order.isRealBank() ? "Mở mã chuyển khoản" : "Mở cổng thanh toán", x -> {
                        openPaymentPage(order);
                        return true;
                    });
        } else {
            d.primary("Đóng", null);
        }
        d.show();
    }

    private void openPaymentPage(OnlineTopUp.Order order) {
        String url = OnlineTopUp.paymentPageUrl(ApduClient.getInstance().getServerBaseUrl(), order.orderId,
                order.isRealBank());
        if (url == null) {
            Toast.makeText(requireContext(), "Không mở được trang thanh toán.", Toast.LENGTH_SHORT).show();
            return;
        }
        startActivity(new Intent(requireContext(), PaymentPageActivity.class).putExtra(PaymentPageActivity.EXTRA_URL, url));
    }

    private void loadTopUpOrders(boolean showToast) {
        if (llTopUpOrders == null) return;
        if (getCurrentStudentId().isEmpty()) {
            renderTopUpOrders(new OnlineTopUp.Listing());
            return;
        }
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().fetchTopUpOrders(),
                (res, mainBlockedMs, totalMs) -> {
                    if (!isAdded()) return;
                    if (res == null || !res.isOk()) {
                        if (showToast) {
                            Toast.makeText(requireContext(), res != null
                                    ? res.extractMessage("Không tải được lệnh nạp.")
                                    : "Không tải được lệnh nạp.", Toast.LENGTH_SHORT).show();
                        }
                        return;
                    }
                    OnlineTopUp.Listing listing = OnlineTopUp.parseListing(res.body);
                    renderTopUpOrders(listing);
                    if (showToast) {
                        loadAccount();
                        Toast.makeText(requireContext(), "Đã cập nhật. Tiền đã nhận nằm trong số dư tài khoản.",
                                Toast.LENGTH_SHORT).show();
                    }
                });
    }

    private void renderTopUpOrders(OnlineTopUp.Listing listing) {
        btnCheckToCard.setVisibility(listing.unknownCount > 0 ? View.VISIBLE : View.GONE);
        llTopUpOrders.removeAllViews();
        int shown = Math.min(5, listing.orders.size());
        tvTopUpOrdersEmpty.setVisibility(shown == 0 ? View.VISIBLE : View.GONE);
        float density = getResources().getDisplayMetrics().density;
        SimpleDateFormat fmt = new SimpleDateFormat("HH:mm dd/MM", Locale.getDefault());
        for (int i = 0; i < shown; i++) {
            OnlineTopUp.Order o = listing.orders.get(i);
            LinearLayout row = new LinearLayout(requireContext());
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, (int) (6 * density), 0, (int) (6 * density));

            TextView tv = new TextView(requireContext());
            String when = o.isAwaitingPayment()
                    ? "Hạn " + fmt.format(new Date(o.expiresAt * 1000L))
                    : fmt.format(new Date(o.createdAt * 1000L));
            tv.setText("+" + formatVnd(o.amount) + " • " + o.orderId + "\n"
                    + OnlineTopUp.statusLabel(o.status) + " • " + when);
            tv.setTextSize(12f);
            tv.setTextColor(ContextCompat.getColor(requireContext(), topUpStatusColor(o.status)));
            tv.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            row.addView(tv);

            if (o.canOpenPaymentPage()) {
                TextView pay = new TextView(requireContext());
                pay.setText("Thanh toán ›");
                pay.setTextSize(13f);
                pay.setTypeface(null, Typeface.BOLD);
                pay.setTextColor(ContextCompat.getColor(requireContext(), R.color.brand_600));
                int pad = (int) (8 * density);
                pay.setPadding(pad, pad, 0, pad);
                pay.setOnClickListener(v -> openPaymentPage(o));
                row.addView(pay);
            }
            llTopUpOrders.addView(row);
        }
    }

    private static int topUpStatusColor(String status) {
        if (OnlineTopUp.APPLIED.equals(status)) return R.color.emerald_700;
        if (OnlineTopUp.PAID.equals(status) || OnlineTopUp.APPLYING.equals(status)) return R.color.brand_700;
        if (OnlineTopUp.UNKNOWN.equals(status) || OnlineTopUp.REFUNDING.equals(status)) return R.color.amber_600;
        if (OnlineTopUp.EXPIRED.equals(status)) return R.color.slate_400;
        return R.color.slate_700;
    }

    private void setTopUpBusy(boolean busy) {
        topUpBusy = busy;
        btnCreateTopUpOrder.setEnabled(!busy);
        btnToCard.setEnabled(!busy && !isProcessing);
        btnCheckToCard.setEnabled(!busy && !isProcessing);
        btnWalletDebit.setEnabled(!busy && !isProcessing && scannedPayment != null);
        btnBankPay.setEnabled(!busy && scannedPayment != null);
    }

    // ---------------------------------------------------------------- PIN pad

    private interface PinEntered {
        void onPin(String pin, PinPad pad);
    }

    /** The wallet PIN keypad. It takes one PIN, then waits until it is closed or asked for another try. */
    private final class PinPad {
        private final Dialog dialog = new Dialog(requireContext());
        private final char[] typed = new char[CardPin.LENGTH];
        private int length;
        private boolean submitting;
        /** The card is on the phone for this PIN: giving up takes it off. */
        private boolean withCard;
        private final LinearLayout dots;
        private final TextView tvError;

        PinPad(String title, String subtitle, boolean withCard, PinEntered entered) {
            this.withCard = withCard;
            View view = LayoutInflater.from(requireContext()).inflate(R.layout.dialog_pin_pad, null, false);
            dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
            dialog.setContentView(view);
            dialog.setCancelable(true);
            if (dialog.getWindow() != null) {
                dialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
                int width = Math.round(getResources().getDisplayMetrics().widthPixels * 0.90f);
                dialog.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
            }
            dots = view.findViewById(R.id.pinDotsContainer);
            tvError = view.findViewById(R.id.tvPinPopupError);
            ((TextView) view.findViewById(R.id.tvPinPopupTitle)).setText(title);
            ((TextView) view.findViewById(R.id.tvPinPopupSubtitle)).setText(subtitle);
            renderWalletPinDots(dots, 0);

            int[] digitIds = {
                    R.id.btnPin0, R.id.btnPin1, R.id.btnPin2, R.id.btnPin3, R.id.btnPin4,
                    R.id.btnPin5, R.id.btnPin6, R.id.btnPin7, R.id.btnPin8, R.id.btnPin9
            };
            for (int i = 0; i < digitIds.length; i++) {
                final char digit = (char) ('0' + i);
                view.findViewById(digitIds[i]).setOnClickListener(v -> {
                    if (submitting || length >= CardPin.LENGTH) return;
                    typed[length++] = digit;
                    tvError.setText("");
                    renderWalletPinDots(dots, length);
                    if (length == CardPin.LENGTH) {
                        submitting = true;
                        String pin = new String(typed);
                        clear();
                        entered.onPin(pin, this);
                    }
                });
            }
            view.findViewById(R.id.btnPinBackspace).setOnClickListener(v -> {
                if (submitting || length == 0) return;
                typed[--length] = '\0';
                renderWalletPinDots(dots, length);
            });
            // Once sent, the bridge finishes the operation; closing only hides the keypad
            view.findViewById(R.id.btnClosePinPopup).setOnClickListener(v -> dialog.dismiss());
            dialog.setOnDismissListener(d -> {
                clear();
                // Given up before the card was used; a running operation takes the card off itself
                if (this.withCard && !cardOpInFlight) CardTapPrompt.release();
            });
            com.example.smartstudentid.security.BaseSecureActivity.applyWindowFlagSecure(dialog.getWindow(), true);
            dialog.show();
        }

        private void clear() {
            java.util.Arrays.fill(typed, '\0');
            length = 0;
        }

        void working(String text) {
            tvError.setText(text);
        }

        /** False when the student has closed the keypad meanwhile, so the caller must tell them another way. */
        boolean retry(String error) {
            if (!dialog.isShowing()) return false;
            submitting = false;
            renderWalletPinDots(dots, 0);
            tvError.setText(error);
            return true;
        }

        void cardReleased() {
            withCard = false;
            CardTapPrompt.release();
        }

        void close() {
            if (dialog.isShowing()) dialog.dismiss();
        }
    }

    private void toastLong(String text) {
        Toast.makeText(requireContext(), text, Toast.LENGTH_LONG).show();
    }

    // ---------------------------------------------------------------- account balance and fees

    private void loadAccount() {
        if (getCurrentStudentId().isEmpty()) return;
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().fetchAccount(),
                (res, mainBlockedMs, totalMs) -> {
                    if (!isAdded()) return;
                    StudentAccount.State state = res != null && res.isOk() ? StudentAccount.parseState(res.body) : null;
                    if (state == null) return;
                    account = state;
                    renderBalanceText();
                    renderAccountEntries();
                });
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().fetchInvoices(),
                (res, mainBlockedMs, totalMs) -> {
                    if (!isAdded()) return;
                    List<StudentAccount.Invoice> invoices =
                            res != null && res.isOk() ? StudentAccount.parseInvoices(res.body) : null;
                    if (invoices != null) renderInvoices(invoices);
                });
    }

    private void renderAccountEntries() {
        llAccountEntries.removeAllViews();
        tvAccountEntriesEmpty.setVisibility(account.entries.isEmpty() ? View.VISIBLE : View.GONE);
        int shown = Math.min(10, account.entries.size());
        for (int i = 0; i < shown; i++) {
            StudentAccount.Entry e = account.entries.get(i);
            String detail = formatFullTimestamp(e.at) + (e.description.isEmpty() ? "" : " • " + e.description);
            llAccountEntries.addView(moneyRow(e.counterparty, detail,
                    (e.amount > 0 ? "+" : "-") + formatVnd(Math.abs(e.amount)),
                    e.amount > 0 ? R.color.emerald_700 : R.color.slate_900, null, null));
        }
    }

    private void renderInvoices(List<StudentAccount.Invoice> invoices) {
        cardInvoices.setVisibility(invoices.isEmpty() ? View.GONE : View.VISIBLE);
        llInvoices.removeAllViews();
        int paidShown = 0;
        for (StudentAccount.Invoice i : invoices) {
            // Open ones come first; of the paid ones the latest few are enough
            if (!i.isOpen() && ++paidShown > 3) break;
            llInvoices.addView(moneyRow(i.title, i.statusLine(), formatVnd(i.amount),
                    !i.isOpen() ? R.color.emerald_700 : i.overdue ? R.color.amber_600 : R.color.slate_900,
                    i.isOpen() ? "Nộp ›" : null, v -> showInvoiceDialog(i)));
        }
    }

    /** A title and detail on the left, an amount and maybe an action under it on the right. */
    private View moneyRow(String title, String detail, String amount, int amountColor,
                          @Nullable String action, @Nullable View.OnClickListener onAction) {
        float density = getResources().getDisplayMetrics().density;
        LinearLayout row = new LinearLayout(requireContext());
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, (int) (8 * density), 0, (int) (8 * density));

        LinearLayout left = new LinearLayout(requireContext());
        left.setOrientation(LinearLayout.VERTICAL);
        left.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        left.addView(plainText(title, 14f, R.color.slate_900, true, false));
        left.addView(plainText(detail, 12f, R.color.slate_500, false, false));

        LinearLayout right = new LinearLayout(requireContext());
        right.setOrientation(LinearLayout.VERTICAL);
        right.setGravity(Gravity.END);
        right.setPadding((int) (10 * density), 0, 0, 0);
        right.addView(plainText(amount, 14f, amountColor, true, true));
        if (action != null) {
            TextView tv = plainText(action, 13f, R.color.brand_600, true, true);
            tv.setPadding(0, (int) (4 * density), 0, 0);
            right.addView(tv);
            row.setClickable(true);
            row.setFocusable(true);
            row.setOnClickListener(onAction);
        }
        row.addView(left);
        row.addView(right);
        return row;
    }

    private TextView plainText(String text, float size, int color, boolean bold, boolean end) {
        TextView tv = new TextView(requireContext());
        tv.setText(text);
        tv.setTextSize(size);
        tv.setTextColor(ContextCompat.getColor(requireContext(), color));
        if (end) tv.setGravity(Gravity.END);
        if (bold) tv.setTypeface(null, Typeface.BOLD);
        return tv;
    }

    private void showInvoiceDialog(StudentAccount.Invoice invoice) {
        if (topUpBusy || isProcessing) return;
        boolean enough = account != null && WalletRules.canAfford(account.balance, invoice.amount);
        SmartDialog d = SmartDialog.create(requireContext())
                .icon(R.drawable.ic_school, SmartDialog.Tone.BLUE)
                .title(invoice.title)
                .subtitle(invoice.statusLine())
                .infoRow("Số tiền", formatVnd(invoice.amount), true)
                .infoRow("Số dư tài khoản", account == null ? "—" : formatVnd(account.balance), false);
        if (enough) {
            d.secondary("Chuyển khoản", x -> {
                payInvoiceByTransfer(invoice);
                return true;
            }).primary("Trả bằng số dư", x -> {
                payFromAccount("Nộp " + formatVnd(invoice.amount) + " • " + invoice.title,
                        (pin, requestId) -> ApduClient.getInstance().payInvoiceFromAccount(invoice.id, pin, requestId), null);
                return true;
            });
        } else {
            d.note("Số dư tài khoản không đủ. Hãy chuyển khoản ngân hàng, hoặc nạp thêm rồi quay lại.")
                    .secondary("Đóng", null)
                    .primary("Chuyển khoản", x -> {
                        payInvoiceByTransfer(invoice);
                        return true;
                    });
        }
        d.show();
    }

    private void payInvoiceByTransfer(StudentAccount.Invoice invoice) {
        setTopUpBusy(true);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().createInvoiceTransfer(invoice.id),
                (res, mainBlockedMs, totalMs) -> openCreatedTransfer(res, null));
    }

    /** Opens the payment page of the transfer order in this answer, or says why there is none. */
    private void openCreatedTransfer(@Nullable ApduClient.HttpJsonResult res, @Nullable Runnable onOpened) {
        if (!isAdded()) return;
        setTopUpBusy(false);
        OnlineTopUp.Order order = res != null && res.isOk() ? OnlineTopUp.parseCreatedOrder(res.body) : null;
        if (order == null || !order.canOpenPaymentPage()) {
            String failed = "Không tạo được lệnh chuyển khoản, vui lòng thử lại.";
            toastLong(res != null ? res.extractMessage(failed) : failed);
            loadAccount();
            return;
        }
        if (onOpened != null) onOpened.run();
        openPaymentPage(order);
    }

    // ---------------------------------------------------------------- paying from the account (no card)

    private interface AccountPayment {
        ApduClient.HttpJsonResult send(String pin, String requestId);
    }

    /** Asks for the wallet PIN and pays. Only the first time, or after too many wrong PINs, is the card needed. */
    private void payFromAccount(String subtitle, AccountPayment payment, @Nullable Runnable onPaid) {
        // One id for this payment however often it is sent, so an answer that got lost never means paying twice
        String requestId = java.util.UUID.randomUUID().toString();
        if (account == null || account.pinReady) {
            new PinPad("Nhập PIN Ví", subtitle, false,
                    (pin, pad) -> sendAccountPayment(pad, pin, requestId, subtitle, payment, onPaid));
        } else {
            confirmPinWithCard(subtitle, requestId, payment, onPaid);
        }
    }

    private void confirmPinWithCard(String subtitle, String requestId, AccountPayment payment, @Nullable Runnable onPaid) {
        SmartDialog.create(requireContext())
                .icon(R.drawable.ic_lock, SmartDialog.Tone.BLUE)
                .title("Xác nhận PIN Ví bằng thẻ")
                .message("Áp thẻ vào điện thoại một lần để xác nhận PIN Ví. Từ lần sau, thanh toán bằng số dư tài khoản "
                        + "chỉ cần nhập PIN, không cần thẻ.")
                .secondary("Để sau", null)
                .primary("Áp thẻ", x -> {
                    CardTapPrompt.require(requireContext(), "Xác nhận PIN Ví", () -> new PinPad("Nhập PIN Ví", subtitle, true,
                            (pin, pad) -> activateThenPay(pad, pin, requestId, subtitle, payment, onPaid)));
                    return true;
                })
                .show();
    }

    private void activateThenPay(PinPad pad, String pin, String requestId, String subtitle, AccountPayment payment,
                                 @Nullable Runnable onPaid) {
        pad.working("Đang kiểm tra PIN trên thẻ...");
        cardOpInFlight = true;
        setTopUpBusy(true);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().activateAccountPin(pin),
                (res, mainBlockedMs, totalMs) -> {
                    cardOpInFlight = false;
                    if (!isAdded()) return;
                    setTopUpBusy(false);
                    StudentAccount.Payment r = res != null ? StudentAccount.parsePayment(res.body) : null;
                    if (r != null && r.isWrongPin() && pad.retry(r.message)) return;
                    pad.cardReleased();
                    if (r == null || !r.ok) {
                        pad.close();
                        String failed = "Chưa xác nhận được PIN Ví, vui lòng thử lại.";
                        toastLong(res != null ? res.extractMessage(failed) : failed);
                        return;
                    }
                    ApduClient.getInstance().setTransientWalletPin(pin);
                    if (account != null) account.pinReady = true;
                    sendAccountPayment(pad, pin, requestId, subtitle, payment, onPaid);
                });
    }

    private void sendAccountPayment(PinPad pad, String pin, String requestId, String subtitle, AccountPayment payment,
                                    @Nullable Runnable onPaid) {
        pad.working("Đang thanh toán...");
        setTopUpBusy(true);
        ApduThreadPool.getInstance().execute(
                () -> payment.send(pin, requestId),
                (res, mainBlockedMs, totalMs) -> {
                    if (!isAdded()) return;
                    setTopUpBusy(false);
                    StudentAccount.Payment r = res != null ? StudentAccount.parsePayment(res.body) : null;
                    if (r == null) {
                        loadAccount();
                        if (!pad.retry("Chưa nhận được trả lời. Nhập lại PIN để kiểm tra, không bị trừ tiền hai lần.")) {
                            toastLong("Chưa rõ kết quả thanh toán. Hãy xem mục Giao dịch tài khoản trước khi trả lại.");
                        }
                        return;
                    }
                    if (r.isWrongPin() && pad.retry(r.message)) return;
                    pad.close();
                    if (r.needsCard()) {
                        if (account != null) account.pinReady = false;
                        confirmPinWithCard(subtitle, requestId, payment, onPaid);
                        return;
                    }
                    loadAccount();
                    if (!r.ok) {
                        toastLong(r.message.isEmpty() ? "Thanh toán không thành công, chưa trừ tiền." : r.message);
                        return;
                    }
                    if (onPaid != null) onPaid.run();
                    SmartDialog.create(requireContext())
                            .icon(R.drawable.ic_verified, SmartDialog.Tone.GREEN)
                            .title("-" + formatVnd(r.amount))
                            .subtitle("Thanh toán thành công")
                            .infoRow("Đơn vị thụ hưởng", r.payee, false)
                            .infoRow("Mã giao dịch", r.txRef, true)
                            .infoRow("Thời gian", formatFullTimestamp(r.paidAt), false)
                            .infoRow("Nguồn tiền", "Số dư tài khoản", false)
                            .infoRow("Số dư tài khoản còn", formatVnd(r.balanceAfter), true)
                            .primary("Đóng", null)
                            .show();
                });
    }

    // ---------------------------------------------------------------- from the account to the card

    private void handleToCardClick() {
        if (topUpBusy || isProcessing) return;
        if (getCurrentStudentId().isEmpty()) {
            toastLong(StudentCardRecord.NO_PROFILE_MESSAGE);
            return;
        }
        long amount = parseAmountInput(etToCardAmount);
        String invalid = amount < 0 ? "Hãy nhập số tiền cần chuyển."
                : StudentAccount.toCardError(amount, account == null ? Long.MAX_VALUE : account.balance);
        if (invalid != null) {
            etToCardAmount.setError(invalid);
            return;
        }
        askPinForCard(amount);
    }

    /** Amount 0 only finds out what became of an earlier move whose answer was lost. */
    private void askPinForCard(long amount) {
        String what = amount > 0 ? "Chuyển " + formatVnd(amount) + " sang thẻ" : "Đối soát với thẻ";
        CardTapPrompt.require(requireContext(), what, () -> {
            if (!isAdded()) return;
            new PinPad(what, "Giữ thẻ áp vào điện thoại rồi nhập PIN Ví", true, (pin, pad) -> executeToCard(amount, pin, pad));
        });
    }

    /** The bridge checks the PIN on the card, takes the money from the account and writes it with an issuer-approved credit. */
    private void executeToCard(long amount, String pin, PinPad pad) {
        pad.working("Đang ghi lên thẻ, giữ thẻ áp vào điện thoại...");
        cardOpInFlight = true;
        setTopUpBusy(true);
        setProcessingState(true, null);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().moveAccountToCard(amount, pin),
                (res, mainBlockedMs, totalMs) -> {
                    cardOpInFlight = false;
                    if (!isAdded()) return;
                    setProcessingState(false, null);
                    setTopUpBusy(false);
                    OnlineTopUp.ClaimResult r = res != null ? OnlineTopUp.parseClaim(res.body) : null;
                    if (r != null && r.isWrongPin() && pad.retry(r.message.isEmpty() ? "Sai PIN Ví." : r.message)) {
                        return;
                    }
                    pad.cardReleased();
                    pad.close();
                    showCachedBalanceState();
                    if (r != null && r.balanceAfter >= 0) {
                        currentLiveBalance = (int) r.balanceAfter;
                        localBalanceGen++;
                        CardSnapshot.saveBalance(requireContext(), currentLiveBalance);
                        renderBalanceText();
                        showCachedBalanceState();
                    }
                    if (r != null && r.ok) {
                        ApduClient.getInstance().setTransientWalletPin(pin);
                        etToCardAmount.setText("");
                        toastLong(amount == 0 ? "Đã đối soát xong với thẻ."
                                : "Đã chuyển " + formatVnd(r.appliedTotal()) + " sang thẻ.");
                    } else {
                        String failed = "Chưa chuyển được tiền sang thẻ, vui lòng thử lại.";
                        toastLong(res != null ? res.extractMessage(failed) : failed);
                    }
                    loadAccount();
                    loadWalletTransactions();
                    loadTopUpOrders(false);
                });
    }

    private void applyScannedPayment(MerchantPaymentQr qr) {
        scannedPayment = qr;
        tvSelectedMerchant.setText("Đơn vị nhận: " + qr.merchantName + "\nMã đơn vị: " + qr.merchantCode
                + (qr.hasFixedAmount() ? " • Số tiền do đơn vị đặt" : " • Bạn tự nhập số tiền"));
        etWalletDebitAmount.setEnabled(!qr.hasFixedAmount());
        etWalletDebitAmount.setText(qr.hasFixedAmount() ? String.valueOf(qr.amount) : "");
        etWalletDebitNote.setText(qr.note);
        btnWalletDebit.setEnabled(!isProcessing && !topUpBusy);
        btnBankPay.setEnabled(!topUpBusy);
        if (!qr.hasFixedAmount()) etWalletDebitAmount.requestFocus();
    }

    private void resetPaymentForm() {
        scannedPayment = null;
        tvSelectedMerchant.setText(NO_MERCHANT_TEXT);
        etWalletDebitAmount.setText("");
        etWalletDebitAmount.setEnabled(false);
        etWalletDebitNote.setText("");
        btnWalletDebit.setEnabled(false);
        btnBankPay.setEnabled(false);
    }

    private void setHistoryFilter(String filter) {
        activeFilter = filter;
        updateFilterButtonStyles();
        renderFilteredTransactions();
    }

    private void updateFilterButtonStyles() {
        applyFilterStyle(btnFilterAll, FILTER_ALL.equals(activeFilter));
        applyFilterStyle(btnFilterCredit, FILTER_CREDIT.equals(activeFilter));
        applyFilterStyle(btnFilterDebit, FILTER_DEBIT.equals(activeFilter));
    }

    private void applyFilterStyle(MaterialButton btn, boolean active) {
        btn.setBackgroundTintList(ColorStateList.valueOf(ContextCompat.getColor(
                requireContext(), active ? R.color.brand_600 : R.color.brand_50)));
        btn.setTextColor(ContextCompat.getColor(
                requireContext(), active ? R.color.white : R.color.brand_600));
    }

    private String getCurrentStudentId() {
        return StudentCardRecord.idOf(encryptedCacheManager.getStudentProfile());
    }

    private void bindCachedHeader() {
        StudentCardRecord rec = encryptedCacheManager.getStudentProfile();
        String id = getCurrentStudentId();
        String name = (rec != null && rec.getFullName() != null && !rec.getFullName().isEmpty())
                ? rec.getFullName()
                : "chưa có hồ sơ thẻ";
        currentLiveBalance = (rec != null) ? rec.getWalletBalance() : 0;

        tvWalletAccountNumber.setText("Số tài khoản: " + (id.isEmpty() ? "—" : id));
        tvWalletOwnerInfo.setText("Chủ ví: " + name);
        renderBalanceText();
    }

    private void renderBalanceText() {
        tvWalletBalance.setText(balanceMasked ? "******** đ" : formatVnd(currentLiveBalance));
        tvAccountBalance.setText(balanceMasked ? "******** đ" : account == null ? "— đ" : formatVnd(account.balance));
    }

    private void handlePayClick() {
        if (isProcessing || topUpBusy) {
            Toast.makeText(requireContext(), "Đang xử lý giao dịch, vui lòng chờ...", Toast.LENGTH_SHORT).show();
            return;
        }
        if (getCurrentStudentId().isEmpty()) {
            Toast.makeText(requireContext(), StudentCardRecord.NO_PROFILE_MESSAGE, Toast.LENGTH_LONG).show();
            return;
        }
        MerchantPaymentQr payment = scannedPayment;
        long rawAmount = scannedPaymentAmount();
        if (rawAmount < 0) return;
        String customNote = etWalletDebitNote.getText().toString().trim();
        String desc = customNote.isEmpty() ? ("Thanh toán " + payment.merchantName) : customNote;
        showPaymentConfirmation(rawAmount, payment.merchantName, desc,
                () -> payFromAccount("-" + formatVnd(rawAmount) + " • " + payment.merchantName,
                        (pin, requestId) -> ApduClient.getInstance().payFromAccount(
                                payment.merchantCode, rawAmount, desc, pin, requestId),
                        this::resetPaymentForm));
    }

    /** The amount to pay for the scanned QR, or -1 after telling the student what is missing. */
    private long scannedPaymentAmount() {
        MerchantPaymentQr payment = scannedPayment;
        if (payment == null) {
            Toast.makeText(requireContext(), "Hãy quét mã QR thanh toán của đơn vị nhận tiền trước.",
                    Toast.LENGTH_LONG).show();
            return -1;
        }
        long amount = payment.hasFixedAmount() ? payment.amount : parseAmountInput(etWalletDebitAmount);
        String amountError = WalletRules.debitAmountError(amount);
        if (amountError != null) {
            Toast.makeText(requireContext(), amountError, Toast.LENGTH_LONG).show();
            return -1;
        }
        return amount;
    }

    /** Pays the scanned merchant by a real transfer from the student's bank; the wallet on the card is not used. */
    private void handleBankPayClick() {
        if (topUpBusy) return;
        if (getCurrentStudentId().isEmpty()) {
            Toast.makeText(requireContext(), StudentCardRecord.NO_PROFILE_MESSAGE, Toast.LENGTH_LONG).show();
            return;
        }
        long amount = scannedPaymentAmount();
        if (amount < 0) return;
        String code = scannedPayment.merchantCode;
        String note = etWalletDebitNote.getText().toString().trim();
        setTopUpBusy(true);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().createBankPayment(code, amount, note),
                (res, mainBlockedMs, totalMs) -> openCreatedTransfer(res, this::resetPaymentForm));
    }

    /**
     * Step 2 of Banking UX: review the payment from the account, then type the wallet PIN.
     */
    private void showPaymentConfirmation(long amount, String counterparty, String description, Runnable onConfirmed) {
        if (!isAdded()) return;
        if (account == null) {
            toastLong("Chưa đọc được số dư tài khoản. Hãy kiểm tra kết nối với máy chủ rồi thử lại.");
            loadAccount();
            return;
        }
        long balance = account.balance;
        View popupView = LayoutInflater.from(requireContext())
                .inflate(R.layout.dialog_wallet_confirm, null, false);
        Dialog dialog = new Dialog(requireContext());
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(popupView);
        dialog.setCancelable(true);

        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = Math.round(getResources().getDisplayMetrics().widthPixels * 0.92f);
            dialog.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }

        TextView tvTypePill = popupView.findViewById(R.id.tvWalletConfirmTypePill);
        TextView tvAmount = popupView.findViewById(R.id.tvWalletConfirmAmount);
        TextView tvCounterparty = popupView.findViewById(R.id.tvWalletConfirmCounterparty);
        LinearLayout llRows = popupView.findViewById(R.id.llWalletConfirmRows);
        TextView tvWarn = popupView.findViewById(R.id.tvWalletConfirmWarn);
        View btnCloseIcon = popupView.findViewById(R.id.btnWalletConfirmCloseIcon);
        MaterialButton btnCancel = popupView.findViewById(R.id.btnWalletConfirmCancel);
        MaterialButton btnProceed = popupView.findViewById(R.id.btnWalletConfirmProceed);

        tvTypePill.setText("Thanh toán dịch vụ");
        tvTypePill.setBackgroundResource(R.drawable.bg_pill_blue);
        tvTypePill.setTextColor(ContextCompat.getColor(requireContext(), R.color.brand_600));
        tvAmount.setText("-" + formatVnd(amount));
        tvAmount.setTextColor(ContextCompat.getColor(requireContext(), R.color.brand_700));
        tvCounterparty.setText(counterparty);

        boolean enough = WalletRules.canAfford(balance, amount);
        addLedgerSummaryRow(llRows, "Nguồn tiền", "Số dư tài khoản", false);
        addLedgerSummaryRow(llRows, "Đơn vị thụ hưởng", counterparty, false);
        addLedgerSummaryRow(llRows, "Số dư hiện tại", formatVnd(balance), false);
        addLedgerSummaryRow(llRows, "Số tiền giao dịch", "-" + formatVnd(amount), true);
        addLedgerSummaryRow(llRows, "Phí giao dịch", "Miễn phí", false);
        addLedgerSummaryRow(llRows, "Số dư dự kiến", enough ? formatVnd(balance - amount) : "Không đủ", false);
        addLedgerSummaryRow(llRows, "Nội dung", description, false);

        // The bridge would refuse it anyway; do not ask for the PIN for a payment that cannot go through
        tvWarn.setVisibility(enough ? View.GONE : View.VISIBLE);
        if (!enough) {
            btnProceed.setEnabled(false);
            btnProceed.setText("Số dư không đủ");
        }

        View.OnClickListener dismissListener = v -> dialog.dismiss();
        btnCloseIcon.setOnClickListener(dismissListener);
        btnCancel.setOnClickListener(dismissListener);
        btnProceed.setOnClickListener(v -> {
            dialog.dismiss();
            onConfirmed.run();
        });

        com.example.smartstudentid.security.BaseSecureActivity.applyWindowFlagSecure(dialog.getWindow(), true);
        dialog.show();
    }

    private void renderWalletPinDots(LinearLayout container, int enteredLength) {
        if (container == null || !isAdded()) return;
        int dotSize = Math.round(11 * getResources().getDisplayMetrics().density);
        int dotMargin = Math.round(7 * getResources().getDisplayMetrics().density);

        container.removeAllViews();
        for (int i = 0; i < CardPin.LENGTH; i++) {
            View dot = new View(requireContext());
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(dotSize, dotSize);
            params.setMargins(dotMargin, 0, dotMargin, 0);
            dot.setLayoutParams(params);
            dot.setBackgroundResource(i < enteredLength
                    ? R.drawable.bg_pin_dot_filled
                    : R.drawable.bg_pin_dot_empty);
            container.addView(dot);
        }
    }

    private void addLedgerSummaryRow(LinearLayout parent, String label, String value, boolean highlight) {
        LinearLayout row = new LinearLayout(requireContext());
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = (int) (5 * getResources().getDisplayMetrics().density);
        row.setLayoutParams(lp);

        TextView tvLabel = new TextView(requireContext());
        tvLabel.setText(label);
        tvLabel.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_500));
        tvLabel.setTextSize(12f);
        tvLabel.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.95f));

        TextView tvVal = new TextView(requireContext());
        tvVal.setText(value);
        tvVal.setGravity(Gravity.END);
        tvVal.setTextSize(highlight ? 13.5f : 12f);
        tvVal.setTypeface(null, highlight ? Typeface.BOLD : Typeface.NORMAL);
        tvVal.setTextColor(ContextCompat.getColor(
                requireContext(), highlight ? R.color.brand_700 : R.color.slate_900));
        tvVal.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.35f));

        row.addView(tvLabel);
        row.addView(tvVal);
        parent.addView(row);
    }

    /** Shows the balance kept from the last time the card was tapped, and when that was. */
    private void showCachedBalanceState() {
        tvWalletSyncBadge.setText("● " + CardSnapshot.walletReadAt(requireContext()));
    }

    /** Reads the balance from the card on the phone; releaseCard takes the card off when done. */
    private void syncBalanceFromCard(boolean showToast, boolean releaseCard) {
        tvWalletSyncBadge.setText("⏳ Đang cập nhật...");
        Context appContext = requireContext().getApplicationContext();
        String campusSessionPin = new com.example.smartstudentid.security.PinSessionManager(requireContext())
                .getTransientVerifiedPin();
        final String[] cardError = new String[1];
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            CardResponse opened = client.openWalletWithKnownPin(campusSessionPin);
            if (opened == null) {
                return null;
            }
            if (!opened.isSuccess()) {
                if (!client.isAutoWalletPinSyncBlocked()) {
                    cardError[0] = opened.failureMessage("Không đọc được ví trên thẻ.");
                }
                return null;
            }

            CardResponse resp = client.sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_WALLET_GET_BALANCE,
                    (byte) 0x00,
                    (byte) 0x00,
                    null
            );
            if (resp.isSuccess() && resp.getData().length >= 4) {
                int bal = decodeBalance4Bytes(resp.getData());
                CardSnapshot.saveBalance(appContext, bal);
                return bal;
            }
            cardError[0] = resp.failureMessage("Không đọc được số dư trên thẻ.");
            return null;
        }, (balance, mainBlockedMs, totalMs) -> {
            if (releaseCard) CardTapPrompt.release();
            if (!isAdded()) return;
            if (balance != null) {
                currentLiveBalance = balance;
                localBalanceGen++;
                renderBalanceText();
                tvWalletSyncBadge.setText("● Đang hoạt động");
                tvWalletStatus.setVisibility(View.GONE);
                if (showToast) {
                    Toast.makeText(requireContext(),
                            "Đã cập nhật số dư mới nhất từ ví trên thẻ",
                            Toast.LENGTH_SHORT).show();
                }
            } else if (cardError[0] != null) {
                tvWalletSyncBadge.setText("● Chưa đọc được thẻ");
                if (showToast) {
                    Toast.makeText(requireContext(),
                            cardError[0] + " Đang hiển thị số dư lưu gần nhất.",
                            Toast.LENGTH_LONG).show();
                }
            } else {
                tvWalletSyncBadge.setText(ApduClient.getInstance().isAutoWalletPinSyncBlocked()
                        ? "● Cần nhập PIN Ví riêng"
                        : "● Số dư lưu gần nhất");
                if (showToast) {
                    Toast.makeText(requireContext(),
                            ApduClient.getInstance().isAutoWalletPinSyncBlocked()
                                    ? "PIN Ví khác PIN Thẻ SV. Hãy chuyển tiền sang thẻ hoặc Đổi PIN Ví để xác thực PIN mới."
                                    : "Đang hiển thị số dư lưu gần nhất",
                            Toast.LENGTH_SHORT).show();
                }
            }
        });
    }

    private void showChangeWalletPinDialog() {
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

        iconTile.setBackgroundResource(R.drawable.bg_icon_tile_green);
        ivIcon.setColorFilter(ContextCompat.getColor(requireContext(), R.color.emerald_600));
        tvTitle.setText("Đổi mã PIN Ví ngân hàng");
        tvSubtitle.setText("Mã PIN ví tách biệt với mã PIN thẻ sinh viên (mặc định 123456).");
        tilOldPin.setHint("Mã PIN Ví hiện tại (6 số)");
        tilNewPin.setHint("Mã PIN Ví mới (6 số)");
        tilConfirmNewPin.setHint("Nhập lại mã PIN Ví mới (6 số)");
        btnSubmit.setText("Đổi PIN Ví");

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
            String error = CardPin.changeError(oldPin, newPin, confirmPin);
            if (error != null) {
                tvError.setText(error);
                tvError.setVisibility(View.VISIBLE);
                return;
            }
            tvError.setVisibility(View.GONE);
            if (etOldPin.getText() != null) etOldPin.getText().clear();
            if (etNewPin.getText() != null) etNewPin.getText().clear();
            if (etConfirmNewPin.getText() != null) etConfirmNewPin.getText().clear();
            dialog.dismiss();
            executeChangeWalletPin(oldPin, newPin);
        });
        dialog.setOnDismissListener(d -> {
            if (etOldPin.getText() != null) etOldPin.getText().clear();
            if (etNewPin.getText() != null) etNewPin.getText().clear();
            if (etConfirmNewPin.getText() != null) etConfirmNewPin.getText().clear();
        });
        com.example.smartstudentid.security.BaseSecureActivity.applyWindowFlagSecure(dialog.getWindow(), true);
        dialog.show();
    }

    private void showForgotWalletPin() {
        if (!isAdded()) return;
        String studentId = getCurrentStudentId();
        if (studentId == null || studentId.trim().isEmpty()) {
            Toast.makeText(requireContext(), "Chưa xác định được sinh viên đang đăng nhập.", Toast.LENGTH_SHORT).show();
            return;
        }
        com.example.smartstudentid.ui.auth.ForgotPinFlow.show(requireActivity(), studentId, true, (newPin, message) -> {
            if (!isAdded()) return;
            ApduClient.getInstance().setTransientWalletPin(newPin);
            tvWalletSyncBadge.setText("● Đang hoạt động");
            Toast.makeText(requireContext(), message, Toast.LENGTH_LONG).show();
            loadAccount();
        });
    }

    private void executeChangeWalletPin(String oldPin, String newPin) {
        setProcessingState(true, null);
        ApduThreadPool.getInstance().execute(
                () -> {
                    CardResponse changed = ApduClient.getInstance().changeWalletPin(oldPin, newPin);
                    // The bridge forgets the old PIN for the account; the card is still here to confirm the new one
                    if (changed.isSuccess()) ApduClient.getInstance().activateAccountPin(newPin);
                    return changed;
                },
                (resp, mainBlockedMs, totalMs) -> {
            if (!isAdded()) return;
            setProcessingState(false, null);
            if (resp != null && resp.isSuccess()) {
                ApduClient.getInstance().setTransientWalletPin(newPin);
                tvWalletSyncBadge.setText("● Đang hoạt động");
                Toast.makeText(requireContext(),
                        "Đã đổi mã PIN Ví ngân hàng độc lập thành công!",
                        Toast.LENGTH_SHORT).show();
                loadAccount();
            } else if (resp != null && resp.isCardLocked()) {
                Toast.makeText(requireContext(), WalletRules.LOCKED_MESSAGE, Toast.LENGTH_LONG).show();
            } else {
                String msg = resp == null || resp.getRemainingPinTries() < 0
                        ? "Đổi mã PIN Ví thất bại. Vui lòng thử lại."
                        : "Mã PIN Ví hiện tại không chính xác! Còn " + resp.getRemainingPinTries() + " lần thử.";
                Toast.makeText(requireContext(),
                        resp != null ? resp.failureMessage(msg) : msg,
                        Toast.LENGTH_LONG).show();
            }
        });
    }

    private void loadWalletTransactions() {
        String studentId = getCurrentStudentId();
        if (studentId.isEmpty()) {
            // Without an ID the server would answer with every student's transactions.
            currentDisplaySource.clear();
            updateCashflowTotals();
            renderFilteredTransactions();
            return;
        }
        ApduThreadPool.getInstance().execute(
                () -> {
                    ApduClient client = ApduClient.getInstance();
                    // Send the receipts the server missed before asking it for the history
                    pendingStore.flush(studentId, client::syncWalletTransactionToServerDb);
                    return pendingStore.mergeWithServer(studentId,
                            client.fetchWalletTransactionsByStudent(studentId));
                },
                (merged, mainBlockedMs, totalMs) -> {
                    if (!isAdded()) return;
                    currentDisplaySource.clear();
                    if (merged != null) {
                        currentDisplaySource.addAll(merged);
                    }
                    updateCashflowTotals();
                    renderFilteredTransactions();
                }
        );
    }

    private void updateCashflowTotals() {
        long now = nowSeconds();
        WalletMonthlySummary summary = WalletMonthlySummary.of(currentDisplaySource, summaryYear, summaryMonth,
                now, TimeZone.getDefault());
        int[] thisMonth = WalletMonthlySummary.monthOf(now, TimeZone.getDefault());
        boolean isThisMonth = thisMonth[0] == summaryYear && thisMonth[1] == summaryMonth;
        String period = String.format(Locale.US, "%02d/%04d", summaryMonth, summaryYear);
        tvWalletMonthLabel.setText(isThisMonth ? "Tháng này (" + period + ")" : "Tháng " + period);
        tvWalletMonthNext.setEnabled(!isThisMonth);
        tvWalletMonthNext.setAlpha(isThisMonth ? 0.3f : 1f);
        tvWalletTotalCredit.setText("+" + formatVnd(summary.totalCredit));
        tvWalletTotalDebit.setText("-" + formatVnd(summary.totalDebit));
    }

    private void shiftSummaryMonth(int direction) {
        int[] target = direction < 0
                ? WalletMonthlySummary.previous(summaryYear, summaryMonth)
                : WalletMonthlySummary.next(summaryYear, summaryMonth);
        int[] thisMonth = WalletMonthlySummary.monthOf(nowSeconds(), TimeZone.getDefault());
        if (target[0] * 12 + target[1] > thisMonth[0] * 12 + thisMonth[1]) return;
        summaryYear = target[0];
        summaryMonth = target[1];
        updateCashflowTotals();
    }

    private static long nowSeconds() {
        return System.currentTimeMillis() / 1000L;
    }

    private void renderFilteredTransactions() {
        List<WalletTransactionRecord> filtered = new ArrayList<>();
        for (WalletTransactionRecord tx : currentDisplaySource) {
            if (FILTER_ALL.equals(activeFilter)) {
                filtered.add(tx);
            } else if (FILTER_CREDIT.equals(activeFilter) && tx.isCredit()) {
                filtered.add(tx);
            } else if (FILTER_DEBIT.equals(activeFilter) && !tx.isCredit()) {
                filtered.add(tx);
            }
        }
        renderTransactionHistory(filtered);
    }

    private void renderTransactionHistory(List<WalletTransactionRecord> transactions) {
        llWalletTransactions.removeAllViews();
        if (transactions == null || transactions.isEmpty()) {
            tvWalletTxEmpty.setVisibility(View.VISIBLE);
            tvWalletTxEmpty.setText("Chưa có giao dịch nào.");
            return;
        }
        tvWalletTxEmpty.setVisibility(View.GONE);
        List<WalletHistoryGroups.Group> groups =
                WalletHistoryGroups.byDay(transactions, nowSeconds(), TimeZone.getDefault());
        for (int g = 0; g < groups.size(); g++) {
            WalletHistoryGroups.Group group = groups.get(g);
            llWalletTransactions.addView(buildDayHeader(group.label, g > 0));
            for (int i = 0; i < group.items.size(); i++) {
                llWalletTransactions.addView(buildTransactionRow(group.items.get(i), i < group.items.size() - 1));
            }
        }
    }

    private View buildDayHeader(String label, boolean addTopSpacing) {
        float density = getResources().getDisplayMetrics().density;
        TextView header = new TextView(requireContext());
        header.setText(label);
        header.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_500));
        header.setTextSize(12f);
        header.setTypeface(null, Typeface.BOLD);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = (int) ((addTopSpacing ? 16 : 2) * density);
        lp.bottomMargin = (int) (8 * density);
        header.setLayoutParams(lp);
        return header;
    }

    private View buildTransactionRow(WalletTransactionRecord tx, boolean addBottomSpacing) {
        float density = getResources().getDisplayMetrics().density;
        LinearLayout row = new LinearLayout(requireContext());
        row.setOrientation(LinearLayout.VERTICAL);
        row.setBackgroundResource(R.drawable.bg_soft_panel);
        row.setClickable(true);
        row.setFocusable(true);
        int pad = (int) (14 * density);
        row.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        if (addBottomSpacing) {
            lp.bottomMargin = (int) (10 * density);
        }
        row.setLayoutParams(lp);
        row.setOnClickListener(v -> showTransactionReceiptDialog(tx));

        boolean credit = tx.isCredit();
        LinearLayout topRow = new LinearLayout(requireContext());
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView tvTitle = new TextView(requireContext());
        tvTitle.setText(tx.getDescription() != null && !tx.getDescription().isEmpty()
                ? tx.getDescription()
                : (credit ? "Nạp tiền ví thẻ" : "Thanh toán dịch vụ"));
        tvTitle.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_900));
        tvTitle.setTextSize(13f);
        tvTitle.setTypeface(null, Typeface.BOLD);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        titleLp.setMarginEnd((int) (8 * density));
        tvTitle.setLayoutParams(titleLp);

        TextView tvAmount = new TextView(requireContext());
        tvAmount.setText((credit ? "+" : "-") + formatVnd(tx.getAmount()));
        tvAmount.setTextColor(ContextCompat.getColor(
                requireContext(), credit ? R.color.emerald_600 : R.color.red_600));
        tvAmount.setTextSize(14f);
        tvAmount.setTypeface(null, Typeface.BOLD);

        topRow.addView(tvTitle);
        topRow.addView(tvAmount);
        row.addView(topRow);

        String party = (tx.getCounterparty() != null && !tx.getCounterparty().isEmpty())
                ? tx.getCounterparty()
                : (credit ? "Nạp tiền vào ví" : "Điểm thanh toán");
        String ref = (tx.getTxRef() != null && !tx.getTxRef().isEmpty())
                ? tx.getTxRef()
                : WalletTxRef.of(tx.getStudentId(), tx.isCredit(), tx.getAmount(), tx.getTimestampSeconds());

        TextView tvParty = new TextView(requireContext());
        tvParty.setText(ref + " • " + party);
        tvParty.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_600));
        tvParty.setTextSize(11.5f);
        LinearLayout.LayoutParams partyLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        partyLp.topMargin = (int) (4 * density);
        tvParty.setLayoutParams(partyLp);
        row.addView(tvParty);

        LinearLayout bottomRow = new LinearLayout(requireContext());
        bottomRow.setOrientation(LinearLayout.HORIZONTAL);
        bottomRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams bottomLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bottomLp.topMargin = (int) (6 * density);
        bottomRow.setLayoutParams(bottomLp);

        TextView tvMeta = new TextView(requireContext());
        tvMeta.setText(formatTimeOfDay(tx.getTimestampSeconds())
                + " • " + formatVnd(tx.getBalanceBefore()) + " → " + formatVnd(tx.getBalanceAfter()));
        tvMeta.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_500));
        tvMeta.setTextSize(11f);
        tvMeta.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView tvBadge = new TextView(requireContext());
        String status = WalletRules.statusLabel(tx);
        boolean succeeded = WalletRules.STATUS_SUCCESS.equals(status);
        tvBadge.setText(status);
        tvBadge.setBackgroundResource(succeeded ? R.drawable.bg_pill_green : R.drawable.bg_pill_slate);
        tvBadge.setTextColor(ContextCompat.getColor(
                requireContext(), succeeded ? R.color.emerald_700 : R.color.slate_600));
        tvBadge.setTextSize(10f);
        tvBadge.setTypeface(null, Typeface.BOLD);
        int hPad = (int) (8 * density);
        int vPad = (int) (2 * density);
        tvBadge.setPadding(hPad, vPad, hPad, vPad);

        bottomRow.addView(tvMeta);
        bottomRow.addView(tvBadge);
        row.addView(bottomRow);

        return row;
    }

    /**
     * Opens an e-Receipt modal displaying full banking audit fields & RSA-1024 signature.
     */
    private void showTransactionReceiptDialog(WalletTransactionRecord tx) {
        String ref = (tx.getTxRef() != null && !tx.getTxRef().isEmpty())
                ? tx.getTxRef()
                : WalletTxRef.of(tx.getStudentId(), tx.isCredit(), tx.getAmount(), tx.getTimestampSeconds());
        String party = (tx.getCounterparty() != null && !tx.getCounterparty().isEmpty())
                ? tx.getCounterparty()
                : (tx.isCredit() ? "Nạp tiền vào ví" : "Điểm thanh toán");

        SmartDialog.create(requireContext())
                .icon(tx.isCredit() ? R.drawable.ic_add : R.drawable.ic_nav_wallet,
                        tx.isCredit() ? SmartDialog.Tone.GREEN : SmartDialog.Tone.BLUE)
                .title((tx.isCredit() ? "+" : "-") + formatVnd(tx.getAmount()))
                .subtitle((tx.isCredit() ? "Nạp tiền vào ví" : "Thanh toán dịch vụ") + " • " + WalletRules.statusLabel(tx))
                .infoRow("Mã tham chiếu", ref, true)
                .infoRow("Thời gian", formatFullTimestamp(tx.getTimestampSeconds()), false)
                .infoRow("Tài khoản ví", tx.getStudentId(), false)
                .infoRow(tx.isCredit() ? "Nguồn tiền" : "Đơn vị thụ hưởng", party, false)
                .infoRow("Phí giao dịch", "Miễn phí", false)
                .infoRow("Số dư trước GD", formatVnd(tx.getBalanceBefore()), false)
                .infoRow("Số dư sau GD", formatVnd(tx.getBalanceAfter()), true)
                .infoRow("Nội dung", tx.getDescription(), false)
                .primary("Đóng", null)
                .show();
    }

    private void setProcessingState(boolean processing, @Nullable String statusMessage) {
        isProcessing = processing;
        btnScanPaymentQr.setEnabled(!processing);
        btnWalletDebit.setEnabled(!processing && scannedPayment != null);
        btnSyncWalletBalance.setEnabled(!processing);
        if (processing) {
            tvWalletStatus.setVisibility(View.GONE);
            tvWalletSyncBadge.setText("⏳ Đang xử lý...");
        }
    }

    private long parseAmountInput(EditText editText) {
        String raw = editText.getText().toString().replaceAll("[^0-9]", "");
        if (raw.isEmpty()) return -1L;
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            return -1L;
        }
    }

    private static int decodeBalance4Bytes(byte[] data) {
        return ((data[0] & 0xFF) << 24)
                | ((data[1] & 0xFF) << 16)
                | ((data[2] & 0xFF) << 8)
                | (data[3] & 0xFF);
    }

    private static String formatVnd(long amount) {
        DecimalFormatSymbols symbols = new DecimalFormatSymbols(Locale.US);
        symbols.setGroupingSeparator('.');
        DecimalFormat df = new DecimalFormat("#,###", symbols);
        return df.format(amount) + " đ";
    }

    /** Rows sit under a day header, so they only show the time. */
    private static String formatTimeOfDay(long timestampSeconds) {
        if (timestampSeconds <= 0) return "Vừa xong";
        SimpleDateFormat sdf = new SimpleDateFormat("HH:mm", Locale.getDefault());
        return sdf.format(new Date(timestampSeconds * 1000L));
    }

    private static String formatFullTimestamp(long timestampSeconds) {
        if (timestampSeconds <= 0) return "Vừa xong";
        SimpleDateFormat sdf = new SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.getDefault());
        return sdf.format(new Date(timestampSeconds * 1000L));
    }
}
