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
import com.example.smartstudentid.security.RsaCardVerifier;
import com.example.smartstudentid.wallet.MerchantPaymentQr;
import com.example.smartstudentid.wallet.OnlineTopUp;
import com.example.smartstudentid.wallet.WalletChipLog;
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

import java.nio.charset.StandardCharsets;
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
 * Features funding-source / merchant selection, banking limits (1,000 VND step,
 * 50,000,000 VND cap), 2-step transaction confirmation with PIN verification (0x10),
 * 13-byte canonical RSA-1024 receipt signing & verification (0x40/0x41/0x42),
 * balance masking, cashflow totals, and interactive bank statement ledger.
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

    private MaterialCardView cardWalletLastReceipt;
    private TextView tvWalletLastReceiptTitle;
    private TextView tvWalletLastReceiptDetail;
    private TextView tvWalletLastReceiptSig;

    private LinearLayout llTopUpPending;
    private TextView tvTopUpPendingAmount;
    private MaterialButton btnClaimTopUp;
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
    private WalletTransactionRecord lastCompletedTx = null;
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
                Toast.makeText(requireContext(), "Số dư ví vừa thay đổi " + (diff < 0 ? "-" : "+")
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

        cardWalletLastReceipt = view.findViewById(R.id.cardWalletLastReceipt);
        tvWalletLastReceiptTitle = view.findViewById(R.id.tvWalletLastReceiptTitle);
        tvWalletLastReceiptDetail = view.findViewById(R.id.tvWalletLastReceiptDetail);
        tvWalletLastReceiptSig = view.findViewById(R.id.tvWalletLastReceiptSig);

        llTopUpPending = view.findViewById(R.id.llTopUpPending);
        tvTopUpPendingAmount = view.findViewById(R.id.tvTopUpPendingAmount);
        btnClaimTopUp = view.findViewById(R.id.btnClaimTopUp);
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

        cardWalletLastReceipt.setOnClickListener(v -> {
            if (lastCompletedTx != null) {
                showTransactionReceiptDialog(lastCompletedTx);
            }
        });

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
        btnClaimTopUp.setOnClickListener(v -> CardTapPrompt.require(requireContext(),
                "Nạp tiền đã thanh toán vào thẻ", this::showClaimTopUpPinPopup));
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
                .message("Thanh toán xong, bấm \"Nạp vào thẻ\" rồi áp thẻ sinh viên vào điện thoại.");
        if (order.canOpenPaymentPage()) {
            d.note(order.isRealBank()
                            ? "Đây là chuyển tiền THẬT. Giữ nguyên số tiền và nội dung chuyển khoản."
                            : "Cổng thanh toán THỬ NGHIỆM, không chuyển tiền thật.")
                    .secondary("Đóng", null)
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
                        Toast.makeText(requireContext(), listing.needsClaim()
                                ? "Đã nhận thanh toán. Bấm \"Nạp vào thẻ\" rồi áp thẻ vào điện thoại."
                                : "Chưa có khoản thanh toán mới.", Toast.LENGTH_SHORT).show();
                    }
                });
    }

    private void renderTopUpOrders(OnlineTopUp.Listing listing) {
        llTopUpPending.setVisibility(listing.needsClaim() ? View.VISIBLE : View.GONE);
        String pending = "Tiền chờ nạp vào thẻ: " + formatVnd(listing.pendingAmount);
        if (listing.unknownCount > 0) {
            pending += "\n" + listing.unknownCount + " lệnh mất kết nối khi nạp, sẽ được đối soát với thẻ";
        }
        tvTopUpPendingAmount.setText(pending);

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
        btnClaimTopUp.setEnabled(!busy && !isProcessing);
        btnBankPay.setEnabled(!busy && scannedPayment != null);
    }

    private void showClaimTopUpPinPopup() {
        if (!isAdded() || topUpBusy) return;
        if (isProcessing) {
            Toast.makeText(requireContext(), "Đang xử lý giao dịch, vui lòng chờ...", Toast.LENGTH_SHORT).show();
            return;
        }
        View popupView = LayoutInflater.from(requireContext()).inflate(R.layout.dialog_pin_pad, null, false);
        Dialog pinDialog = new Dialog(requireContext());
        pinDialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        pinDialog.setContentView(popupView);
        pinDialog.setCancelable(true);
        if (pinDialog.getWindow() != null) {
            pinDialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = Math.round(getResources().getDisplayMetrics().widthPixels * 0.90f);
            pinDialog.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }
        TextView tvTitle = popupView.findViewById(R.id.tvPinPopupTitle);
        TextView tvSubtitle = popupView.findViewById(R.id.tvPinPopupSubtitle);
        TextView tvError = popupView.findViewById(R.id.tvPinPopupError);
        LinearLayout dotsContainer = popupView.findViewById(R.id.pinDotsContainer);
        tvTitle.setText("Nạp tiền đã thanh toán vào thẻ");
        tvSubtitle.setText("Giữ thẻ áp vào điện thoại rồi nhập PIN Ví");
        renderWalletPinDots(dotsContainer, 0);

        final char[] typedPin = new char[CardPin.LENGTH];
        final int[] typedPinLen = {0};
        final boolean[] submitting = {false};
        int[] digitIds = {
                R.id.btnPin0, R.id.btnPin1, R.id.btnPin2, R.id.btnPin3, R.id.btnPin4,
                R.id.btnPin5, R.id.btnPin6, R.id.btnPin7, R.id.btnPin8, R.id.btnPin9
        };
        for (int i = 0; i < digitIds.length; i++) {
            final char digitChar = (char) ('0' + i);
            popupView.findViewById(digitIds[i]).setOnClickListener(v -> {
                if (submitting[0] || typedPinLen[0] >= CardPin.LENGTH) return;
                typedPin[typedPinLen[0]++] = digitChar;
                tvError.setText("");
                renderWalletPinDots(dotsContainer, typedPinLen[0]);
                if (typedPinLen[0] == CardPin.LENGTH) {
                    submitting[0] = true;
                    String pin = new String(typedPin, 0, typedPinLen[0]);
                    java.util.Arrays.fill(typedPin, '\0');
                    typedPinLen[0] = 0;
                    executeTopUpClaim(pin, pinDialog, dotsContainer, tvError, submitting);
                }
            });
        }
        popupView.findViewById(R.id.btnPinBackspace).setOnClickListener(v -> {
            if (submitting[0] || typedPinLen[0] == 0) return;
            typedPin[--typedPinLen[0]] = '\0';
            renderWalletPinDots(dotsContainer, typedPinLen[0]);
        });
        popupView.findViewById(R.id.btnClosePinPopup).setOnClickListener(v -> {
            // Once sent, the claim runs to its end on the bridge; closing only hides the keypad
            pinDialog.dismiss();
        });
        pinDialog.setOnDismissListener(d -> {
            java.util.Arrays.fill(typedPin, '\0');
            typedPinLen[0] = 0;
            // Given up before the claim was sent; a running claim takes the card off itself
            if (!cardOpInFlight) CardTapPrompt.release();
        });
        com.example.smartstudentid.security.BaseSecureActivity.applyWindowFlagSecure(pinDialog.getWindow(), true);
        pinDialog.show();
    }

    /** The bridge checks the PIN on the card and writes each paid order with an issuer-approved credit. */
    private void executeTopUpClaim(String pin, Dialog pinDialog, LinearLayout dotsContainer,
                                   TextView tvError, boolean[] submitting) {
        tvError.setText("Đang nạp tiền vào thẻ, giữ thẻ áp vào điện thoại...");
        cardOpInFlight = true;
        setTopUpBusy(true);
        setProcessingState(true, null);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().claimTopUpOrders(pin),
                (res, mainBlockedMs, totalMs) -> {
                    if (!isAdded()) return;
                    setTopUpBusy(false);
                    setProcessingState(false, null);
                    OnlineTopUp.ClaimResult r = res != null ? OnlineTopUp.parseClaim(res.body) : null;
                    if (r != null && r.isWrongPin() && pinDialog.isShowing()) {
                        cardOpInFlight = false;
                        submitting[0] = false;
                        renderWalletPinDots(dotsContainer, 0);
                        tvError.setText(r.message.isEmpty() ? "Sai PIN Ví." : r.message);
                        return;
                    }
                    if (pinDialog.isShowing()) pinDialog.dismiss();
                    cardOpInFlight = false;

                    if (r != null && !r.applied.isEmpty()) {
                        if (r.balanceAfter >= 0) {
                            currentLiveBalance = (int) r.balanceAfter;
                            localBalanceGen++;
                            CardSnapshot.saveBalance(requireContext(), currentLiveBalance);
                            renderBalanceText();
                        }
                        CardTapPrompt.release();
                        tvWalletSyncBadge.setText("● Đang hoạt động");
                        String extra = r.ok ? "" : "\n" + r.message;
                        Toast.makeText(requireContext(), "Đã nạp +" + formatVnd(r.appliedTotal())
                                + " vào thẻ (" + r.applied.size() + " lệnh)." + extra, Toast.LENGTH_LONG).show();
                    } else {
                        String msg = r != null && !r.message.isEmpty() ? r.message
                                : res != null ? res.extractMessage("Chưa nạp được tiền vào thẻ, vui lòng thử lại.")
                                : "Chưa nạp được tiền vào thẻ, vui lòng thử lại.";
                        Toast.makeText(requireContext(), msg, Toast.LENGTH_LONG).show();
                        syncBalanceFromCard(false, true);
                    }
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
        btnWalletDebit.setEnabled(!isProcessing);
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
    }

    private void handlePayClick() {
        if (isProcessing) {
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
        showBankConfirmationDialog(false, (int) rawAmount, payment.merchantName, desc);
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
                (res, mainBlockedMs, totalMs) -> {
                    if (!isAdded()) return;
                    setTopUpBusy(false);
                    OnlineTopUp.Order order = res != null && res.isOk() ? OnlineTopUp.parseCreatedOrder(res.body) : null;
                    if (order == null || !order.canOpenPaymentPage()) {
                        Toast.makeText(requireContext(), res != null
                                ? res.extractMessage("Không tạo được lệnh chuyển khoản, vui lòng thử lại.")
                                : "Không tạo được lệnh chuyển khoản, vui lòng thử lại.", Toast.LENGTH_LONG).show();
                        return;
                    }
                    resetPaymentForm();
                    openPaymentPage(order);
                });
    }

    /**
     * Step 2 of Banking UX: Review full ledger breakdown, then authenticate with the 6-digit PIN keypad popup.
     */
    private void showBankConfirmationDialog(boolean isCredit, int amount, String counterparty, String description) {
        if (!isAdded()) return;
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

        long projectedBalance = isCredit
                ? ((long) currentLiveBalance + amount)
                : ((long) currentLiveBalance - amount);

        TextView tvTypePill = popupView.findViewById(R.id.tvWalletConfirmTypePill);
        TextView tvAmount = popupView.findViewById(R.id.tvWalletConfirmAmount);
        TextView tvCounterparty = popupView.findViewById(R.id.tvWalletConfirmCounterparty);
        LinearLayout llRows = popupView.findViewById(R.id.llWalletConfirmRows);
        TextView tvWarn = popupView.findViewById(R.id.tvWalletConfirmWarn);
        View btnCloseIcon = popupView.findViewById(R.id.btnWalletConfirmCloseIcon);
        MaterialButton btnCancel = popupView.findViewById(R.id.btnWalletConfirmCancel);
        MaterialButton btnProceed = popupView.findViewById(R.id.btnWalletConfirmProceed);

        tvTypePill.setText(isCredit ? "Nạp tiền vào ví" : "Thanh toán dịch vụ");
        tvTypePill.setBackgroundResource(isCredit ? R.drawable.bg_pill_green : R.drawable.bg_pill_blue);
        tvTypePill.setTextColor(ContextCompat.getColor(
                requireContext(), isCredit ? R.color.emerald_700 : R.color.brand_600));

        tvAmount.setText((isCredit ? "+" : "-") + formatVnd(amount));
        tvAmount.setTextColor(ContextCompat.getColor(
                requireContext(), isCredit ? R.color.emerald_700 : R.color.brand_700));
        tvCounterparty.setText(counterparty);

        addLedgerSummaryRow(llRows, "Tài khoản ví", getCurrentStudentId(), false);
        addLedgerSummaryRow(llRows, "Loại giao dịch", isCredit ? "Nạp tiền vào ví" : "Thanh toán dịch vụ", false);
        addLedgerSummaryRow(llRows, isCredit ? "Nguồn tiền" : "Đơn vị thụ hưởng", counterparty, false);
        addLedgerSummaryRow(llRows, "Số dư hiện tại", formatVnd(currentLiveBalance), false);
        addLedgerSummaryRow(llRows, "Số tiền giao dịch", (isCredit ? "+" : "-") + formatVnd(amount), true);
        addLedgerSummaryRow(llRows, "Phí giao dịch", "Miễn phí", false);
        addLedgerSummaryRow(llRows, "Số dư dự kiến",
                projectedBalance >= 0
                        ? formatVnd(projectedBalance)
                        : "Không đủ (" + formatVnd(currentLiveBalance) + ")",
                false);
        addLedgerSummaryRow(llRows, "Nội dung", description, false);

        // The card would refuse it with 6985 anyway; do not ask for the PIN for a payment that cannot go through
        boolean insufficient = !isCredit && !WalletRules.canAfford(currentLiveBalance, amount);
        tvWarn.setVisibility(insufficient ? View.VISIBLE : View.GONE);
        if (insufficient) {
            btnProceed.setEnabled(false);
            btnProceed.setText("Số dư không đủ");
        }

        View.OnClickListener dismissListener = v -> dialog.dismiss();
        btnCloseIcon.setOnClickListener(dismissListener);
        btnCancel.setOnClickListener(dismissListener);
        btnProceed.setOnClickListener(v -> {
            dialog.dismiss();
            // Like a card terminal: the card goes on the phone first, then the student types the wallet PIN
            CardTapPrompt.require(requireContext(), (isCredit ? "Nạp " : "Thanh toán ") + formatVnd(amount),
                    () -> showWalletPinKeypadPopup(isCredit, amount, counterparty, description));
        });

        com.example.smartstudentid.security.BaseSecureActivity.applyWindowFlagSecure(dialog.getWindow(), true);
        dialog.show();
    }

    private void showWalletPinKeypadPopup(boolean isCredit, int amount, String counterparty, String description) {
        if (!isAdded()) return;
        View popupView = LayoutInflater.from(requireContext())
                .inflate(R.layout.dialog_pin_pad, null, false);
        Dialog pinDialog = new Dialog(requireContext());
        pinDialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        pinDialog.setContentView(popupView);
        pinDialog.setCancelable(true);

        if (pinDialog.getWindow() != null) {
            pinDialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = Math.round(getResources().getDisplayMetrics().widthPixels * 0.90f);
            pinDialog.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }

        TextView tvTitle = popupView.findViewById(R.id.tvPinPopupTitle);
        TextView tvSubtitle = popupView.findViewById(R.id.tvPinPopupSubtitle);
        TextView tvError = popupView.findViewById(R.id.tvPinPopupError);
        LinearLayout dotsContainer = popupView.findViewById(R.id.pinDotsContainer);
        View btnClose = popupView.findViewById(R.id.btnClosePinPopup);

        tvTitle.setText("Xác thực PIN Ví");
        tvSubtitle.setText((isCredit ? "+" : "-") + formatVnd(amount) + " • " + counterparty);
        renderWalletPinDots(dotsContainer, 0);

        final char[] typedPin = new char[CardPin.LENGTH];
        final int[] typedPinLen = {0};
        final boolean[] submitting = {false};

        int[] digitIds = {
                R.id.btnPin0, R.id.btnPin1, R.id.btnPin2, R.id.btnPin3, R.id.btnPin4,
                R.id.btnPin5, R.id.btnPin6, R.id.btnPin7, R.id.btnPin8, R.id.btnPin9
        };
        for (int i = 0; i < digitIds.length; i++) {
            final char digitChar = (char) ('0' + i);
            View keyBtn = popupView.findViewById(digitIds[i]);
            keyBtn.setOnClickListener(v -> {
                if (submitting[0] || typedPinLen[0] >= CardPin.LENGTH) {
                    return;
                }
                typedPin[typedPinLen[0]++] = digitChar;
                tvError.setText("");
                renderWalletPinDots(dotsContainer, typedPinLen[0]);

                if (typedPinLen[0] == CardPin.LENGTH) {
                    submitting[0] = true;
                    String pin = new String(typedPin, 0, typedPinLen[0]);
                    java.util.Arrays.fill(typedPin, '\0');
                    typedPinLen[0] = 0;
                    executeWalletOperation(
                            isCredit, amount, counterparty, description, pin,
                            pinDialog, dotsContainer, tvError, submitting);
                }
            });
        }

        View btnBackspace = popupView.findViewById(R.id.btnPinBackspace);
        btnBackspace.setOnClickListener(v -> {
            if (submitting[0]) {
                return;
            }
            if (typedPinLen[0] > 0) {
                typedPin[--typedPinLen[0]] = '\0';
                renderWalletPinDots(dotsContainer, typedPinLen[0]);
            }
        });

        btnClose.setOnClickListener(v -> pinDialog.dismiss());
        pinDialog.setOnDismissListener(d -> {
            submitting[0] = false;
            java.util.Arrays.fill(typedPin, '\0');
            typedPinLen[0] = 0;
            // Given up before the card was used; a running operation takes the card off itself
            if (!cardOpInFlight) CardTapPrompt.release();
        });
        com.example.smartstudentid.security.BaseSecureActivity.applyWindowFlagSecure(pinDialog.getWindow(), true);
        pinDialog.show();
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

    private void executeWalletOperation(boolean isCredit, int amount, String counterparty,
                                        String description, String pin,
                                        @Nullable Dialog pinDialog, @Nullable LinearLayout dotsContainer,
                                        @Nullable TextView tvPinError, @Nullable boolean[] submitting) {
        if (tvPinError != null) {
            tvPinError.setText("Đang xác thực mã PIN Ví...");
        }
        cardOpInFlight = true;
        setProcessingState(true, null);

        ApduThreadPool.getInstance().execute(() -> {
          try {
            long startMs = System.currentTimeMillis();
            ApduClient client = ApduClient.getInstance();

            // 1. Select BankWalletApplet (AID ...07 01) and verify independent Wallet PIN (INS 0x10)
            CardResponse selected = client.selectWalletApplet();
            if (!selected.isSuccess()) {
                return WalletOpResult.failure("Chưa có giao dịch nào. "
                        + selected.failureMessage("Không đọc được ví trên thẻ."));
            }
            CardResponse pinResp = client.sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_VERIFY_PIN,
                    (byte) 0x00,
                    (byte) 0x00,
                    pin.getBytes(StandardCharsets.UTF_8)
            );
            if (!pinResp.isSuccess()) {
                if (pinResp.isCardLocked()) {
                    return WalletOpResult.failure(WalletRules.LOCKED_MESSAGE);
                }
                int tries = pinResp.getRemainingPinTries();
                if (tries >= 0) {
                    return WalletOpResult.wrongPin(tries);
                }
                return WalletOpResult.failure("Chưa có giao dịch nào. "
                        + pinResp.failureMessage("Xác thực mã PIN Ví thất bại."));
            }
            client.setTransientWalletPin(pin);

            // 2. Capture balanceBefore right from card (INS 0x42) before mutation
            StudentCardRecord cached = encryptedCacheManager.getStudentProfile();
            int balanceBefore = cached != null ? cached.getWalletBalance() : currentLiveBalance;
            CardResponse preBalResp = client.sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_WALLET_GET_BALANCE,
                    (byte) 0x00,
                    (byte) 0x00,
                    null
            );
            if (preBalResp.isSuccess() && preBalResp.getData().length >= 4) {
                balanceBefore = decodeBalance4Bytes(preBalResp.getData());
            }

            // 3. Send APDU 0x40 / 0x41 with [amount 4B][timestamp 4B]
            long tsSec = System.currentTimeMillis() / 1000L;
            int tsInt = (int) tsSec;
            byte[] apduPayload = encodeTwoInts(amount, tsInt);
            byte ins = isCredit ? ApduCommands.INS_WALLET_CREDIT : ApduCommands.INS_WALLET_DEBIT;
            CardResponse opResp = client.sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ins,
                    (byte) 0x00,
                    (byte) 0x00,
                    apduPayload
            );
            if (opResp.getSw() == ApduCommands.SW_CONDITIONS_NOT_SATISFIED) {
                return WalletOpResult.failure(isCredit
                        ? "Thẻ đã bị thu hồi hoặc hết hạn, không thể thực hiện giao dịch ví."
                        : "Số dư trong ví không đủ để thanh toán " + formatVnd(amount) + ".");
            }
            if (opResp.getSw() == ApduCommands.SW_FILE_FULL) {
                return WalletOpResult.failure("Số dư ví vượt quá hạn mức tối đa 50.000.000 đ.");
            }
            if (opResp.isResultUnknown()) {
                return reconcileLostAnswer(client, isCredit, amount, counterparty, description, pin,
                        balanceBefore, tsSec, cached, startMs);
            }
            if (!opResp.isSuccess()) {
                return WalletOpResult.failure(opResp.failureMessage("Giao dịch không thành công, vui lòng thử lại."));
            }

            // 4. Query authoritative post-transaction balance via INS 0x42
            CardResponse postBalResp = client.sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_WALLET_GET_BALANCE,
                    (byte) 0x00,
                    (byte) 0x00,
                    null
            );
            int balanceAfter = (postBalResp.isSuccess() && postBalResp.getData().length >= 4)
                    ? decodeBalance4Bytes(postBalResp.getData())
                    : Math.max(0, isCredit ? (balanceBefore + amount) : (balanceBefore - amount));

            // 5. Verify canonical 13-byte RSA-1024 receipt: [INS 1B][Amount 4B][BalanceAfter 4B][Timestamp 4B]
            byte[] sigBytes = opResp.getData();
            String sigHex = ApduCommands.bytesToHex(sigBytes);
            byte[] canonicalReceipt = ApduCommands.buildCanonicalWalletReceipt(ins, amount, balanceAfter, tsInt);
            boolean rsaVerified = verifyCardTransactionSignature(client, canonicalReceipt, sigBytes);

            String studentId = getCurrentStudentId();
            if (cached != null) {
                cached.setWalletBalance(balanceAfter);
                encryptedCacheManager.saveStudentProfile(cached);
            }

            String txRef = WalletTxRef.of(studentId, isCredit, amount, tsSec & 0xFFFFFFFFL);
            WalletTransactionRecord tx = new WalletTransactionRecord(
                    studentId,
                    isCredit ? FILTER_CREDIT : FILTER_DEBIT,
                    amount,
                    balanceBefore,
                    balanceAfter,
                    txRef,
                    counterparty,
                    description,
                    tsSec & 0xFFFFFFFFL,
                    sigHex,
                    rsaVerified
            );
            boolean serverSynced = client.syncWalletTransactionToServerDb(tx);
            if (!serverSynced) {
                // Keep the signed receipt so it is sent again on the next refresh, even after a restart
                tx.setSyncState(WalletTransactionRecord.SYNC_PENDING_UPLOAD);
                pendingStore.add(tx);
            }

            long elapsedMs = System.currentTimeMillis() - startMs;
            return WalletOpResult.success(tx, balanceAfter, rsaVerified, opResp.getSwHex(), elapsedMs, serverSynced);
          } catch (RuntimeException e) {
            // Without an answer here the screen would stay busy; the failure path reads the balance from the card again
            return WalletOpResult.failure("Có lỗi khi giao dịch. Số dư được đọc lại từ thẻ, hãy kiểm tra trước khi thử lại.");
          }
        }, (result, mainBlockedMs, totalMs) -> {
            if (submitting != null && submitting.length > 0) {
                submitting[0] = false;
            }
            if (!isAdded()) return;
            setProcessingState(false, null);

            if (result != null && !result.success && result.remainingPinTries >= 0
                    && pinDialog != null && pinDialog.isShowing()) {
                cardOpInFlight = false;
                renderWalletPinDots(dotsContainer, 0);
                if (tvPinError != null) {
                    tvPinError.setText(result.errorMessage);
                }
                return;
            }

            if (pinDialog != null && pinDialog.isShowing()) {
                pinDialog.dismiss();
            }
            cardOpInFlight = false;

            if (result == null) {
                tvWalletStatus.setVisibility(View.GONE);
                Toast.makeText(requireContext(), "Giao dịch thất bại, vui lòng thử lại.", Toast.LENGTH_SHORT).show();
                // Read what the card holds now; this also takes the card off the phone
                syncBalanceFromCard(false, true);
                return;
            }
            if (!result.success) {
                tvWalletSyncBadge.setText("● Không thành công");
                tvWalletStatus.setVisibility(View.GONE);
                Toast.makeText(requireContext(), result.errorMessage, Toast.LENGTH_LONG).show();
                syncBalanceFromCard(false, true);
                return;
            }

            currentLiveBalance = result.newBalance;
            localBalanceGen++;
            CardSnapshot.saveBalance(requireContext(), currentLiveBalance);
            CardTapPrompt.release();
            renderBalanceText();
            // The card has applied the transaction; the bridge may not have recorded it
            tvWalletSyncBadge.setText(result.serverSynced ? "● Đang hoạt động" : "● Chờ đồng bộ máy chủ");
            tvWalletStatus.setVisibility(View.GONE);

            lastCompletedTx = result.tx;
            showReceiptBanner(result);

            if (!result.tx.isCredit()) {
                resetPaymentForm();
            }

            loadWalletTransactions();
            String syncState = result.tx.getSyncState();
            String note;
            if (WalletTransactionRecord.SYNC_PENDING_RECONCILE.equals(syncState)) {
                note = ". Mất kết nối giữa chừng nhưng chip đã ghi giao dịch; biên lai đang chờ đối soát.";
            } else if (WalletTransactionRecord.SYNC_PENDING_UPLOAD.equals(syncState)) {
                note = ". Thẻ đã ghi giao dịch; biên lai sẽ được gửi lại lên máy chủ khi có kết nối.";
            } else {
                note = "";
            }
            Toast.makeText(requireContext(),
                    (result.tx.isCredit() ? "Nạp +" : "Thanh toán -")
                            + formatVnd(result.tx.getAmount()) + " (" + result.tx.getTxRef() + ")" + note,
                    note.isEmpty() ? Toast.LENGTH_SHORT : Toast.LENGTH_LONG).show();
        });
    }

    /**
     * The debit/credit command got no answer, so the card may or may not have applied it. Read the wallet log on
     * the chip (INS 0x33) to find out instead of leaving the student to guess. Runs on the APDU thread.
     */
    private WalletOpResult reconcileLostAnswer(ApduClient client, boolean isCredit, int amount, String counterparty,
                                               String description, String pin, int balanceBefore, long tsSec,
                                               @Nullable StudentCardRecord cached, long startMs) {
        String unknown = "Mất kết nối khi đang giao dịch và chưa kiểm tra được thẻ. "
                + "Hãy bấm cập nhật số dư trước khi thử lại để tránh trừ tiền hai lần.";
        WalletChipLog.Outcome outcome = WalletChipLog.Outcome.UNKNOWN;
        int balanceAfter = -1;
        if (client.selectWalletApplet().isSuccess()
                && client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_VERIFY_PIN,
                (byte) 0x00, (byte) 0x00, pin.getBytes(StandardCharsets.UTF_8)).isSuccess()) {
            CardResponse log = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_GET_ACTIVITY_LOG,
                    (byte) 0x00, (byte) 0x00, null);
            if (log.isSuccess()) {
                outcome = WalletChipLog.find(log.getData(), isCredit, (int) tsSec);
            }
            CardResponse bal = client.sendApdu(ApduCommands.CLA_SMART_STUDENT, ApduCommands.INS_WALLET_GET_BALANCE,
                    (byte) 0x00, (byte) 0x00, null);
            if (bal.isSuccess() && bal.getData().length >= 4) {
                balanceAfter = decodeBalance4Bytes(bal.getData());
            }
        }
        if (outcome == WalletChipLog.Outcome.NOT_APPLIED) {
            return WalletOpResult.failure("Mất kết nối khi đang giao dịch. Đã kiểm tra nhật ký trên chip: "
                    + "giao dịch chưa được thực hiện, số dư không đổi. Bạn có thể thử lại.");
        }
        if (outcome != WalletChipLog.Outcome.APPLIED) {
            return WalletOpResult.failure(unknown);
        }
        if (balanceAfter < 0) {
            balanceAfter = Math.max(0, isCredit ? balanceBefore + amount : balanceBefore - amount);
        }
        if (cached != null) {
            cached.setWalletBalance(balanceAfter);
            encryptedCacheManager.saveStudentProfile(cached);
        }
        // The card applied it but its signed receipt was lost, so the server cannot accept a copy from the phone
        WalletTransactionRecord tx = new WalletTransactionRecord(
                getCurrentStudentId(),
                isCredit ? FILTER_CREDIT : FILTER_DEBIT,
                amount,
                balanceBefore,
                balanceAfter,
                WalletTxRef.of(getCurrentStudentId(), isCredit, amount, tsSec & 0xFFFFFFFFL),
                counterparty,
                description,
                tsSec & 0xFFFFFFFFL,
                "",
                false
        );
        tx.setSyncState(WalletTransactionRecord.SYNC_PENDING_RECONCILE);
        pendingStore.add(tx);
        return WalletOpResult.success(tx, balanceAfter, false, "----",
                System.currentTimeMillis() - startMs, false);
    }

    private boolean verifyCardTransactionSignature(ApduClient client, byte[] canonicalReceipt, byte[] sigBytes) {
        if (sigBytes == null || sigBytes.length == 0) {
            return false;
        }
        CardResponse modResp = client.sendApdu(
                ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_GET_PUBLIC_KEY,
                ApduCommands.P1_GET_MODULUS,
                (byte) 0x00,
                null
        );
        CardResponse expResp = client.sendApdu(
                ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_GET_PUBLIC_KEY,
                ApduCommands.P1_GET_EXPONENT,
                (byte) 0x00,
                null
        );
        if (!modResp.isSuccess() || !expResp.isSuccess()
                || modResp.getData().length == 0 || expResp.getData().length == 0) {
            return false;
        }
        return new RsaCardVerifier().verifySignature(
                modResp.getData(),
                expResp.getData(),
                canonicalReceipt,
                sigBytes
        );
    }

    private void showReceiptBanner(WalletOpResult result) {
        cardWalletLastReceipt.setVisibility(View.VISIBLE);
        WalletTransactionRecord tx = result.tx;
        boolean credit = tx.isCredit();
        String status = WalletRules.statusLabel(tx);
        tvWalletLastReceiptTitle.setText(
                (credit ? "+" : "-") + formatVnd(tx.getAmount()) + " • "
                        + (credit ? "Nạp tiền" : "Thanh toán") + " • " + status);
        tvWalletLastReceiptDetail.setText("Mã GD: " + tx.getTxRef() + " • " + tx.getCounterparty()
                + "\nSố dư mới: " + formatVnd(tx.getBalanceAfter()));
        tvWalletLastReceiptSig.setText("Nhấn để xem chi tiết biên lai");
        tvWalletLastReceiptSig.setTypeface(null, Typeface.NORMAL);
        tvWalletLastReceiptSig.setVisibility(View.VISIBLE);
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
                                    ? "PIN Ví khác PIN Thẻ SV. Hãy nạp/thanh toán hoặc Đổi PIN Ví để xác thực PIN mới."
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
        });
    }

    private void executeChangeWalletPin(String oldPin, String newPin) {
        setProcessingState(true, null);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().changeWalletPin(oldPin, newPin),
                (resp, mainBlockedMs, totalMs) -> {
            if (!isAdded()) return;
            setProcessingState(false, null);
            if (resp != null && resp.isSuccess()) {
                ApduClient.getInstance().setTransientWalletPin(newPin);
                tvWalletSyncBadge.setText("● Đang hoạt động");
                Toast.makeText(requireContext(),
                        "Đã đổi mã PIN Ví ngân hàng độc lập thành công!",
                        Toast.LENGTH_SHORT).show();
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

    private static byte[] encodeTwoInts(int first, int second) {
        return new byte[]{
                (byte) ((first >> 24) & 0xFF),
                (byte) ((first >> 16) & 0xFF),
                (byte) ((first >> 8) & 0xFF),
                (byte) (first & 0xFF),
                (byte) ((second >> 24) & 0xFF),
                (byte) ((second >> 16) & 0xFF),
                (byte) ((second >> 8) & 0xFF),
                (byte) (second & 0xFF)
        };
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

    private static class WalletOpResult {
        final boolean success;
        final String errorMessage;
        final WalletTransactionRecord tx;
        final int newBalance;
        final boolean rsaVerified;
        final String swHex;
        final long elapsedMs;
        final int remainingPinTries;
        final boolean serverSynced;

        private WalletOpResult(boolean success, String errorMessage, WalletTransactionRecord tx,
                               int newBalance, boolean rsaVerified, String swHex, long elapsedMs,
                               int remainingPinTries, boolean serverSynced) {
            this.success = success;
            this.errorMessage = errorMessage;
            this.tx = tx;
            this.newBalance = newBalance;
            this.rsaVerified = rsaVerified;
            this.swHex = swHex;
            this.elapsedMs = elapsedMs;
            this.remainingPinTries = remainingPinTries;
            this.serverSynced = serverSynced;
        }

        static WalletOpResult success(WalletTransactionRecord tx, int newBalance,
                                      boolean rsaVerified, String swHex, long elapsedMs, boolean serverSynced) {
            return new WalletOpResult(true, null, tx, newBalance, rsaVerified, swHex, elapsedMs, -1, serverSynced);
        }

        static WalletOpResult wrongPin(int tries) {
            return new WalletOpResult(false, "Mã PIN Ví không đúng • Còn " + tries + " lần thử",
                    null, 0, false, null, 0, tries, false);
        }

        static WalletOpResult failure(String errorMessage) {
            return new WalletOpResult(false, errorMessage, null, 0, false, null, 0, -1, false);
        }
    }
}
