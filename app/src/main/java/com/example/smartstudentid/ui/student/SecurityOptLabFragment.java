package com.example.smartstudentid.ui.student;

import com.example.smartstudentid.ui.CardSnapshot;
import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Bundle;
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
import com.example.smartstudentid.wallet.WalletPayment;
import com.example.smartstudentid.wallet.WalletHistoryGroups;
import com.example.smartstudentid.wallet.WalletMonthlySummary;
import com.example.smartstudentid.wallet.WalletRules;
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
 * The server holds the balance; to pay, the card on the phone checks the wallet PIN and RSA-signs the
 * payment (INS 0x44) for the server, which debits once the signature checks out. Online top-ups go into the
 * account as soon as the gateway confirms them. Also balance masking, cashflow totals and the statement ledger.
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
    /** A card operation has the card; its own end takes the card off the phone, not the PIN dialog closing. */
    private boolean paymentInFlight;
    private EditText etTopUpAmount;
    private MaterialButton btnCreateTopUpOrder;
    private TextView tvTopUpOrdersEmpty;
    private LinearLayout llTopUpOrders;
    private LinearLayout llPaymentRequestsBox;
    private LinearLayout llPaymentRequests;
    private boolean topUpBusy = false;

    private MaterialButton btnScanPaymentQr;
    private TextView tvSelectedMerchant;
    private EditText etWalletDebitAmount;
    private EditText etWalletDebitNote;
    private MaterialButton btnWalletDebit;

    private MaterialButton btnFilterAll;
    private MaterialButton btnFilterCredit;
    private MaterialButton btnFilterDebit;
    private MaterialButton btnRefreshWalletHistory;
    private TextView tvWalletTxEmpty;
    private LinearLayout llWalletTransactions;

    private EncryptedCacheManager encryptedCacheManager;
    private final List<WalletTransactionRecord> currentDisplaySource = new ArrayList<>();
    private ActivityResultLauncher<Intent> paymentScanLauncher;

    /** The payment request read from the merchant's QR; nothing can be paid before one is scanned. */
    @Nullable
    private MerchantPaymentQr scannedPayment;
    /** Merchant of the payment whose confirmation and PIN entry are on screen. */
    private String payingMerchantCode = "";
    /** Payment request being paid; empty for a payment from a shared QR. */
    private String payingRequestId = "";
    /** Requests already announced in a popup, so each pops up once. */
    private final java.util.Set<String> announcedRequests = new java.util.HashSet<>();
    private final android.os.Handler requestPoll = new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable requestPollTick = new Runnable() {
        @Override
        public void run() {
            loadPaymentRequests();
            requestPoll.postDelayed(this, REQUEST_POLL_MS);
        }
    };
    private static final long REQUEST_POLL_MS = 4000L;
    private String activeFilter = FILTER_ALL;
    private boolean balanceMasked = false;
    private int currentLiveBalance = 0;
    private WalletTransactionRecord lastCompletedTx = null;
    private boolean isProcessing = false;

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
            refreshAccount(false);
            loadWalletTransactions();
            // Coming back from the payment page: show whether the gateway confirmed the payment
            loadTopUpOrders(false);
            // Payment requests from the service counter appear while this tab is open
            requestPoll.removeCallbacks(requestPollTick);
            requestPoll.post(requestPollTick);
        }
    }

    @Override
    public void onPause() {
        requestPoll.removeCallbacks(requestPollTick);
        super.onPause();
    }

    // ---------------------------------------------------------------- payment requests from the counter

    private void loadPaymentRequests() {
        if (llPaymentRequests == null || getCurrentStudentId().isEmpty()) return;
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().fetchPaymentRequests(),
                (res, mainBlockedMs, totalMs) -> {
                    if (!isAdded() || res == null || !res.isOk()) return;
                    List<WalletPayment.PaymentRequest> open = WalletPayment.parseRequests(res.body);
                    if (open != null) renderPaymentRequests(open);
                });
    }

    private void renderPaymentRequests(List<WalletPayment.PaymentRequest> open) {
        llPaymentRequests.removeAllViews();
        llPaymentRequestsBox.setVisibility(open.isEmpty() ? View.GONE : View.VISIBLE);
        float density = getResources().getDisplayMetrics().density;
        SimpleDateFormat fmt = new SimpleDateFormat("HH:mm", Locale.getDefault());
        WalletPayment.PaymentRequest fresh = null;
        for (WalletPayment.PaymentRequest r : open) {
            LinearLayout row = new LinearLayout(requireContext());
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, (int) (10 * density), 0, 0);

            TextView tv = new TextView(requireContext());
            tv.setText(formatVnd(r.amount) + " • " + r.merchantName
                    + (r.note.isEmpty() ? "" : "\n" + r.note)
                    + "\nĐơn " + r.requestId + " • Hết hạn " + fmt.format(new Date(r.expiresAt * 1000L)));
            tv.setTextSize(12f);
            tv.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_900));
            tv.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            row.addView(tv);

            // Two separate ways to pay: the QR flow on the phone with the wallet PIN, or the card at the counter's POS
            LinearLayout actions = new LinearLayout(requireContext());
            actions.setOrientation(LinearLayout.VERTICAL);
            MaterialButton byPin = new MaterialButton(requireContext());
            byPin.setText("Trả bằng QR (nhập PIN)");
            byPin.setTextSize(12f);
            byPin.setAllCaps(false);
            byPin.setOnClickListener(v -> payRequest(r));
            actions.addView(byPin);
            MaterialButton byCard = new MaterialButton(requireContext(), null,
                    com.google.android.material.R.attr.materialButtonOutlinedStyle);
            byCard.setText("Dùng thẻ tại quầy");
            byCard.setTextSize(12f);
            byCard.setAllCaps(false);
            byCard.setOnClickListener(v -> showPayAtCounterDialog(r));
            actions.addView(byCard);
            row.addView(actions);
            llPaymentRequests.addView(row);
            if (fresh == null && !announcedRequests.contains(r.requestId)) fresh = r;
        }
        for (WalletPayment.PaymentRequest r : open) announcedRequests.add(r.requestId);
        if (fresh != null && !isProcessing && !paymentInFlight) showPaymentRequestDialog(fresh);
    }

    private void showPaymentRequestDialog(WalletPayment.PaymentRequest r) {
        SimpleDateFormat fmt = new SimpleDateFormat("HH:mm", Locale.getDefault());
        SmartDialog.create(requireContext())
                .icon(R.drawable.ic_bolt, SmartDialog.Tone.AMBER)
                .title("Có đơn thanh toán mới")
                .subtitle(r.merchantName)
                .infoRow("Số tiền", formatVnd(r.amount), true)
                .infoRow("Nội dung", r.note.isEmpty() ? "Thanh toán " + r.merchantName : r.note, false)
                .infoRow("Mã đơn", r.requestId, false)
                .infoRow("Hết hạn", fmt.format(new Date(r.expiresAt * 1000L)), false)
                .message("Trả ngay trên điện thoại bằng PIN Ví, hoặc để sau và đưa thẻ vào máy POS tại quầy.")
                .secondary("Để sau", null)
                .primary("Trả bằng PIN Ví", x -> {
                    payRequest(r);
                    return true;
                })
                .show();
    }

    /** The card pays only at the counter's POS: the phone just tells the student what to do there. */
    private void showPayAtCounterDialog(WalletPayment.PaymentRequest r) {
        SmartDialog.create(requireContext())
                .icon(R.drawable.ic_nav_card, SmartDialog.Tone.AMBER)
                .title("Thanh toán bằng thẻ tại quầy")
                .subtitle(r.merchantName)
                .infoRow("Số tiền", formatVnd(r.amount), true)
                .infoRow("Mã đơn", r.requestId, false)
                .message("Đưa thẻ vào máy POS tại quầy. Nhân viên bấm Thu bằng thẻ (POS) cho đơn này, "
                        + "bạn nhập PIN Ví trên máy POS. Không cần áp thẻ vào điện thoại; đơn tự biến mất khi đã trả.")
                .primary("Đã hiểu", null)
                .show();
    }

    private void payRequest(WalletPayment.PaymentRequest r) {
        if (!isAdded()) return;
        applyScannedPayment(r.toPayment());
        handlePayClick();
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
        etTopUpAmount = view.findViewById(R.id.etTopUpAmount);
        btnCreateTopUpOrder = view.findViewById(R.id.btnCreateTopUpOrder);
        tvTopUpOrdersEmpty = view.findViewById(R.id.tvTopUpOrdersEmpty);
        llTopUpOrders = view.findViewById(R.id.llTopUpOrders);
        llPaymentRequestsBox = view.findViewById(R.id.llPaymentRequestsBox);
        llPaymentRequests = view.findViewById(R.id.llPaymentRequests);

        btnScanPaymentQr = view.findViewById(R.id.btnScanPaymentQr);
        tvSelectedMerchant = view.findViewById(R.id.tvSelectedMerchant);
        etWalletDebitAmount = view.findViewById(R.id.etWalletDebitAmount);
        etWalletDebitNote = view.findViewById(R.id.etWalletDebitNote);
        btnWalletDebit = view.findViewById(R.id.btnWalletDebit);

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

        btnSyncWalletBalance.setOnClickListener(v -> refreshAccount(true));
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
        btnScanPaymentQr.setOnClickListener(v -> {
            Intent intent = new Intent(requireContext(), QrScannerActivity.class);
            intent.putExtra(QrScannerActivity.EXTRA_SCAN_MODE, QrScannerActivity.MODE_PAYMENT);
            paymentScanLauncher.launch(intent);
        });
        btnWalletDebit.setOnClickListener(v -> handlePayClick());

        btnFilterAll.setOnClickListener(v -> setHistoryFilter(FILTER_ALL));
        btnFilterCredit.setOnClickListener(v -> setHistoryFilter(FILTER_CREDIT));
        btnFilterDebit.setOnClickListener(v -> setHistoryFilter(FILTER_DEBIT));
        btnRefreshWalletHistory.setOnClickListener(v -> loadWalletTransactions());
    }

    // ---------------------------------------------------------------- online top-up (payment gateway)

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
                .message("Thanh toán xong, tiền tự vào ví, không cần chạm thẻ.");
        if (order.canOpenPaymentPage()) {
            d.secondary("Đóng", null)
                    .primary("Mở cổng thanh toán", x -> {
                        openPaymentPage(order);
                        return true;
                    });
        } else {
            d.primary("Đóng", null);
        }
        d.show();
    }

    private void openPaymentPage(OnlineTopUp.Order order) {
        String url = OnlineTopUp.paymentPageUrl(ApduClient.getInstance().getServerBaseUrl(), order.orderId);
        if (url == null) {
            Toast.makeText(requireContext(), "Không mở được cổng thanh toán.", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (android.content.ActivityNotFoundException e) {
            Toast.makeText(requireContext(), "Máy chưa có trình duyệt để mở cổng thanh toán.", Toast.LENGTH_LONG).show();
        }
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
                    // Paid orders have gone into the account by now
                    refreshAccount(false);
                    loadWalletTransactions();
                    if (showToast) {
                        Toast.makeText(requireContext(), listing.hasPaidNotCredited()
                                ? "Có khoản đã thanh toán chưa vào ví vì ví đã gần hạn mức 50.000.000 đ."
                                : "Đã cập nhật lệnh nạp.", Toast.LENGTH_SHORT).show();
                    }
                });
    }

    private void renderTopUpOrders(OnlineTopUp.Listing listing) {
        llTopUpPending.setVisibility(listing.hasPaidNotCredited() ? View.VISIBLE : View.GONE);
        tvTopUpPendingAmount.setText("Đã thanh toán " + formatVnd(listing.pendingAmount)
                + " nhưng chưa vào ví vì số dư sẽ vượt hạn mức 50.000.000 đ. Tiền vào ví khi còn chỗ.");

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
        if (OnlineTopUp.UNKNOWN.equals(status)) return R.color.amber_600;
        if (OnlineTopUp.EXPIRED.equals(status)) return R.color.slate_400;
        return R.color.slate_700;
    }

    private void setTopUpBusy(boolean busy) {
        topUpBusy = busy;
        btnCreateTopUpOrder.setEnabled(!busy);
    }

    private void applyScannedPayment(MerchantPaymentQr qr) {
        scannedPayment = qr;
        tvSelectedMerchant.setText("Đơn vị nhận: " + qr.merchantName + "\nMã đơn vị: " + qr.merchantCode
                + (qr.isRequest() ? " • Đơn " + qr.requestId
                : qr.hasFixedAmount() ? " • Số tiền do đơn vị đặt" : " • Bạn tự nhập số tiền"));
        etWalletDebitAmount.setEnabled(!qr.hasFixedAmount());
        etWalletDebitAmount.setText(qr.hasFixedAmount() ? String.valueOf(qr.amount) : "");
        etWalletDebitNote.setText(qr.note);
        // The counter set the note of a request; the server charges what the request says
        etWalletDebitNote.setEnabled(!qr.isRequest());
        btnWalletDebit.setEnabled(!isProcessing);
        if (!qr.hasFixedAmount()) etWalletDebitAmount.requestFocus();
    }

    private void resetPaymentForm() {
        scannedPayment = null;
        tvSelectedMerchant.setText(NO_MERCHANT_TEXT);
        etWalletDebitAmount.setText("");
        etWalletDebitAmount.setEnabled(false);
        etWalletDebitNote.setText("");
        etWalletDebitNote.setEnabled(true);
        btnWalletDebit.setEnabled(false);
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
        if (payment == null) {
            Toast.makeText(requireContext(), "Hãy quét mã QR thanh toán của đơn vị nhận tiền trước.",
                    Toast.LENGTH_LONG).show();
            return;
        }
        long rawAmount = payment.hasFixedAmount() ? payment.amount : parseAmountInput(etWalletDebitAmount);
        String amountError = WalletRules.debitAmountError(rawAmount);
        if (amountError != null) {
            Toast.makeText(requireContext(), amountError, Toast.LENGTH_LONG).show();
            return;
        }
        String customNote = etWalletDebitNote.getText().toString().trim();
        String desc = customNote.isEmpty() ? ("Thanh toán " + payment.merchantName) : customNote;
        payingMerchantCode = payment.merchantCode;
        payingRequestId = payment.requestId;
        showBankConfirmationDialog(false, (int) rawAmount, payment.merchantName, desc);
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

        // The server would refuse it anyway; do not ask for the PIN for a payment that cannot go through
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
            // QR payment: the wallet PIN alone approves it on the server; the card is used only at the POS
            showWalletPinKeypadPopup(isCredit, amount, counterparty, description);
        });

        com.example.smartstudentid.security.BaseSecureActivity.applyDialogFlagSecure(getActivity(), dialog);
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
        });
        com.example.smartstudentid.security.BaseSecureActivity.applyDialogFlagSecure(getActivity(), pinDialog);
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

    /**
     * Sends the QR payment to the server, which checks the wallet PIN against the salted hash it keeps and debits the
     * account. No card is used: paying with the card is done at the counter's POS.
     */
    private void executeWalletOperation(boolean isCredit, int amount, String counterparty,
                                        String description, String pin,
                                        @Nullable Dialog pinDialog, @Nullable LinearLayout dotsContainer,
                                        @Nullable TextView tvPinError, @Nullable boolean[] submitting) {
        if (tvPinError != null) {
            tvPinError.setText("Đang xác thực mã PIN Ví...");
        }
        paymentInFlight = true;
        setProcessingState(true, null);
        String merchantCode = payingMerchantCode;
        String requestId = payingRequestId;
        String studentId = getCurrentStudentId();

        ApduThreadPool.getInstance().execute(() -> {
            ApduClient.HttpJsonResult res = ApduClient.getInstance().payWallet(merchantCode, amount, description, pin,
                    requestId);
            WalletPayment.Result r = WalletPayment.parse(res.body);
            if (r == null || !r.ok) {
                String msg = r != null && !r.message.isEmpty() ? r.message
                        : res.extractMessage("Thanh toán không thành công, vui lòng thử lại.");
                return r != null && r.isWrongPin() ? WalletOpResult.retryPin(msg) : WalletOpResult.failure(msg);
            }
            long ts = nowSeconds();
            WalletTransactionRecord tx = new WalletTransactionRecord(studentId, FILTER_DEBIT, amount,
                    (int) r.balanceBefore, (int) r.balanceAfter, r.txRef,
                    r.merchant.isEmpty() ? counterparty : r.merchant, description, ts, "", true);
            return WalletOpResult.success(tx, (int) r.balanceAfter);
        }, (result, mainBlockedMs, totalMs) -> {
            if (submitting != null && submitting.length > 0) {
                submitting[0] = false;
            }
            if (!isAdded()) return;
            setProcessingState(false, null);

            if (result != null && result.retryPin && pinDialog != null && pinDialog.isShowing()) {
                paymentInFlight = false;
                renderWalletPinDots(dotsContainer, 0);
                if (tvPinError != null) {
                    tvPinError.setText(result.errorMessage);
                }
                return;
            }

            if (pinDialog != null && pinDialog.isShowing()) {
                pinDialog.dismiss();
            }
            paymentInFlight = false;

            if (result == null || !result.success) {
                tvWalletSyncBadge.setText("● Không thành công");
                tvWalletStatus.setVisibility(View.GONE);
                Toast.makeText(requireContext(), result != null ? result.errorMessage
                        : "Giao dịch thất bại, vui lòng thử lại.", Toast.LENGTH_LONG).show();
                // A lost answer may still have been charged: show what the server holds
                refreshAccount(false);
                loadWalletTransactions();
                loadPaymentRequests();
                return;
            }

            currentLiveBalance = result.newBalance;
            CardSnapshot.saveBalance(requireContext(), currentLiveBalance);
            renderBalanceText();
            tvWalletSyncBadge.setText("● Đang hoạt động");
            tvWalletStatus.setVisibility(View.GONE);

            lastCompletedTx = result.tx;
            showReceiptBanner(result);
            resetPaymentForm();
            loadWalletTransactions();
            loadPaymentRequests();
            Toast.makeText(requireContext(), "Thanh toán -" + formatVnd(result.tx.getAmount())
                    + " (" + result.tx.getTxRef() + ")", Toast.LENGTH_SHORT).show();
        });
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

    /** Shows the balance kept from the last time the server was asked, and when that was. */
    private void showCachedBalanceState() {
        tvWalletSyncBadge.setText("● " + CardSnapshot.walletReadAt(requireContext()));
    }

    /** Asks the server for the balance of the account; no card is needed, the server holds the money. */
    private void refreshAccount(boolean showToast) {
        if (getCurrentStudentId().isEmpty()) return;
        if (showToast) tvWalletSyncBadge.setText("⏳ Đang cập nhật...");
        Context appContext = requireContext().getApplicationContext();
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().fetchWalletAccount(),
                (res, mainBlockedMs, totalMs) -> {
                    long balance = res != null && res.isOk() ? WalletPayment.parseBalance(res.body) : -1L;
                    if (balance >= 0) CardSnapshot.saveBalance(appContext, (int) balance);
                    if (!isAdded()) return;
                    if (balance >= 0) {
                        currentLiveBalance = (int) balance;
                        renderBalanceText();
                        tvWalletSyncBadge.setText("● Đang hoạt động");
                        tvWalletStatus.setVisibility(View.GONE);
                        if (showToast) {
                            Toast.makeText(requireContext(), "Đã cập nhật số dư mới nhất", Toast.LENGTH_SHORT).show();
                        }
                    } else {
                        tvWalletSyncBadge.setText("● Số dư lưu gần nhất");
                        if (showToast) {
                            Toast.makeText(requireContext(), res != null
                                    ? res.extractMessage("Không kết nối được máy chủ.") + " Đang hiển thị số dư lưu gần nhất."
                                    : "Không kết nối được máy chủ.", Toast.LENGTH_LONG).show();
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
            if (!CardPin.isValid(oldPin) || !CardPin.isValid(newPin)) {
                tvError.setText(CardPin.FORMAT_ERROR);
                tvError.setVisibility(View.VISIBLE);
                return;
            }
            if (!newPin.equals(confirmPin)) {
                tvError.setText("Hai lần nhập mã PIN Ví mới không khớp!");
                tvError.setVisibility(View.VISIBLE);
                return;
            }
            if (newPin.equals(oldPin)) {
                tvError.setText("Mã PIN Ví mới phải khác mã PIN Ví hiện tại!");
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
        com.example.smartstudentid.security.BaseSecureActivity.applyDialogFlagSecure(getActivity(), dialog);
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
                () -> ApduClient.getInstance().fetchWalletTransactionsByStudent(studentId),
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
                : (credit ? "Quầy Tài vụ" : "Điểm thanh toán");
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
                : (tx.isCredit() ? "Quầy Tài vụ" : "Điểm thanh toán");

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
        /** Wrong wallet PIN with tries left: the keypad stays open for another try. */
        final boolean retryPin;

        private WalletOpResult(boolean success, String errorMessage, WalletTransactionRecord tx, int newBalance,
                               boolean retryPin) {
            this.success = success;
            this.errorMessage = errorMessage;
            this.tx = tx;
            this.newBalance = newBalance;
            this.retryPin = retryPin;
        }

        static WalletOpResult success(WalletTransactionRecord tx, int newBalance) {
            return new WalletOpResult(true, null, tx, newBalance, false);
        }

        static WalletOpResult retryPin(String message) {
            return new WalletOpResult(false, message, null, 0, true);
        }

        static WalletOpResult failure(String errorMessage) {
            return new WalletOpResult(false, errorMessage, null, 0, false);
        }
    }
}
