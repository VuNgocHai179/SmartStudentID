package com.example.smartstudentid.ui.student;

import android.app.Dialog;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.GridLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.example.smartstudentid.R;
import com.example.smartstudentid.apdu.ApduClient;
import com.example.smartstudentid.apdu.ApduCommands;
import com.example.smartstudentid.apdu.CardResponse;
import com.example.smartstudentid.model.BookLoanRecord;
import com.example.smartstudentid.model.OnCardActivityLog;
import com.example.smartstudentid.model.StudentCardRecord;
import com.example.smartstudentid.optimization.ApduThreadPool;
import com.example.smartstudentid.security.EncryptedCacheManager;
import com.example.smartstudentid.security.PinSessionManager;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Tab 3 Fragment: Library Companion View.
 * Book borrow/return transactions are executed at the PC Library Kiosk Reader (BridgeServer)
 * and synced in real time alongside on-chip status (INS 0x30) and activity logs (INS 0x33).
 */
public class LibraryLabFragment extends Fragment {

    private static final long POLL_INTERVAL_MS = 3000L;

    private TextView tvLibrarySyncPill;
    private TextView tvBorrowedQuota;
    private TextView tvMyBorrowedCount;
    private TextView tvMyBorrowedEmpty;
    private TextView tvBookCount;
    private TextView tvActivityLogEmpty;
    private ProgressBar pbBorrowQuota;
    private LinearLayout llMyBorrowedBooks;
    private LinearLayout llActivityLogList;
    private MaterialCardView cardLibraryOffline;
    private RecyclerView rvLibraryBooks;

    private EncryptedCacheManager cacheManager;
    private final List<BookLoanRecord> bookList = new ArrayList<>();
    private final List<BookLoanRecord> myBorrowedList = new ArrayList<>();
    private BookLoanAdapter bookAdapter;

    private final Handler pollHandler = new Handler(Looper.getMainLooper());
    private String lastBorrowedStateKey = "";
    private int lastChipBorrowedCount = -1;
    private boolean initialChipSynced = false;
    private boolean isSyncInFlight = false;

    private final Runnable libraryPollRunnable = new Runnable() {
        @Override
        public void run() {
            if (!isAdded()) return;
            syncLibraryState(false);
            pollHandler.postDelayed(this, POLL_INTERVAL_MS);
        }
    };

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container,
                             @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_library_lab, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        cacheManager = EncryptedCacheManager.getInstance(requireContext());
        view.setVerticalScrollBarEnabled(false);

        tvLibrarySyncPill = view.findViewById(R.id.tvLibrarySyncPill);
        tvBorrowedQuota = view.findViewById(R.id.tvBorrowedQuota);
        tvMyBorrowedCount = view.findViewById(R.id.tvMyBorrowedCount);
        tvMyBorrowedEmpty = view.findViewById(R.id.tvMyBorrowedEmpty);
        tvBookCount = view.findViewById(R.id.tvBookCount);
        tvActivityLogEmpty = view.findViewById(R.id.tvActivityLogEmpty);
        pbBorrowQuota = view.findViewById(R.id.pbBorrowQuota);
        llMyBorrowedBooks = view.findViewById(R.id.llMyBorrowedBooks);
        llActivityLogList = view.findViewById(R.id.llActivityLogList);
        cardLibraryOffline = view.findViewById(R.id.cardLibraryOffline);
        rvLibraryBooks = view.findViewById(R.id.rvLibraryBooks);

        MaterialButton btnRetryLibrarySync = view.findViewById(R.id.btnRetryLibrarySync);
        MaterialButton btnReadOnCardLogs = view.findViewById(R.id.btnReadOnCardLogs);

        rvLibraryBooks.setLayoutManager(new GridLayoutManager(requireContext(), 2));
        rvLibraryBooks.setHasFixedSize(false);
        rvLibraryBooks.setVerticalScrollBarEnabled(false);
        bookAdapter = new BookLoanAdapter();
        rvLibraryBooks.setAdapter(bookAdapter);

        btnRetryLibrarySync.setOnClickListener(v -> syncLibraryState(true));
        btnReadOnCardLogs.setOnClickListener(v -> {
            readChipLibraryStatus();
            readCircularLogsFromChip();
        });

        syncLibraryState(true);
    }

    @Override
    public void onResume() {
        super.onResume();
        pollHandler.removeCallbacks(libraryPollRunnable);
        pollHandler.postDelayed(libraryPollRunnable, POLL_INTERVAL_MS);
    }

    @Override
    public void onPause() {
        pollHandler.removeCallbacksAndMessages(null);
        super.onPause();
    }

    private String getCurrentStudentId() {
        StudentCardRecord profile = cacheManager != null ? cacheManager.getStudentProfile() : null;
        return (profile != null && profile.getStudentId() != null) ? profile.getStudentId().trim() : "";
    }

    private void syncLibraryState(boolean forceChipRefresh) {
        if (isSyncInFlight || !isAdded()) return;
        isSyncInFlight = true;

        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().fetchBooksFromServerDb(),
                (remoteBooks, mainBlockedMs, totalMs) -> {
                    isSyncInFlight = false;
                    if (!isAdded()) return;

                    if (remoteBooks == null) {
                        cardLibraryOffline.setVisibility(View.VISIBLE);
                        tvLibrarySyncPill.setText("Ngoại tuyến");
                        tvLibrarySyncPill.setBackgroundResource(R.drawable.bg_pill_amber);
                        tvLibrarySyncPill.setTextColor(ContextCompat.getColor(requireContext(), R.color.amber_600));
                        if (forceChipRefresh || !initialChipSynced) {
                            initialChipSynced = true;
                            readChipLibraryStatus();
                            readCircularLogsFromChip();
                        }
                        return;
                    }

                    cardLibraryOffline.setVisibility(View.GONE);
                    tvLibrarySyncPill.setText("● Đồng bộ đầu đọc");
                    tvLibrarySyncPill.setBackgroundResource(R.drawable.bg_pill_green);
                    tvLibrarySyncPill.setTextColor(ContextCompat.getColor(requireContext(), R.color.emerald_600));

                    bookList.clear();
                    bookList.addAll(remoteBooks);

                    String currentId = getCurrentStudentId();
                    myBorrowedList.clear();
                    StringBuilder stateSig = new StringBuilder();
                    for (BookLoanRecord b : bookList) {
                        if (b.isBorrowed() && currentId.equalsIgnoreCase(b.getStudentId())) {
                            myBorrowedList.add(b);
                            stateSig.append(b.getBookCode()).append(':').append(b.getTimestampSeconds()).append(';');
                        }
                    }

                    bookAdapter.notifyDataSetChanged();
                    renderMyBorrowedBooks();
                    updateQuotaHeader(myBorrowedList.size());

                    String newSig = stateSig.toString();
                    boolean stateChanged = !newSig.equals(lastBorrowedStateKey);
                    lastBorrowedStateKey = newSig;

                    if (forceChipRefresh || !initialChipSynced || stateChanged) {
                        initialChipSynced = true;
                        readChipLibraryStatus();
                        readCircularLogsFromChip();
                    }
                }
        );
    }

    private void updateQuotaHeader(int dbBorrowedCount) {
        int displayCount = Math.max(0, Math.min(5, dbBorrowedCount));
        tvBorrowedQuota.setText(displayCount + " / 5 cuốn");
        pbBorrowQuota.setProgress(displayCount);
        tvBookCount.setText(bookList.size() + " đầu sách");
    }

    private void renderMyBorrowedBooks() {
        llMyBorrowedBooks.removeAllViews();
        int count = myBorrowedList.size();
        tvMyBorrowedCount.setText(count + " cuốn");

        if (count == 0) {
            tvMyBorrowedEmpty.setVisibility(View.VISIBLE);
            return;
        }
        tvMyBorrowedEmpty.setVisibility(View.GONE);

        float density = getResources().getDisplayMetrics().density;
        SimpleDateFormat dateFmt = new SimpleDateFormat("dd/MM/yyyy", Locale.getDefault());

        for (BookLoanRecord book : myBorrowedList) {
            MaterialCardView card = new MaterialCardView(requireContext());
            LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            cardLp.bottomMargin = (int) (10 * density);
            card.setLayoutParams(cardLp);
            card.setCardBackgroundColor(Color.WHITE);
            card.setRadius(18 * density);
            card.setCardElevation(0f);
            card.setStrokeWidth((int) density);
            card.setStrokeColor(ContextCompat.getColor(requireContext(), R.color.slate_200));
            card.setClickable(true);
            card.setFocusable(true);
            card.setOnClickListener(v -> showBookReceiptDialog(book));

            LinearLayout row = new LinearLayout(requireContext());
            row.setOrientation(LinearLayout.VERTICAL);
            int pad = (int) (14 * density);
            row.setPadding(pad, pad, pad, pad);

            LinearLayout topRow = new LinearLayout(requireContext());
            topRow.setOrientation(LinearLayout.HORIZONTAL);
            topRow.setGravity(Gravity.CENTER_VERTICAL);

            TextView tvTitle = new TextView(requireContext());
            LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            tvTitle.setLayoutParams(titleLp);
            tvTitle.setText(book.getBookTitle());
            tvTitle.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_900));
            tvTitle.setTextSize(14f);
            tvTitle.setTypeface(null, Typeface.BOLD);

            TextView tvRsaPill = new TextView(requireContext());
            tvRsaPill.setBackgroundResource(book.isVerifiedByServer()
                    ? R.drawable.bg_pill_green : R.drawable.bg_pill_blue);
            tvRsaPill.setTextColor(ContextCompat.getColor(requireContext(),
                    book.isVerifiedByServer() ? R.color.emerald_600 : R.color.brand_600));
            tvRsaPill.setText(book.isVerifiedByServer() ? "Đã xác minh" : "Đã ghi trên thẻ");
            tvRsaPill.setTextSize(10f);
            tvRsaPill.setTypeface(null, Typeface.BOLD);
            int ph = (int) (8 * density);
            int pv = (int) (4 * density);
            tvRsaPill.setPadding(ph, pv, ph, pv);

            topRow.addView(tvTitle);
            topRow.addView(tvRsaPill);

            TextView tvMeta = new TextView(requireContext());
            tvMeta.setPadding(0, (int) (4 * density), 0, 0);
            String dueText = book.getDueTimestampSeconds() > 0
                    ? dateFmt.format(new Date(book.getDueTimestampSeconds() * 1000L))
                    : "14 ngày";
            tvMeta.setText(String.format(Locale.US, "Mã %s • %s • Hạn trả: %s",
                    book.getBookCodeHex(), book.getAuthor(), dueText));
            tvMeta.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_500));
            tvMeta.setTextSize(11.5f);

            TextView tvHint = new TextView(requireContext());
            tvHint.setPadding(0, (int) (6 * density), 0, 0);
            tvHint.setText("Chạm để xem phiếu mượn →");
            tvHint.setTextColor(ContextCompat.getColor(requireContext(), R.color.brand_600));
            tvHint.setTextSize(11f);
            tvHint.setTypeface(null, Typeface.BOLD);

            row.addView(topRow);
            row.addView(tvMeta);
            row.addView(tvHint);
            card.addView(row);
            llMyBorrowedBooks.addView(card);
        }
    }

    /**
     * Queries INS 0x30 quietly to sync the borrowed book count stored on the chip.
     */
    private void readChipLibraryStatus() {
        String sessionPin = new PinSessionManager(requireContext()).getTransientVerifiedPin();
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient.getInstance().ensureCampusAppletSelected(sessionPin);
            CardResponse resp = ApduClient.getInstance().sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_ACADEMIC_LIBRARY_STATUS,
                    (byte) 0x00,
                    (byte) 0x00,
                    null
            );
            if (!resp.isSuccess() || resp.getData().length < 6) {
                return -1;
            }
            return resp.getData()[5] & 0xFF;
        }, (chipCount, mainBlockedMs, totalMs) -> {
            if (!isAdded()) return;
            if (chipCount != null && chipCount >= 0) {
                lastChipBorrowedCount = chipCount;
                int displayCount = myBorrowedList.isEmpty() && bookList.isEmpty()
                        ? lastChipBorrowedCount : myBorrowedList.size();
                updateQuotaHeader(displayCount);
            }
        });
    }

    /**
     * Queries INS 0x33 to read recent card activity entries and render them visually.
     */
    private void readCircularLogsFromChip() {
        String sessionPin = new PinSessionManager(requireContext()).getTransientVerifiedPin();
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient.getInstance().ensureCampusAppletSelected(sessionPin);
            CardResponse resp = ApduClient.getInstance().sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_ACTIVITY_LOG,
                    (byte) 0x00,
                    (byte) 0x00,
                    null
            );
            byte[] raw = resp.getData();
            List<OnCardActivityLog> parsed = new ArrayList<>();
            if (raw.length >= 1) {
                int count = raw[0] & 0xFF;
                int offset = 1;
                for (int i = 0; i < count && offset + 7 <= raw.length; i++) {
                    int type = raw[offset] & 0xFF;
                    int code = ((raw[offset + 1] & 0xFF) << 8) | (raw[offset + 2] & 0xFF);
                    long ts = ((long) (raw[offset + 3] & 0xFF) << 24)
                            | ((long) (raw[offset + 4] & 0xFF) << 16)
                            | ((long) (raw[offset + 5] & 0xFF) << 8)
                            | ((long) (raw[offset + 6] & 0xFF));
                    parsed.add(new OnCardActivityLog(type, code, ts));
                    offset += 7;
                }
            }
            return parsed;
        }, (logs, mainBlockedMs, totalMs) -> {
            if (!isAdded()) return;
            renderActivityLogs(logs);
        });
    }

    private void renderActivityLogs(@Nullable List<OnCardActivityLog> logs) {
        llActivityLogList.removeAllViews();
        if (logs == null || logs.isEmpty()) {
            llActivityLogList.setVisibility(View.GONE);
            tvActivityLogEmpty.setVisibility(View.VISIBLE);
            return;
        }
        llActivityLogList.setVisibility(View.VISIBLE);
        tvActivityLogEmpty.setVisibility(View.GONE);

        for (int i = 0; i < logs.size(); i++) {
            llActivityLogList.addView(buildActivityLogRow(logs.get(i), i < logs.size() - 1));
        }
    }

    private View buildActivityLogRow(OnCardActivityLog log, boolean addBottomSpacing) {
        float density = getResources().getDisplayMetrics().density;
        int type = log.getActionType();

        BookLoanRecord matchedBook = (type == 2 || type == 3) ? findBookByCode(log.getItemCode()) : null;

        LinearLayout row = new LinearLayout(requireContext());
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setBackgroundResource(R.drawable.bg_soft_panel);
        int pad = (int) (12 * density);
        row.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        if (addBottomSpacing) {
            lp.bottomMargin = (int) (8 * density);
        }
        row.setLayoutParams(lp);

        String currentId = getCurrentStudentId();
        if (matchedBook != null && matchedBook.isBorrowed() && currentId.equalsIgnoreCase(matchedBook.getStudentId())) {
            row.setClickable(true);
            row.setFocusable(true);
            row.setOnClickListener(v -> showBookReceiptDialog(matchedBook));
        }

        // Left icon tile (36dp x 36dp)
        int iconBgRes;
        int iconRes;
        int iconTintRes;
        String badgeText;
        int badgeBgRes;
        int badgeColorRes;

        if (type == 2) {
            iconBgRes = R.drawable.bg_icon_tile_blue;
            iconRes = R.drawable.ic_book;
            iconTintRes = R.color.brand_600;
            badgeText = "Mượn sách";
            badgeBgRes = R.drawable.bg_pill_blue;
            badgeColorRes = R.color.brand_600;
        } else if (type == 3) {
            iconBgRes = R.drawable.bg_icon_tile_green;
            iconRes = R.drawable.ic_verified;
            iconTintRes = R.color.emerald_600;
            badgeText = "Đã trả";
            badgeBgRes = R.drawable.bg_pill_green;
            badgeColorRes = R.color.emerald_600;
        } else if (type == 1) {
            iconBgRes = R.drawable.bg_icon_tile_green;
            iconRes = R.drawable.ic_event;
            iconTintRes = R.color.emerald_600;
            badgeText = "Điểm danh";
            badgeBgRes = R.drawable.bg_pill_green;
            badgeColorRes = R.color.emerald_600;
        } else if (type == 5) {
            iconBgRes = R.drawable.bg_icon_tile_amber;
            iconRes = R.drawable.ic_nav_wallet;
            iconTintRes = R.color.amber_600;
            badgeText = "Nạp ví";
            badgeBgRes = R.drawable.bg_pill_green;
            badgeColorRes = R.color.emerald_600;
        } else if (type == 6) {
            iconBgRes = R.drawable.bg_icon_tile_amber;
            iconRes = R.drawable.ic_nav_wallet;
            iconTintRes = R.color.amber_600;
            badgeText = "Thanh toán";
            badgeBgRes = R.drawable.bg_pill_amber;
            badgeColorRes = R.color.amber_600;
        } else {
            iconBgRes = R.drawable.bg_icon_tile_slate;
            iconRes = R.drawable.ic_history;
            iconTintRes = R.color.slate_600;
            badgeText = "Hoạt động";
            badgeBgRes = R.drawable.bg_pill_slate;
            badgeColorRes = R.color.slate_600;
        }

        LinearLayout iconTile = new LinearLayout(requireContext());
        int tileSize = (int) (36 * density);
        iconTile.setLayoutParams(new LinearLayout.LayoutParams(tileSize, tileSize));
        iconTile.setGravity(Gravity.CENTER);
        iconTile.setBackgroundResource(iconBgRes);

        ImageView ivIcon = new ImageView(requireContext());
        int ivSize = (int) (18 * density);
        ivIcon.setLayoutParams(new LinearLayout.LayoutParams(ivSize, ivSize));
        ivIcon.setImageResource(iconRes);
        ivIcon.setImageTintList(ColorStateList.valueOf(ContextCompat.getColor(requireContext(), iconTintRes)));
        iconTile.addView(ivIcon);

        // Center title & metadata
        LinearLayout centerCol = new LinearLayout(requireContext());
        centerCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams centerLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        centerLp.setMarginStart((int) (12 * density));
        centerLp.setMarginEnd((int) (8 * density));
        centerCol.setLayoutParams(centerLp);

        TextView tvTitle = new TextView(requireContext());
        String primaryTitle = matchedBook != null ? matchedBook.getBookTitle() : log.getActionTitle();
        tvTitle.setText(primaryTitle);
        tvTitle.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_900));
        tvTitle.setTextSize(13f);
        tvTitle.setTypeface(null, Typeface.BOLD);
        tvTitle.setMaxLines(2);
        tvTitle.setEllipsize(TextUtils.TruncateAt.END);

        SimpleDateFormat sdf = new SimpleDateFormat("HH:mm:ss", Locale.getDefault());
        String timeStr = log.getTimestampSeconds() > 1_000_000_000L
                ? sdf.format(new Date(log.getTimestampSeconds() * 1000L))
                : "Gần đây";
        String subDetail = matchedBook != null ? matchedBook.getAuthor() : log.getItemCodeHex();

        TextView tvMeta = new TextView(requireContext());
        tvMeta.setPadding(0, (int) (2 * density), 0, 0);
        tvMeta.setText(timeStr + " • " + subDetail);
        tvMeta.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_500));
        tvMeta.setTextSize(11.5f);
        tvMeta.setMaxLines(1);
        tvMeta.setEllipsize(TextUtils.TruncateAt.END);

        centerCol.addView(tvTitle);
        centerCol.addView(tvMeta);

        // Right action badge pill
        TextView tvBadge = new TextView(requireContext());
        tvBadge.setText(badgeText);
        tvBadge.setBackgroundResource(badgeBgRes);
        tvBadge.setTextColor(ContextCompat.getColor(requireContext(), badgeColorRes));
        tvBadge.setTextSize(10.5f);
        tvBadge.setTypeface(null, Typeface.BOLD);
        int ph = (int) (9 * density);
        int pv = (int) (4 * density);
        tvBadge.setPadding(ph, pv, ph, pv);

        row.addView(iconTile);
        row.addView(centerCol);
        row.addView(tvBadge);
        return row;
    }

    @Nullable
    private BookLoanRecord findBookByCode(int code) {
        for (BookLoanRecord b : bookList) {
            if (b.getBookCode() == code) {
                return b;
            }
        }
        return null;
    }

    private Dialog buildBookCardDialog(BookLoanRecord book, String statusText, int statusBgRes,
                                       int statusColorRes, String kicker, String hintText,
                                       String buttonText, boolean showDetails) {
        View popupView = LayoutInflater.from(requireContext())
                .inflate(R.layout.dialog_book_receipt, null, false);
        Dialog dialog = new Dialog(requireContext());
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(popupView);
        dialog.setCancelable(true);

        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = Math.round(getResources().getDisplayMetrics().widthPixels * 0.92f);
            dialog.getWindow().setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
        }

        TextView tvBookCode = popupView.findViewById(R.id.tvReceiptBookCode);
        TextView tvStatus = popupView.findViewById(R.id.tvReceiptStatusPill);
        TextView tvKicker = popupView.findViewById(R.id.tvReceiptKicker);
        TextView tvTitle = popupView.findViewById(R.id.tvReceiptBookTitle);
        TextView tvAuthor = popupView.findViewById(R.id.tvReceiptBookAuthor);
        View cardDetails = popupView.findViewById(R.id.cardReceiptDetails);
        TextView tvHint = popupView.findViewById(R.id.tvReceiptHint);
        MaterialButton btnClose = popupView.findViewById(R.id.btnReceiptClose);
        View btnCloseIcon = popupView.findViewById(R.id.btnReceiptCloseIcon);

        tvBookCode.setText(book.getBookCodeHex());
        tvStatus.setText(statusText);
        tvStatus.setBackgroundResource(statusBgRes);
        tvStatus.setTextColor(ContextCompat.getColor(requireContext(), statusColorRes));
        tvKicker.setText(kicker);
        tvTitle.setText(book.getBookTitle());
        tvAuthor.setText("Tác giả: " + book.getAuthor());
        cardDetails.setVisibility(showDetails ? View.VISIBLE : View.GONE);
        tvHint.setText(hintText);
        btnClose.setText(buttonText);

        View.OnClickListener closeListener = v -> dialog.dismiss();
        btnClose.setOnClickListener(closeListener);
        btnCloseIcon.setOnClickListener(closeListener);
        return dialog;
    }

    private void showBookReceiptDialog(BookLoanRecord book) {
        if (!isAdded()) return;
        SimpleDateFormat fullFmt = new SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.getDefault());
        SimpleDateFormat dateFmt = new SimpleDateFormat("dd/MM/yyyy", Locale.getDefault());

        String borrowTime = book.getTimestampSeconds() > 0
                ? fullFmt.format(new Date(book.getTimestampSeconds() * 1000L))
                : "-";
        String dueDate = book.getDueTimestampSeconds() > 0
                ? dateFmt.format(new Date(book.getDueTimestampSeconds() * 1000L))
                : "14 ngày kể từ ngày mượn";

        StudentCardRecord profile = cacheManager != null ? cacheManager.getStudentProfile() : null;
        String borrowerId = (book.getStudentId() != null && !book.getStudentId().isEmpty())
                ? book.getStudentId() : getCurrentStudentId();
        String borrowerName = (book.getBorrowerName() != null && !book.getBorrowerName().isEmpty())
                ? book.getBorrowerName()
                : (profile != null && profile.getFullName() != null ? profile.getFullName() : "");
        String borrowerDisplay = borrowerName.isEmpty() ? borrowerId : (borrowerId + " • " + borrowerName);

        String verifyLine = book.isVerifiedByServer()
                ? "Đã xác minh bằng thẻ sinh viên"
                : "Đã ghi trên thẻ sinh viên";

        Dialog dialog = buildBookCardDialog(
                book,
                "Đang mượn",
                R.drawable.bg_pill_blue,
                R.color.brand_600,
                "PHIẾU MƯỢN SÁCH",
                "Để trả sách, vui lòng đặt thẻ sinh viên lên Đầu đọc tại Quầy Thư viện.",
                "Đóng",
                true
        );

        ((TextView) dialog.findViewById(R.id.tvReceiptBorrower)).setText(borrowerDisplay);
        ((TextView) dialog.findViewById(R.id.tvReceiptBorrowTime)).setText(borrowTime);
        ((TextView) dialog.findViewById(R.id.tvReceiptDueDate)).setText(dueDate);
        ((TextView) dialog.findViewById(R.id.tvReceiptVerify)).setText(verifyLine);
        dialog.show();
    }

    private void showKioskBorrowHint(BookLoanRecord book) {
        if (!isAdded()) return;
        Dialog dialog = buildBookCardDialog(
                book,
                "Có sẵn tại quầy",
                R.drawable.bg_pill_green,
                R.color.emerald_700,
                "MƯỢN SÁCH TẠI QUẦY",
                "Để mượn cuốn sách này, vui lòng đặt thẻ sinh viên lên Đầu đọc tại Quầy Thủ thư trên máy tính và chọn \"Quẹt thẻ mượn\". Phiếu mượn sẽ tự động đồng bộ lên ứng dụng.",
                "Đã hiểu",
                false
        );
        dialog.show();
    }

    private class BookLoanAdapter extends RecyclerView.Adapter<BookLoanAdapter.BookViewHolder> {

        private final int[] coverColors = {
                0xFF2563EB, 0xFF059669, 0xFFD97706, 0xFF7C3AED
        };

        @NonNull
        @Override
        public BookViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext())
                    .inflate(R.layout.item_book_loan, parent, false);
            return new BookViewHolder(v);
        }

        @Override
        public void onBindViewHolder(@NonNull BookViewHolder holder, int position) {
            BookLoanRecord item = bookList.get(position);
            String currentId = getCurrentStudentId();
            boolean isMine = item.isBorrowed() && currentId.equalsIgnoreCase(item.getStudentId());

            holder.tvCodeBadge.setText(item.getBookCodeHex());
            holder.tvTitle.setText(item.getBookTitle());
            holder.tvSubtitle.setText(item.getAuthor());
            holder.bookCover.setBackgroundTintList(
                    ColorStateList.valueOf(coverColors[Math.abs(position) % coverColors.length]));

            if (isMine) {
                holder.tvStatus.setText("Bạn đang mượn");
                holder.tvStatus.setTextColor(Color.parseColor("#2563EB"));
                holder.tvStatus.setBackgroundResource(R.drawable.bg_pill_blue);
                holder.btnAction.setEnabled(true);
                holder.btnAction.setText("Xem phiếu mượn");
                holder.btnAction.setBackgroundTintList(ColorStateList.valueOf(Color.parseColor("#EFF6FF")));
                holder.btnAction.setTextColor(Color.parseColor("#2563EB"));
                holder.btnAction.setOnClickListener(v -> showBookReceiptDialog(item));
            } else if (item.isBorrowed()) {
                holder.tvStatus.setText("SV khác mượn");
                holder.tvStatus.setTextColor(Color.parseColor("#64748B"));
                holder.tvStatus.setBackgroundResource(R.drawable.bg_pill_slate);
                holder.btnAction.setEnabled(false);
                holder.btnAction.setText("Đã cho mượn");
                holder.btnAction.setBackgroundTintList(ColorStateList.valueOf(Color.parseColor("#F1F5F9")));
                holder.btnAction.setTextColor(Color.parseColor("#94A3B8"));
                holder.btnAction.setOnClickListener(null);
            } else {
                holder.tvStatus.setText("Có sẵn tại quầy");
                holder.tvStatus.setTextColor(Color.parseColor("#059669"));
                holder.tvStatus.setBackgroundResource(R.drawable.bg_pill_green);
                holder.btnAction.setEnabled(true);
                holder.btnAction.setText("Quẹt tại quầy");
                holder.btnAction.setBackgroundTintList(ColorStateList.valueOf(Color.parseColor("#EFF6FF")));
                holder.btnAction.setTextColor(Color.parseColor("#2563EB"));
                holder.btnAction.setOnClickListener(v -> showKioskBorrowHint(item));
            }
        }

        @Override
        public int getItemCount() {
            return bookList.size();
        }

        class BookViewHolder extends RecyclerView.ViewHolder {
            final View bookCover;
            final TextView tvCodeBadge;
            final TextView tvTitle;
            final TextView tvSubtitle;
            final TextView tvStatus;
            final MaterialButton btnAction;

            BookViewHolder(@NonNull View itemView) {
                super(itemView);
                bookCover = itemView.findViewById(R.id.bookCover);
                tvCodeBadge = itemView.findViewById(R.id.tvBookCodeBadge);
                tvTitle = itemView.findViewById(R.id.tvBookTitle);
                tvSubtitle = itemView.findViewById(R.id.tvBookSubtitle);
                tvStatus = itemView.findViewById(R.id.tvBookStatusBadge);
                btnAction = itemView.findViewById(R.id.btnBookAction);
            }
        }
    }
}
