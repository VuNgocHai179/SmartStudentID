package com.example.smartstudentid.ui.student;

import com.example.smartstudentid.ui.BookCoverView;
import com.example.smartstudentid.ui.CardTapPrompt;
import com.example.smartstudentid.ui.CardSnapshot;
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
import com.example.smartstudentid.model.BookInfo;
import com.example.smartstudentid.model.BookLoanRecord;
import com.example.smartstudentid.model.LibraryQuota;
import com.example.smartstudentid.model.LibraryRequestRecord;
import com.example.smartstudentid.model.LibraryTitleRecord;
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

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
    private TextView tvActivityLogReadAt;
    private ProgressBar pbBorrowQuota;
    private LinearLayout llMyBorrowedBooks;
    private LinearLayout llActivityLogList;
    private MaterialCardView cardLibraryOffline;
    private RecyclerView rvLibraryBooks;

    private EncryptedCacheManager cacheManager;
    private final List<BookLoanRecord> bookList = new ArrayList<>();
    private final List<BookLoanRecord> myBorrowedList = new ArrayList<>();
    private BookLoanAdapter bookAdapter;
    /** Catalog titles shown in the grid; the copies (bookList) give the student's own loans. */
    private final List<LibraryTitleRecord> titleList = new ArrayList<>();
    /** Title codes picked for the next borrow request, in the order picked. */
    private final Set<Integer> selectedTitleCodes = new LinkedHashSet<>();
    /** Copy book codes picked for the next return request, in the order picked. */
    private final Set<Integer> selectedReturnBookCodes = new LinkedHashSet<>();
    @Nullable private LibraryRequestRecord latestBorrowRequest;
    @Nullable private LibraryRequestRecord latestReturnRequest;
    private long dismissedBorrowRequestId = 0L;
    private long dismissedReturnRequestId = 0L;
    private boolean isRequestInFlight = false;
    private MaterialCardView cardLibraryRequest;
    private TextView tvRequestTitle;
    private TextView tvRequestDetail;
    private MaterialButton btnRequestAction;
    private MaterialCardView cardReturnRequest;
    private TextView tvReturnRequestTitle;
    private TextView tvReturnRequestDetail;
    private MaterialButton btnReturnRequestAction;

    private final Handler pollHandler = new Handler(Looper.getMainLooper());
    private int lastChipBorrowedCount = -1;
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
        cardLibraryRequest = view.findViewById(R.id.cardLibraryRequest);
        tvRequestTitle = view.findViewById(R.id.tvRequestTitle);
        tvRequestDetail = view.findViewById(R.id.tvRequestDetail);
        btnRequestAction = view.findViewById(R.id.btnRequestAction);
        cardReturnRequest = view.findViewById(R.id.cardReturnRequest);
        tvReturnRequestTitle = view.findViewById(R.id.tvReturnRequestTitle);
        tvReturnRequestDetail = view.findViewById(R.id.tvReturnRequestDetail);
        btnReturnRequestAction = view.findViewById(R.id.btnReturnRequestAction);

        MaterialButton btnRetryLibrarySync = view.findViewById(R.id.btnRetryLibrarySync);
        MaterialButton btnReadOnCardLogs = view.findViewById(R.id.btnReadOnCardLogs);

        rvLibraryBooks.setLayoutManager(new GridLayoutManager(requireContext(), 2));
        rvLibraryBooks.setHasFixedSize(false);
        rvLibraryBooks.setVerticalScrollBarEnabled(false);
        bookAdapter = new BookLoanAdapter();
        rvLibraryBooks.setAdapter(bookAdapter);

        btnRetryLibrarySync.setOnClickListener(v -> syncLibraryState(true));
        tvActivityLogReadAt = view.findViewById(R.id.tvActivityLogReadAt);
        btnReadOnCardLogs.setOnClickListener(v -> CardTapPrompt.require(requireContext(),
                "Đọc nhật ký thư viện trên thẻ", this::readLibraryFromCard));

        showCachedChipState();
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
                () -> {
                    ApduClient client = ApduClient.getInstance();
                    return new LibrarySnapshot(client.fetchBooksFromServerDb(), client.fetchLibraryCatalog(),
                            client.fetchMyLibraryRequests());
                },
                (snapshot, mainBlockedMs, totalMs) -> {
                    isSyncInFlight = false;
                    if (!isAdded()) return;

                    List<BookLoanRecord> remoteBooks = snapshot.books;
                    if (remoteBooks == null || snapshot.titles == null) {
                        cardLibraryOffline.setVisibility(View.VISIBLE);
                        tvLibrarySyncPill.setText("Ngoại tuyến");
                        tvLibrarySyncPill.setBackgroundResource(R.drawable.bg_pill_amber);
                        tvLibrarySyncPill.setTextColor(ContextCompat.getColor(requireContext(), R.color.amber_600));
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
                    for (BookLoanRecord b : bookList) {
                        if (b.isBorrowed() && currentId.equalsIgnoreCase(b.getStudentId())) {
                            myBorrowedList.add(b);
                        }
                    }

                    titleList.clear();
                    titleList.addAll(snapshot.titles);
                    latestBorrowRequest = LibraryRequestRecord.latestOfKind(snapshot.requests, false);
                    latestReturnRequest = LibraryRequestRecord.latestOfKind(snapshot.requests, true);
                    dropUnavailableSelections();

                    bookAdapter.notifyDataSetChanged();
                    renderMyBorrowedBooks();
                    updateQuotaHeader(myBorrowedList.size());
                    renderRequestCard();
                    renderReturnRequestCard();
                    // The chip log is re-read only when the card is tapped again (Làm mới)
                    showCachedChipState();
                }
        );
    }

    private void updateQuotaHeader(int dbBorrowedCount) {
        int displayCount = Math.max(0, Math.min(5, dbBorrowedCount));
        tvBorrowedQuota.setText(displayCount + " / 5 cuốn");
        pbBorrowQuota.setProgress(displayCount);
        tvBookCount.setText(titleList.size() + " đầu sách");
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
            boolean inPendingReturn = isInPendingReturn(book.getBookCode());
            boolean pickedToReturn = selectedReturnBookCodes.contains(book.getBookCode());

            MaterialCardView card = new MaterialCardView(requireContext());
            LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            cardLp.bottomMargin = (int) (10 * density);
            card.setLayoutParams(cardLp);
            card.setCardBackgroundColor(Color.WHITE);
            card.setRadius(18 * density);
            card.setCardElevation(0f);
            card.setStrokeWidth((int) ((pickedToReturn || inPendingReturn ? 2 : 1) * density));
            card.setStrokeColor(ContextCompat.getColor(requireContext(),
                    (pickedToReturn || inPendingReturn) ? R.color.amber_600 : R.color.slate_200));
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

            LinearLayout bottomRow = new LinearLayout(requireContext());
            bottomRow.setOrientation(LinearLayout.HORIZONTAL);
            bottomRow.setGravity(Gravity.CENTER_VERTICAL);
            bottomRow.setPadding(0, (int) (8 * density), 0, 0);

            TextView tvHint = new TextView(requireContext());
            tvHint.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            tvHint.setText("Xem phiếu mượn →");
            tvHint.setTextColor(ContextCompat.getColor(requireContext(), R.color.brand_600));
            tvHint.setTextSize(11.5f);
            tvHint.setTypeface(null, Typeface.BOLD);

            TextView tvReturnAction = new TextView(requireContext());
            int actionPh = (int) (10 * density);
            int actionPv = (int) (5 * density);
            tvReturnAction.setPadding(actionPh, actionPv, actionPh, actionPv);
            tvReturnAction.setTextSize(11f);
            tvReturnAction.setTypeface(null, Typeface.BOLD);
            if (inPendingReturn) {
                tvReturnAction.setText("Đang chờ trả");
                tvReturnAction.setBackgroundResource(R.drawable.bg_pill_amber);
                tvReturnAction.setTextColor(ContextCompat.getColor(requireContext(), R.color.amber_600));
            } else if (hasPendingReturnRequest()) {
                tvReturnAction.setText("Đang có YC trả");
                tvReturnAction.setBackgroundResource(R.drawable.bg_pill_slate);
                tvReturnAction.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_400));
            } else if (pickedToReturn) {
                tvReturnAction.setText("✓ Bỏ chọn trả");
                tvReturnAction.setBackgroundResource(R.drawable.bg_pill_amber);
                tvReturnAction.setTextColor(ContextCompat.getColor(requireContext(), R.color.amber_600));
                tvReturnAction.setClickable(true);
                tvReturnAction.setFocusable(true);
                tvReturnAction.setOnClickListener(v -> toggleReturnSelection(book));
            } else {
                tvReturnAction.setText("Chọn trả");
                tvReturnAction.setBackgroundResource(R.drawable.bg_pill_slate);
                tvReturnAction.setTextColor(ContextCompat.getColor(requireContext(), R.color.slate_700));
                tvReturnAction.setClickable(true);
                tvReturnAction.setFocusable(true);
                tvReturnAction.setOnClickListener(v -> toggleReturnSelection(book));
            }

            bottomRow.addView(tvHint);
            bottomRow.addView(tvReturnAction);

            row.addView(topRow);
            row.addView(tvMeta);
            row.addView(bottomRow);

            BookCoverView cover = new BookCoverView(requireContext());
            LinearLayout.LayoutParams coverLp = new LinearLayout.LayoutParams(
                    (int) (56 * density), ViewGroup.LayoutParams.WRAP_CONTENT);
            coverLp.setMarginStart(pad);
            cover.setLayoutParams(coverLp);
            cover.setElevation(3 * density);
            cover.setBook(book.getBookTitle(), book.getAuthor());

            LinearLayout withCover = new LinearLayout(requireContext());
            withCover.setGravity(Gravity.CENTER_VERTICAL);
            withCover.addView(cover);
            withCover.addView(row, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            card.addView(withCover);
            llMyBorrowedBooks.addView(card);
        }
    }

    /** The chip's library count and activity log as read at the last tap, and when that was. */
    private void showCachedChipState() {
        if (!isAdded()) return;
        int chipCount = CardSnapshot.libraryBorrowedCount(requireContext());
        if (chipCount >= 0) {
            lastChipBorrowedCount = chipCount;
            if (myBorrowedList.isEmpty() && bookList.isEmpty()) updateQuotaHeader(chipCount);
        }
        renderActivityLogs(CardSnapshot.libraryLog(requireContext()));
        if (tvActivityLogReadAt != null) tvActivityLogReadAt.setText(CardSnapshot.libraryReadAt(requireContext()));
    }

    /** With the card on the phone: reads the library status (INS 0x30) and activity log (INS 0x33). */
    private void readLibraryFromCard() {
        if (!isAdded()) return;
        String sessionPin = new PinSessionManager(requireContext()).getTransientVerifiedPin();
        android.content.Context appContext = requireContext().getApplicationContext();
        ApduThreadPool.getInstance().execute(() -> {
            ApduClient client = ApduClient.getInstance();
            client.selectCampusAppletWithPin(sessionPin);
            CardResponse status = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_ACADEMIC_LIBRARY_STATUS, (byte) 0x00, (byte) 0x00, null);
            CardResponse log = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_GET_ACTIVITY_LOG, (byte) 0x00, (byte) 0x00, null);
            if (!log.isSuccess()) {
                return log.failureMessage("Không đọc được nhật ký trên thẻ.");
            }
            CardSnapshot.saveLibrary(appContext, CardSnapshot.borrowedCountOf(status), log.getData());
            return null;
        }, (error, mainBlockedMs, totalMs) -> {
            CardTapPrompt.release();
            if (!isAdded()) return;
            if (error != null) {
                android.widget.Toast.makeText(requireContext(), error, android.widget.Toast.LENGTH_LONG).show();
                return;
            }
            showCachedChipState();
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

        SimpleDateFormat sdf = new SimpleDateFormat("HH:mm dd/MM", Locale.getDefault());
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

    private Dialog buildBookCardDialog(String title, String author, String codeText, String statusText, int statusBgRes,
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

        tvBookCode.setText(codeText);
        tvStatus.setText(statusText);
        tvStatus.setBackgroundResource(statusBgRes);
        tvStatus.setTextColor(ContextCompat.getColor(requireContext(), statusColorRes));
        tvKicker.setText(kicker);
        tvTitle.setText(title);
        tvAuthor.setText("Tác giả: " + author);
        ((BookCoverView) popupView.findViewById(R.id.receiptCover)).setBook(title, author);
        BookInfo info = BookInfo.of(title);
        popupView.findViewById(R.id.bookAbout).setVisibility(info.getSummary().isEmpty() ? View.GONE : View.VISIBLE);
        ((TextView) popupView.findViewById(R.id.tvBookTopic)).setText(info.getTopic());
        ((TextView) popupView.findViewById(R.id.tvBookSummary)).setText(info.getSummary());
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
                book.getBookTitle(),
                book.getAuthor(),
                book.getBookCodeHex(),
                "Đang mượn",
                R.drawable.bg_pill_blue,
                R.color.brand_600,
                "PHIẾU MƯỢN SÁCH",
                "Chọn trả sách trên ứng dụng rồi gửi yêu cầu, hoặc đến quầy thư viện đặt thẻ lên đầu đọc để trả sách, không cần nhập mã PIN.",
                "Đóng",
                true
        );

        ((TextView) dialog.findViewById(R.id.tvReceiptBorrower)).setText(borrowerDisplay);
        ((TextView) dialog.findViewById(R.id.tvReceiptBorrowTime)).setText(borrowTime);
        ((TextView) dialog.findViewById(R.id.tvReceiptDueDate)).setText(dueDate);
        ((TextView) dialog.findViewById(R.id.tvReceiptVerify)).setText(verifyLine);
        dialog.show();
    }

    /** A catalog title seen up close, before the student decides to borrow it. */
    private void showBookInfoDialog(LibraryTitleRecord title) {
        if (!isAdded()) return;
        boolean available = title.getAvailable() > 0;
        buildBookCardDialog(
                title.getBookTitle(),
                title.getAuthor(),
                LibraryQuota.availabilityLabel(title.getAvailable(), title.getTotal()),
                title.isHeldForMe() ? "Đang giữ cho bạn" : available ? "Có sẵn" : "Hết sách",
                title.isHeldForMe() ? R.drawable.bg_pill_amber
                        : available ? R.drawable.bg_pill_green : R.drawable.bg_pill_slate,
                title.isHeldForMe() ? R.color.amber_600 : available ? R.color.emerald_600 : R.color.slate_500,
                "GIỚI THIỆU SÁCH",
                "Bấm \"Chọn mượn\" trong danh mục rồi gửi yêu cầu. Sau đó đến quầy thư viện và đặt thẻ lên đầu đọc để nhận sách.",
                "Đóng",
                false
        ).show();
    }

    /** What the three background reads returned; any of them is null when the bridge did not answer. */
    private static final class LibrarySnapshot {
        @Nullable final List<BookLoanRecord> books;
        @Nullable final List<LibraryTitleRecord> titles;
        @Nullable final List<LibraryRequestRecord> requests;

        LibrarySnapshot(@Nullable List<BookLoanRecord> books, @Nullable List<LibraryTitleRecord> titles,
                        @Nullable List<LibraryRequestRecord> requests) {
            this.books = books;
            this.titles = titles;
            this.requests = requests;
        }
    }

    private boolean hasPendingBorrowRequest() {
        return latestBorrowRequest != null && latestBorrowRequest.isPending();
    }

    private boolean hasPendingReturnRequest() {
        return latestReturnRequest != null && latestReturnRequest.isPending();
    }

    private boolean isInPendingReturn(int bookCode) {
        return hasPendingReturnRequest() && latestReturnRequest.containsBookCode(bookCode);
    }

    private int heldForMeCount() {
        int held = 0;
        for (LibraryTitleRecord t : titleList) if (t.isHeldForMe()) held++;
        return held;
    }

    /** Picked titles/copies that went out of stock, or are no longer eligible, are unpicked. */
    private void dropUnavailableSelections() {
        Set<Integer> keep = new LinkedHashSet<>();
        for (LibraryTitleRecord t : titleList) {
            if (selectedTitleCodes.contains(t.getTitleCode()) && t.getAvailable() > 0
                    && !t.isBorrowedByMe() && !t.isHeldForMe()) {
                keep.add(t.getTitleCode());
            }
        }
        if (hasPendingBorrowRequest()) keep.clear();
        selectedTitleCodes.retainAll(keep);

        Set<Integer> keepReturn = new LinkedHashSet<>();
        for (BookLoanRecord b : myBorrowedList) {
            if (selectedReturnBookCodes.contains(b.getBookCode())) {
                keepReturn.add(b.getBookCode());
            }
        }
        if (hasPendingReturnRequest()) keepReturn.clear();
        selectedReturnBookCodes.retainAll(keepReturn);
    }

    private void toggleSelection(LibraryTitleRecord title) {
        if (selectedTitleCodes.remove(title.getTitleCode())) {
            bookAdapter.notifyDataSetChanged();
            renderRequestCard();
            return;
        }
        if (!LibraryQuota.canPickMore(myBorrowedList.size(), heldForMeCount(), selectedTitleCodes.size())) {
            android.widget.Toast.makeText(requireContext(), "Mỗi thẻ mượn tối đa " + LibraryQuota.MAX_BOOKS
                    + " cuốn, kể cả sách bạn đang mượn.", android.widget.Toast.LENGTH_LONG).show();
            return;
        }
        selectedTitleCodes.add(title.getTitleCode());
        bookAdapter.notifyDataSetChanged();
        renderRequestCard();
    }

    private void toggleReturnSelection(BookLoanRecord book) {
        if (hasPendingReturnRequest()) return;
        if (!selectedReturnBookCodes.remove(book.getBookCode())) {
            selectedReturnBookCodes.add(book.getBookCode());
        }
        renderMyBorrowedBooks();
        renderReturnRequestCard();
    }

    @Nullable
    private LibraryTitleRecord titleByCode(int code) {
        for (LibraryTitleRecord t : titleList) if (t.getTitleCode() == code) return t;
        return null;
    }

    /** The borrow request waiting at the counter, the books picked for a new one, or the last refusal. */
    private void renderRequestCard() {
        if (!isAdded() || cardLibraryRequest == null) return;
        SimpleDateFormat timeFmt = new SimpleDateFormat("HH:mm dd/MM", Locale.getDefault());
        LibraryRequestRecord req = latestBorrowRequest;
        if (req != null && req.isPending()) {
            StringBuilder books = new StringBuilder();
            for (LibraryRequestRecord.Item item : req.getItems()) books.append("• ").append(item.getBookTitle()).append('\n');
            tvRequestTitle.setText("Yêu cầu #" + req.getRequestId() + " đang chờ quầy duyệt");
            tvRequestDetail.setText(books + "Sách được giữ cho bạn tới " + timeFmt.format(new Date(req.getExpiresAt() * 1000L))
                    + ". Đến quầy thư viện và đặt thẻ lên đầu đọc để nhận sách, không cần nhập mã PIN.");
            btnRequestAction.setText("Huỷ yêu cầu");
            btnRequestAction.setEnabled(!isRequestInFlight);
            btnRequestAction.setOnClickListener(v -> cancelRequest(req.getRequestId(), false));
            cardLibraryRequest.setVisibility(View.VISIBLE);
            return;
        }
        if (!selectedTitleCodes.isEmpty()) {
            StringBuilder books = new StringBuilder();
            for (Integer code : selectedTitleCodes) {
                LibraryTitleRecord t = titleByCode(code);
                if (t != null) books.append("• ").append(t.getBookTitle()).append('\n');
            }
            int left = LibraryQuota.remaining(myBorrowedList.size(), heldForMeCount(), selectedTitleCodes.size());
            tvRequestTitle.setText("Đã chọn " + selectedTitleCodes.size() + " cuốn");
            tvRequestDetail.setText(books + "Còn chọn được " + left + " cuốn. Sau khi gửi, sách được giữ tới cuối ngày.");
            btnRequestAction.setText("Gửi yêu cầu mượn");
            btnRequestAction.setEnabled(!isRequestInFlight);
            btnRequestAction.setOnClickListener(v -> sendRequest());
            cardLibraryRequest.setVisibility(View.VISIBLE);
            return;
        }
        boolean refused = req != null && req.getRequestId() != dismissedBorrowRequestId
                && (LibraryRequestRecord.REJECTED.equals(req.getStatus()) || LibraryRequestRecord.EXPIRED.equals(req.getStatus()));
        if (refused) {
            boolean rejected = LibraryRequestRecord.REJECTED.equals(req.getStatus());
            tvRequestTitle.setText("Yêu cầu #" + req.getRequestId() + (rejected ? " bị từ chối" : " đã hết hạn giữ sách"));
            tvRequestDetail.setText(rejected
                    ? ("Lý do: " + (req.getNote().isEmpty() ? "không ghi" : req.getNote()))
                    : "Bạn chưa đến quầy nhận sách kịp. Hãy chọn sách và gửi lại yêu cầu.");
            btnRequestAction.setText("Đã hiểu");
            btnRequestAction.setEnabled(true);
            btnRequestAction.setOnClickListener(v -> {
                dismissedBorrowRequestId = req.getRequestId();
                renderRequestCard();
            });
            cardLibraryRequest.setVisibility(View.VISIBLE);
            return;
        }
        cardLibraryRequest.setVisibility(View.GONE);
    }

    /** The return request waiting at the counter, the borrowed books picked to return, or the last refusal. */
    private void renderReturnRequestCard() {
        if (!isAdded() || cardReturnRequest == null) return;
        SimpleDateFormat timeFmt = new SimpleDateFormat("HH:mm dd/MM", Locale.getDefault());
        LibraryRequestRecord req = latestReturnRequest;
        if (req != null && req.isPending()) {
            StringBuilder books = new StringBuilder();
            for (LibraryRequestRecord.Item item : req.getItems()) {
                books.append("• ").append(item.getBookTitle())
                        .append(String.format(Locale.US, " (0x%04X)", item.getBookCode())).append('\n');
            }
            tvReturnRequestTitle.setText("Yêu cầu trả #" + req.getRequestId() + " đang chờ quầy nhận");
            tvReturnRequestDetail.setText(books + "Hiệu lực tới " + timeFmt.format(new Date(req.getExpiresAt() * 1000L))
                    + ". Đến quầy thư viện và đặt thẻ lên đầu đọc để trả sách, không cần nhập mã PIN.");
            btnReturnRequestAction.setText("Huỷ yêu cầu trả");
            btnReturnRequestAction.setEnabled(!isRequestInFlight);
            btnReturnRequestAction.setOnClickListener(v -> cancelRequest(req.getRequestId(), true));
            cardReturnRequest.setVisibility(View.VISIBLE);
            return;
        }
        if (!selectedReturnBookCodes.isEmpty()) {
            StringBuilder books = new StringBuilder();
            for (Integer code : selectedReturnBookCodes) {
                BookLoanRecord b = findBookByCode(code);
                if (b != null) {
                    books.append("• ").append(b.getBookTitle())
                            .append(" (").append(b.getBookCodeHex()).append(")\n");
                }
            }
            tvReturnRequestTitle.setText("Đã chọn trả " + selectedReturnBookCodes.size() + " cuốn");
            tvReturnRequestDetail.setText(books
                    + "Sau khi gửi, mang sách đến quầy thư viện và đặt thẻ lên đầu đọc để trả sách, không cần nhập mã PIN.");
            btnReturnRequestAction.setText("Gửi yêu cầu trả");
            btnReturnRequestAction.setEnabled(!isRequestInFlight);
            btnReturnRequestAction.setOnClickListener(v -> sendReturnRequest());
            cardReturnRequest.setVisibility(View.VISIBLE);
            return;
        }
        boolean refused = req != null && req.getRequestId() != dismissedReturnRequestId
                && (LibraryRequestRecord.REJECTED.equals(req.getStatus()) || LibraryRequestRecord.EXPIRED.equals(req.getStatus()));
        if (refused) {
            boolean rejected = LibraryRequestRecord.REJECTED.equals(req.getStatus());
            tvReturnRequestTitle.setText("Yêu cầu trả #" + req.getRequestId() + (rejected ? " bị từ chối" : " đã hết hạn"));
            tvReturnRequestDetail.setText(rejected
                    ? ("Lý do: " + (req.getNote().isEmpty() ? "không ghi" : req.getNote()))
                    : "Bạn chưa đến quầy trả sách kịp. Hãy chọn lại sách đang mượn và gửi yêu cầu trả mới.");
            btnReturnRequestAction.setText("Đã hiểu");
            btnReturnRequestAction.setEnabled(true);
            btnReturnRequestAction.setOnClickListener(v -> {
                dismissedReturnRequestId = req.getRequestId();
                renderReturnRequestCard();
            });
            cardReturnRequest.setVisibility(View.VISIBLE);
            return;
        }
        cardReturnRequest.setVisibility(View.GONE);
    }

    private void sendRequest() {
        if (isRequestInFlight || selectedTitleCodes.isEmpty()) return;
        isRequestInFlight = true;
        renderRequestCard();
        renderReturnRequestCard();
        List<Integer> codes = new ArrayList<>(selectedTitleCodes);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().createLibraryRequest(codes),
                (result, mainBlockedMs, totalMs) -> {
                    isRequestInFlight = false;
                    if (!isAdded()) return;
                    if (result != null && result.isOk()) {
                        selectedTitleCodes.clear();
                        android.widget.Toast.makeText(requireContext(),
                                "Đã gửi yêu cầu. Đến quầy, đặt thẻ lên đầu đọc để nhận sách.", android.widget.Toast.LENGTH_LONG).show();
                    } else {
                        android.widget.Toast.makeText(requireContext(), result != null
                                ? result.extractMessage("Không gửi được yêu cầu mượn.") : "Không gửi được yêu cầu mượn.",
                                android.widget.Toast.LENGTH_LONG).show();
                    }
                    renderRequestCard();
                    renderReturnRequestCard();
                    syncLibraryState(false);
                });
    }

    private void sendReturnRequest() {
        if (isRequestInFlight || selectedReturnBookCodes.isEmpty()) return;
        isRequestInFlight = true;
        renderRequestCard();
        renderReturnRequestCard();
        List<Integer> codes = new ArrayList<>(selectedReturnBookCodes);
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().createLibraryReturnRequest(codes),
                (result, mainBlockedMs, totalMs) -> {
                    isRequestInFlight = false;
                    if (!isAdded()) return;
                    if (result != null && result.isOk()) {
                        selectedReturnBookCodes.clear();
                        android.widget.Toast.makeText(requireContext(),
                                "Đã gửi yêu cầu trả. Đến quầy, đặt thẻ lên đầu đọc để trả sách.",
                                android.widget.Toast.LENGTH_LONG).show();
                    } else {
                        android.widget.Toast.makeText(requireContext(), result != null
                                ? result.extractMessage("Không gửi được yêu cầu trả sách.") : "Không gửi được yêu cầu trả sách.",
                                android.widget.Toast.LENGTH_LONG).show();
                    }
                    renderMyBorrowedBooks();
                    renderRequestCard();
                    renderReturnRequestCard();
                    syncLibraryState(false);
                });
    }

    private void cancelRequest(long requestId, boolean isReturn) {
        if (isRequestInFlight) return;
        isRequestInFlight = true;
        renderRequestCard();
        renderReturnRequestCard();
        ApduThreadPool.getInstance().execute(
                () -> ApduClient.getInstance().cancelLibraryRequest(requestId),
                (result, mainBlockedMs, totalMs) -> {
                    isRequestInFlight = false;
                    if (!isAdded()) return;
                    if (result == null || !result.isOk()) {
                        android.widget.Toast.makeText(requireContext(), result != null
                                ? result.extractMessage("Không huỷ được yêu cầu.") : "Không huỷ được yêu cầu.",
                                android.widget.Toast.LENGTH_LONG).show();
                    } else if (isReturn) {
                        dismissedReturnRequestId = requestId;
                    } else {
                        dismissedBorrowRequestId = requestId;
                    }
                    renderMyBorrowedBooks();
                    renderRequestCard();
                    renderReturnRequestCard();
                    syncLibraryState(false);
                });
    }

    @Nullable
    private BookLoanRecord myCopyOf(LibraryTitleRecord title) {
        for (BookLoanRecord b : myBorrowedList) if (title.isSameTitle(b)) return b;
        return null;
    }

    private class BookLoanAdapter extends RecyclerView.Adapter<BookLoanAdapter.BookViewHolder> {

        @NonNull
        @Override
        public BookViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext())
                    .inflate(R.layout.item_book_loan, parent, false);
            return new BookViewHolder(v);
        }

        @Override
        public void onBindViewHolder(@NonNull BookViewHolder holder, int position) {
            LibraryTitleRecord item = titleList.get(position);
            boolean selected = selectedTitleCodes.contains(item.getTitleCode());
            BookLoanRecord myCopy = item.isBorrowedByMe() ? myCopyOf(item) : null;

            holder.tvCodeBadge.setText(LibraryQuota.availabilityLabel(item.getAvailable(), item.getTotal()));
            holder.tvTitle.setText(item.getBookTitle());
            holder.tvSubtitle.setText(item.getAuthor());
            holder.bookCover.setBook(item.getBookTitle(), item.getAuthor());
            holder.itemView.setOnClickListener(
                    v -> { if (myCopy != null) showBookReceiptDialog(myCopy); else showBookInfoDialog(item); });

            if (item.isBorrowedByMe()) {
                if (myCopy != null && isInPendingReturn(myCopy.getBookCode())) {
                    setStatus(holder, "Đang chờ trả", "#D97706", R.drawable.bg_pill_amber);
                } else {
                    setStatus(holder, "Bạn đang mượn", "#2563EB", R.drawable.bg_pill_blue);
                }
                setAction(holder, "Xem phiếu mượn", true, "#EFF6FF", "#2563EB",
                        myCopy != null ? v -> showBookReceiptDialog(myCopy) : null);
            } else if (item.isHeldForMe()) {
                setStatus(holder, "Đang giữ cho bạn", "#D97706", R.drawable.bg_pill_amber);
                setAction(holder, "Chờ quầy duyệt", false, "#F1F5F9", "#94A3B8", null);
            } else if (selected) {
                setStatus(holder, "Đã chọn", "#2563EB", R.drawable.bg_pill_blue);
                setAction(holder, "Bỏ chọn", true, "#2563EB", "#FFFFFF", v -> toggleSelection(item));
            } else if (item.getAvailable() <= 0) {
                setStatus(holder, "Hết sách", "#64748B", R.drawable.bg_pill_slate);
                setAction(holder, "Hết sách", false, "#F1F5F9", "#94A3B8", null);
            } else if (hasPendingBorrowRequest()) {
                setStatus(holder, "Có sẵn", "#059669", R.drawable.bg_pill_green);
                setAction(holder, "Đang có yêu cầu", false, "#F1F5F9", "#94A3B8", null);
            } else {
                setStatus(holder, "Có sẵn", "#059669", R.drawable.bg_pill_green);
                setAction(holder, "Chọn mượn", true, "#EFF6FF", "#2563EB", v -> toggleSelection(item));
            }
        }

        private void setStatus(BookViewHolder holder, String text, String color, int background) {
            holder.tvStatus.setText(text);
            holder.tvStatus.setTextColor(Color.parseColor(color));
            holder.tvStatus.setBackgroundResource(background);
        }

        private void setAction(BookViewHolder holder, String text, boolean enabled, String background, String color,
                               @Nullable View.OnClickListener onClick) {
            holder.btnAction.setText(text);
            holder.btnAction.setEnabled(enabled);
            holder.btnAction.setBackgroundTintList(ColorStateList.valueOf(Color.parseColor(background)));
            holder.btnAction.setTextColor(Color.parseColor(color));
            holder.btnAction.setOnClickListener(onClick);
        }

        @Override
        public int getItemCount() {
            return titleList.size();
        }

        class BookViewHolder extends RecyclerView.ViewHolder {
            final BookCoverView bookCover;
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
