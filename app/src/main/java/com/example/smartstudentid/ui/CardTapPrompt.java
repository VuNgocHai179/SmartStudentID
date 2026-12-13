package com.example.smartstudentid.ui;

import android.app.Activity;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.Toast;

import com.example.smartstudentid.R;
import com.example.smartstudentid.apdu.ApduClient;
import com.example.smartstudentid.optimization.ApduThreadPool;

/**
 * Asks the student to hold their card to the back of the phone before a card action, like a real NFC tap.
 * The bridge lights up the phone side of the virtual card wallet while the app waits; the action goes on as
 * soon as a card is tapped there, or at once with a PC/SC card on the reader.
 */
public final class CardTapPrompt {

    private static final long POLL_MS = 700L;
    private static final long REFRESH_MS = 60_000L;
    private static final long TIMEOUT_MS = 90_000L;

    private CardTapPrompt() {
    }

    /** Waits for a card tapped on the phone, then runs onReady on the main thread. Huỷ or a timeout drops it. */
    public static void require(Context context, String purpose, Runnable onReady) {
        ApduClient client = ApduClient.getInstance();
        ApduThreadPool.getInstance().executeAsyncOnPool(() -> {
            long since = client.startPhoneCardWait(purpose);
            boolean ready = since < 0 || client.phoneCardTappedSince(since);
            // A PC/SC card is already there: nothing to wait for on the wallet page
            if (ready && since >= 0) client.finishPhoneCardWait(false);
            return new long[]{since, ready ? 1L : 0L};
        }, (result, mainBlockedMs, totalMs) -> {
            if (isGone(context)) return;
            // Without a bridge the action itself tells what is wrong
            if (result == null || result[1] == 1L) {
                onReady.run();
                return;
            }
            new Waiting(context, purpose, result[0], onReady).show();
        });
    }

    /** The card action is over: the virtual card comes off the phone, as the student would take it away. */
    public static void release() {
        ApduThreadPool.getInstance().executeAsyncOnPool(() -> {
            ApduClient.getInstance().finishPhoneCardWait(true);
            return null;
        }, null);
    }

    private static boolean isGone(Context context) {
        return context instanceof Activity && (((Activity) context).isFinishing() || ((Activity) context).isDestroyed());
    }

    private static final class Waiting {
        private final Context context;
        private final String purpose;
        private final long since;
        private final Runnable onReady;
        private final Handler main = new Handler(Looper.getMainLooper());
        private final long startedAt = SystemClock.elapsedRealtime();
        private long refreshedAt = startedAt;
        private boolean finished;
        private SmartDialog dialog;

        Waiting(Context context, String purpose, long since, Runnable onReady) {
            this.context = context;
            this.purpose = purpose;
            this.since = since;
            this.onReady = onReady;
        }

        void show() {
            float density = context.getResources().getDisplayMetrics().density;
            ProgressBar spinner = new ProgressBar(context);
            spinner.setIndeterminate(true);
            int size = Math.round(40f * density);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(size, size);
            lp.gravity = android.view.Gravity.CENTER_HORIZONTAL;
            lp.topMargin = Math.round(6f * density);
            spinner.setLayoutParams(lp);
            LinearLayout box = new LinearLayout(context);
            box.setOrientation(LinearLayout.VERTICAL);
            box.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
            box.addView(spinner);

            dialog = SmartDialog.create(context)
                    .icon(R.drawable.ic_nav_card, SmartDialog.Tone.BLUE)
                    .title("Áp thẻ vào mặt sau điện thoại")
                    .subtitle(purpose)
                    .message("Giữ thẻ sinh viên áp vào mặt sau điện thoại cho tới khi xong. "
                            + "Với Ví thẻ ảo trên PC: kéo thẻ thả vào ô Điện thoại.")
                    .content(box)
                    .secondary("Huỷ", d -> true)
                    .cancelable(false);
            dialog.dialog().setOnDismissListener(d -> stop(false));
            dialog.show();
            main.postDelayed(this::poll, POLL_MS);
        }

        private void poll() {
            if (finished) return;
            long now = SystemClock.elapsedRealtime();
            if (now - startedAt > TIMEOUT_MS) {
                finished = true;
                dialog.dismiss();
                cancelWait();
                if (!isGone(context)) Toast.makeText(context, "Hết thời gian chờ thẻ. Hãy thử lại.", Toast.LENGTH_SHORT).show();
                return;
            }
            boolean refresh = now - refreshedAt > REFRESH_MS;
            if (refresh) refreshedAt = now;
            ApduClient client = ApduClient.getInstance();
            ApduThreadPool.getInstance().executeAsyncOnPool(() -> {
                if (refresh) client.refreshPhoneCardWait(purpose);
                return client.phoneCardTappedSince(since);
            }, (tapped, mainBlockedMs, totalMs) -> {
                if (finished) return;
                if (Boolean.TRUE.equals(tapped)) {
                    finished = true;
                    dialog.dismiss();
                    if (!isGone(context)) onReady.run();
                    return;
                }
                main.postDelayed(this::poll, POLL_MS);
            });
        }

        /** Huỷ, Back or the screen going away: the wallet stops showing the wait. */
        private void stop(boolean ignored) {
            if (finished) return;
            finished = true;
            main.removeCallbacksAndMessages(null);
            cancelWait();
        }

        private static void cancelWait() {
            ApduThreadPool.getInstance().executeAsyncOnPool(() -> {
                ApduClient.getInstance().finishPhoneCardWait(false);
                return null;
            }, null);
        }
    }
}
