package com.example.smartstudentid.ui;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import com.example.smartstudentid.apdu.ApduClient;
import com.example.smartstudentid.apdu.ApduCommands;
import com.example.smartstudentid.apdu.CardResponse;
import com.example.smartstudentid.model.OnCardActivityLog;
import com.example.smartstudentid.model.StudentCardRecord;
import com.example.smartstudentid.security.EncryptedCacheManager;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * What the app last read from the student's card while it was tapped: the wallet balance and the library
 * part of the chip. A card is only on the phone for a moment, so the screens show this copy and say when
 * it was read; reading again needs another tap.
 */
public final class CardSnapshot {

    private static final String KEY_OWNER = "card_snap_owner";
    private static final String KEY_WALLET_AT = "card_snap_wallet_at";
    private static final String KEY_LIBRARY_AT = "card_snap_library_at";
    private static final String KEY_LIBRARY_COUNT = "card_snap_library_count";
    private static final String KEY_LIBRARY_LOG = "card_snap_library_log";

    private CardSnapshot() {
    }

    /** Reads the balance and the library part of the tapped card into the cache. Runs off the main thread. */
    public static void readTappedCard(Context context, String campusPin) {
        ApduClient client = ApduClient.getInstance();
        client.ensureCampusAppletSelected(campusPin);
        CardResponse status = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_GET_ACADEMIC_LIBRARY_STATUS, (byte) 0x00, (byte) 0x00, null);
        CardResponse log = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_GET_ACTIVITY_LOG, (byte) 0x00, (byte) 0x00, null);
        if (log.isSuccess()) {
            saveLibrary(context, borrowedCountOf(status), log.getData());
        }
        CardResponse opened = client.openWalletWithKnownPin(campusPin);
        if (opened != null && opened.isSuccess()) {
            CardResponse balance = client.sendApdu(ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_WALLET_GET_BALANCE, (byte) 0x00, (byte) 0x00, null);
            if (balance.isSuccess() && balance.getData().length >= 4) {
                saveBalance(context, decodeBalance(balance.getData()));
            }
        }
    }

    /** Keeps a balance just read from the card. */
    public static void saveBalance(Context context, int balance) {
        EncryptedCacheManager cache = EncryptedCacheManager.getInstance(context);
        StudentCardRecord rec = cache.getStudentProfile();
        if (rec == null) return;
        rec.setWalletBalance(balance);
        cache.saveStudentProfile(rec);
        prefs(context).edit()
                .putString(KEY_OWNER, StudentCardRecord.idOf(rec))
                .putLong(KEY_WALLET_AT, System.currentTimeMillis())
                .apply();
    }

    /** Keeps the library status and activity log just read from the card. */
    public static void saveLibrary(Context context, int borrowedCount, byte[] rawLog) {
        String owner = StudentCardRecord.idOf(EncryptedCacheManager.getInstance(context).getStudentProfile());
        SharedPreferences.Editor e = prefs(context).edit();
        if (!owner.equals(prefs(context).getString(KEY_OWNER, ""))) {
            // Another student's copy must not show up next to this profile
            e.remove(KEY_WALLET_AT);
        }
        e.putString(KEY_OWNER, owner)
                .putLong(KEY_LIBRARY_AT, System.currentTimeMillis())
                .putInt(KEY_LIBRARY_COUNT, borrowedCount)
                .putString(KEY_LIBRARY_LOG, Base64.encodeToString(rawLog != null ? rawLog : new byte[0], Base64.NO_WRAP))
                .apply();
    }

    /** The activity log last read from this student's card, or null when it was never read. */
    public static List<OnCardActivityLog> libraryLog(Context context) {
        if (!isCurrentOwner(context)) return null;
        String b64 = prefs(context).getString(KEY_LIBRARY_LOG, null);
        if (b64 == null) return null;
        try {
            return parseActivityLog(Base64.decode(b64, Base64.NO_WRAP));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Books the chip counted as borrowed at the last read, or -1. */
    public static int libraryBorrowedCount(Context context) {
        return isCurrentOwner(context) ? prefs(context).getInt(KEY_LIBRARY_COUNT, -1) : -1;
    }

    public static String walletReadAt(Context context) {
        return readAtLabel(isCurrentOwner(context) ? prefs(context).getLong(KEY_WALLET_AT, 0L) : 0L);
    }

    public static String libraryReadAt(Context context) {
        return readAtLabel(isCurrentOwner(context) ? prefs(context).getLong(KEY_LIBRARY_AT, 0L) : 0L);
    }

    /** "Đọc từ thẻ lúc 20:41 13/12", or "Chưa đọc từ thẻ" when there is no read time. */
    static String readAtLabel(long millis) {
        if (millis <= 0L) return "Chưa đọc từ thẻ";
        return "Đọc từ thẻ lúc " + new SimpleDateFormat("HH:mm dd/MM", Locale.getDefault()).format(new Date(millis));
    }

    /** INS 0x33 answer: [count] then count entries of [type 1B][item code 2B][timestamp 4B]. */
    public static List<OnCardActivityLog> parseActivityLog(byte[] raw) {
        List<OnCardActivityLog> parsed = new ArrayList<>();
        if (raw == null || raw.length < 1) return parsed;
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
        return parsed;
    }

    /** INS 0x30 answer: byte 5 is the number of books the chip counts as borrowed; -1 when it is missing. */
    public static int borrowedCountOf(CardResponse status) {
        if (status == null || !status.isSuccess() || status.getData().length < 6) return -1;
        return status.getData()[5] & 0xFF;
    }

    static int decodeBalance(byte[] data) {
        return ((data[0] & 0xFF) << 24) | ((data[1] & 0xFF) << 16) | ((data[2] & 0xFF) << 8) | (data[3] & 0xFF);
    }

    private static boolean isCurrentOwner(Context context) {
        String owner = StudentCardRecord.idOf(EncryptedCacheManager.getInstance(context).getStudentProfile());
        return !owner.isEmpty() && owner.equals(prefs(context).getString(KEY_OWNER, ""));
    }

    private static SharedPreferences prefs(Context context) {
        return EncryptedCacheManager.getInstance(context).getRawSharedPreferences();
    }
}
