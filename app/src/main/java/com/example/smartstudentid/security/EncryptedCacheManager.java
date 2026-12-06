package com.example.smartstudentid.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;

import com.example.smartstudentid.model.StudentCardRecord;
import com.google.gson.Gson;

import java.util.concurrent.Callable;

/**
 * Implements strict OWASP MASVS-STORAGE Client-Server separation:
 * 1. The Android phone NEVER stores a shared database of all students. It ONLY caches
 *    the single currently logged-in student's active session (`KEY_STUDENT_PROFILE_SESSION`)
 *    and avatar (`KEY_AVATAR_WEBP_BASE64`) encrypted with AES-256-GCM in AndroidKeyStore,
 *    and wipes them immediately upon logout or card removal.
 * 2. All shared institutional records (`cards`, `attendance_logs`, `book_loans`, `card_audit_logs`)
 *    reside EXCLUSIVELY on the central Server SQLite Database (`bridge-server/data/smartcard.db`).
 */
public class EncryptedCacheManager {

    private static final String ENCRYPTED_PREFS_FILE = "smart_student_secure_cache";

    private static final String KEY_STUDENT_PROFILE_SESSION = "student_profile_session";
    private static final String KEY_AVATAR_WEBP_BASE64 = "avatar_webp_base64";
    private static final String KEY_AVATAR_OWNER_STUDENT_ID = "avatar_owner_student_id";

    private static EncryptedCacheManager instance;
    private final SharedPreferences securePrefs;
    private final Gson gson = new Gson();

    private EncryptedCacheManager(Context context) {
        Context appContext = context.getApplicationContext();

        this.securePrefs = openSecurePrefs(() -> {
            MasterKey masterKey = new MasterKey.Builder(appContext)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build();
            return EncryptedSharedPreferences.create(
                    appContext,
                    ENCRYPTED_PREFS_FILE,
                    masterKey,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            );
        }, () -> appContext.deleteSharedPreferences(ENCRYPTED_PREFS_FILE));
    }

    /**
     * Opens the encrypted store. When the keystore key no longer opens the file (restored backup, key
     * removed), the file is deleted and opened once more. If that fails too, the session lives in memory
     * only: the PIN hash and the profile are never written to a plain preferences file.
     */
    static SharedPreferences openSecurePrefs(Callable<SharedPreferences> open, Runnable wipe) {
        try {
            return open.call();
        } catch (Exception first) {
            try {
                wipe.run();
                return open.call();
            } catch (Exception second) {
                return new InMemorySharedPreferences();
            }
        }
    }

    public static synchronized EncryptedCacheManager getInstance(Context context) {
        if (instance == null) {
            instance = new EncryptedCacheManager(context);
        }
        return instance;
    }

    public SharedPreferences getRawSharedPreferences() {
        return securePrefs;
    }

    /**
     * Caches ONLY the currently logged-in student's profile for the active session.
     * Central SQLite database writes are reserved for authenticated Admin operations.
     */
    public void saveStudentProfile(StudentCardRecord record) {
        if (record == null) return;
        // Never persist a blank or partial record: locking a card makes GET INFO fail,
        // and an empty payload must not overwrite the owner profile in cache.
        if (record.getStudentId() == null || record.getStudentId().trim().isEmpty()
                || record.getFullName() == null || record.getFullName().trim().isEmpty()) {
            return;
        }
        securePrefs.edit().putString(KEY_STUDENT_PROFILE_SESSION, gson.toJson(record)).apply();
    }

    public StudentCardRecord getStudentProfile() {
        String raw = securePrefs.getString(KEY_STUDENT_PROFILE_SESSION, null);
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        StudentCardRecord record = gson.fromJson(raw, StudentCardRecord.class);
        // Ignore a blank/partial record left behind by a failed read while the card was locked.
        if (record == null || record.getStudentId() == null || record.getStudentId().trim().isEmpty()
                || record.getFullName() == null || record.getFullName().trim().isEmpty()) {
            return null;
        }
        return record;
    }

    public void saveAvatarBytes(byte[] webpBytes) {
        if (webpBytes == null || webpBytes.length == 0) return;
        String b64 = Base64.encodeToString(webpBytes, Base64.NO_WRAP);
        SharedPreferences.Editor editor = securePrefs.edit().putString(KEY_AVATAR_WEBP_BASE64, b64);
        StudentCardRecord profile = getStudentProfile();
        if (profile != null && profile.getStudentId() != null && !profile.getStudentId().isEmpty()) {
            editor.putString(KEY_AVATAR_OWNER_STUDENT_ID, profile.getStudentId());
        }
        editor.apply();
    }

    public byte[] getAvatarBytes() {
        // Never show a portrait cached for a different card/student.
        String ownerId = securePrefs.getString(KEY_AVATAR_OWNER_STUDENT_ID, null);
        StudentCardRecord profile = getStudentProfile();
        if (ownerId != null && profile != null && profile.getStudentId() != null
                && !ownerId.equalsIgnoreCase(profile.getStudentId())) {
            return null;
        }

        String b64 = securePrefs.getString(KEY_AVATAR_WEBP_BASE64, null);
        if (b64 == null || b64.isEmpty()) {
            return null;
        }
        return Base64.decode(b64, Base64.NO_WRAP);
    }

    /**
     * Wipes the active student's cached profile and session data (called on logout or 3 wrong PIN attempts).
     */
    public void wipeStudentSessionCache() {
        securePrefs.edit()
                .remove(KEY_STUDENT_PROFILE_SESSION)
                .remove(KEY_AVATAR_WEBP_BASE64)
                .remove(KEY_AVATAR_OWNER_STUDENT_ID)
                .apply();
    }
}
