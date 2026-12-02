package com.example.smartstudentid.security;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;

/**
 * Manages authenticated Administrator session state on the Android client using
 * AndroidKeyStore-backed EncryptedSharedPreferences and sliding idle expiration.
 */
public class AdminSessionManager {

    private static final String PREF_NAME = "smart_id_admin_session_secure";
    private static final String KEY_LOGGED_IN = "admin_logged_in";
    private static final String KEY_TOKEN = "admin_token";
    private static final String KEY_USERNAME = "admin_username";
    private static final String KEY_FULL_NAME = "admin_full_name";
    private static final String KEY_ROLE = "admin_role";
    private static final String KEY_LOGIN_TIME = "admin_login_time";
    private static final String KEY_LAST_ACTIVE_TIME = "admin_last_active_time";

    public static final long SESSION_TIMEOUT_MS = 30L * 60L * 1000L;

    private static AdminSessionManager instance;
    private final SharedPreferences prefs;

    private AdminSessionManager(Context context) {
        Context appContext = context.getApplicationContext();
        SharedPreferences secure;
        try {
            MasterKey masterKey = new MasterKey.Builder(appContext)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build();
            secure = EncryptedSharedPreferences.create(
                    appContext,
                    PREF_NAME,
                    masterKey,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            );
        } catch (Exception e) {
            secure = appContext.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        }
        this.prefs = secure;
    }

    public static synchronized AdminSessionManager getInstance(Context context) {
        if (instance == null) {
            instance = new AdminSessionManager(context);
        }
        return instance;
    }

    public void saveAdminSession(String token, String username, String fullName, String role) {
        long now = System.currentTimeMillis();
        prefs.edit()
                .putBoolean(KEY_LOGGED_IN, true)
                .putString(KEY_TOKEN, token != null ? token : "")
                .putString(KEY_USERNAME, username != null ? username : "")
                .putString(KEY_FULL_NAME, fullName != null ? fullName : "")
                .putString(KEY_ROLE, role != null ? role : "SUPER_ADMIN")
                .putLong(KEY_LOGIN_TIME, now)
                .putLong(KEY_LAST_ACTIVE_TIME, now)
                .apply();
    }

    public boolean isLoggedIn() {
        if (!prefs.getBoolean(KEY_LOGGED_IN, false)) {
            return false;
        }
        String token = prefs.getString(KEY_TOKEN, "");
        if (token == null || token.trim().isEmpty()) {
            clearSession();
            return false;
        }
        long lastActive = prefs.getLong(KEY_LAST_ACTIVE_TIME, prefs.getLong(KEY_LOGIN_TIME, 0L));
        if (lastActive <= 0L || (System.currentTimeMillis() - lastActive) >= SESSION_TIMEOUT_MS) {
            clearSession();
            return false;
        }
        return true;
    }

    public void touchSession() {
        if (isLoggedIn()) {
            prefs.edit().putLong(KEY_LAST_ACTIVE_TIME, System.currentTimeMillis()).apply();
        }
    }

    public boolean isSuperAdmin() {
        return "SUPER_ADMIN".equalsIgnoreCase(getRole());
    }

    public boolean hasRole(String... roles) {
        String current = getRole();
        if (roles == null) return false;
        for (String role : roles) {
            if (role != null && role.equalsIgnoreCase(current)) {
                return true;
            }
        }
        return false;
    }

    public String getUsername() {
        return prefs.getString(KEY_USERNAME, "");
    }

    public String getFullName() {
        return prefs.getString(KEY_FULL_NAME, "Quản trị viên");
    }

    public String getRole() {
        return prefs.getString(KEY_ROLE, "SUPER_ADMIN");
    }

    public String getToken() {
        return prefs.getString(KEY_TOKEN, "");
    }

    public void clearSession() {
        prefs.edit().clear().apply();
    }
}
