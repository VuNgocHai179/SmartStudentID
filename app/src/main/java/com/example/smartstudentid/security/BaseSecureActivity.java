package com.example.smartstudentid.security;

import android.app.Dialog;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.pm.ApplicationInfo;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;

/**
 * Base activity enforcing Light Mode and MASVS-PLATFORM UI security (SEC-05).
 * Sets WindowManager.LayoutParams.FLAG_SECURE by default to prevent screenshots,
 * screen recording, and sensitive information leakage in the Recent Apps switcher.
 *
 * It also enables edge-to-edge rendering and exposes {@link #applySafeAreaPadding(View, boolean, boolean)}
 * so screens can keep their headers and bottom bars outside the status bar, notch/punch-hole camera,
 * and gesture navigation area (the Android equivalent of Unity's Screen.safeArea).
 */
public abstract class BaseSecureActivity extends AppCompatActivity {

    private boolean flagSecureEnabled = false;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        AppCompatDelegate.setDefaultNightMode(AppCompatDelegate.MODE_NIGHT_NO);
        super.onCreate(savedInstanceState);
        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
        configureEdgeToEdgeSystemBars();
        // Disable FLAG_SECURE by default in debug builds so screenshots and demos work easily;
        // release builds still enforce FLAG_SECURE via resolveFlagSecure().
        applyFlagSecure(false);
        checkEnvironmentOnce();
    }

    private static boolean environmentChecked = false;

    /** Runs the root, debugger and emulator checks once per process and acts on the verdict. */
    private void checkEnvironmentOnce() {
        if (environmentChecked) return;
        environmentChecked = true;
        boolean rooted = SecurityEnvironmentChecker.isDeviceRooted();
        boolean debugger = SecurityEnvironmentChecker.isDebuggerAttached();
        boolean emulator = SecurityEnvironmentChecker.isRunningOnEmulator();
        boolean debuggable = (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        SecurityEnvironmentChecker.Verdict verdict =
                SecurityEnvironmentChecker.assess(rooted, debugger, emulator, debuggable);
        if (verdict == SecurityEnvironmentChecker.Verdict.ALLOW) return;
        String findings = SecurityEnvironmentChecker.describe(rooted, debugger, emulator);
        boolean block = verdict == SecurityEnvironmentChecker.Verdict.BLOCK;
        com.example.smartstudentid.ui.SmartDialog.create(this)
                .icon(com.example.smartstudentid.R.drawable.ic_shield, block
                        ? com.example.smartstudentid.ui.SmartDialog.Tone.RED
                        : com.example.smartstudentid.ui.SmartDialog.Tone.AMBER)
                .title(block ? "Không thể chạy trên thiết bị này" : "Môi trường không an toàn")
                .message(findings)
                .note(block
                        ? "Ứng dụng sẽ đóng để bảo vệ mã PIN và phiên thẻ."
                        : "Mã PIN và dữ liệu thẻ có thể bị đọc trên thiết bị này.")
                .cancelable(!block)
                .primary(block ? "Đóng ứng dụng" : "Đã hiểu", d -> {
                    if (block) finishAffinity();
                    return true;
                })
                .show();
    }

    @SuppressWarnings("deprecation")
    private void configureEdgeToEdgeSystemBars() {
        // The screen background now shows through the system bars, matching the safe-area layout.
        getWindow().setStatusBarColor(Color.TRANSPARENT);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getWindow().setNavigationBarColor(Color.TRANSPARENT);
        } else {
            // Android 7.x cannot show dark navigation icons, so keep a dark bar there.
            getWindow().setNavigationBarColor(Color.parseColor("#0F172A"));
        }

        WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView())
                .setAppearanceLightStatusBars(true);
        WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView())
                .setAppearanceLightNavigationBars(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            WindowManager.LayoutParams params = getWindow().getAttributes();
            params.layoutInDisplayCutoutMode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                    ? WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
                    : WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            getWindow().setAttributes(params);
        }
    }

    /**
     * Pushes a view inside the system safe area. Call this after setContentView().
     *
     * @param view          root view, header bar, or bottom navigation bar that should move inward
     * @param includeTop    true for headers / scroll content that must clear the status bar and camera cutout
     * @param includeBottom true for bottom bars / scroll content that must clear the gesture bar
     */
    protected void applySafeAreaPadding(View view, boolean includeTop, boolean includeBottom) {
        if (view == null) {
            return;
        }

        final int initialLeft = view.getPaddingLeft();
        final int initialTop = view.getPaddingTop();
        final int initialRight = view.getPaddingRight();
        final int initialBottom = view.getPaddingBottom();

        ViewCompat.setOnApplyWindowInsetsListener(view, (v, windowInsets) -> {
            Insets safeInsets = windowInsets.getInsets(
                    WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout());

            v.setPadding(
                    initialLeft + safeInsets.left,
                    initialTop + (includeTop ? safeInsets.top : 0),
                    initialRight + safeInsets.right,
                    initialBottom + (includeBottom ? safeInsets.bottom : 0)
            );
            return windowInsets;
        });
        ViewCompat.requestApplyInsets(view);
    }

    /**
     * Returns true when this build is marked debuggable; release builds force FLAG_SECURE on.
     */
    public boolean isDebuggableBuild() {
        return (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    }

    static boolean resolveFlagSecure(boolean requested, boolean debuggableBuild) {
        return requested || !debuggableBuild;
    }

    /**
     * Applies or clears FLAG_SECURE on any Activity or Dialog window.
     */
    public static void applyWindowFlagSecure(@Nullable Window window, boolean enable) {
        if (window == null) {
            return;
        }
        if (enable) {
            window.setFlags(
                    WindowManager.LayoutParams.FLAG_SECURE,
                    WindowManager.LayoutParams.FLAG_SECURE
            );
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
    }

    /**
     * Enables or disables FLAG_SECURE on the current activity window.
     * Release builds keep FLAG_SECURE enforced even if a caller requests false.
     */
    public void applyFlagSecure(boolean enable) {
        boolean effective = resolveFlagSecure(enable, isDebuggableBuild());
        this.flagSecureEnabled = effective;
        applyWindowFlagSecure(getWindow(), effective);
    }

    /**
     * Ensures a Dialog window inherits the activity's FLAG_SECURE protection (Dialog surfaces do not
     * automatically inherit WindowManager flags from their host Activity on Android).
     */
    public void applyDialogFlagSecure(@Nullable Dialog dialog) {
        if (dialog != null) {
            applyWindowFlagSecure(dialog.getWindow(), resolveFlagSecure(flagSecureEnabled, isDebuggableBuild()));
        }
    }

    /**
     * Resolves a host {@link BaseSecureActivity} from a Context and applies its FLAG_SECURE policy
     * to a Dialog window (falling back to debuggable build check if no BaseSecureActivity is found).
     */
    public static void applyDialogFlagSecure(@Nullable Context context, @Nullable Dialog dialog) {
        if (dialog == null) {
            return;
        }
        Context current = context;
        while (current instanceof ContextWrapper) {
            if (current instanceof BaseSecureActivity) {
                ((BaseSecureActivity) current).applyDialogFlagSecure(dialog);
                return;
            }
            current = ((ContextWrapper) current).getBaseContext();
        }
        boolean debuggable = context != null
                && (context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        applyWindowFlagSecure(dialog.getWindow(), resolveFlagSecure(false, debuggable));
    }

    public boolean isFlagSecureEnabled() {
        return flagSecureEnabled;
    }
}
