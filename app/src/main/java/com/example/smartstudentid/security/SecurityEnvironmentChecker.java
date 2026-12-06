package com.example.smartstudentid.security;

import android.os.Build;
import android.os.Debug;

import java.io.File;
import java.security.KeyStore;

/**
 * Runtime security environment inspector implementing MASVS-RESILIENCE checks (SEC-05):
 * 1. Root / su binary / Magisk / test-keys detection.
 * 2. Active Debugger attachment detection (Debug.isDebuggerConnected()).
 * 3. Emulator / virtual device detection.
 * 4. AndroidKeyStore availability check.
 */
public final class SecurityEnvironmentChecker {

    private static final String[] SU_PATHS = new String[]{
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/sd/xbin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/su/bin/su",
            "/sbin/magisk"
    };

    private SecurityEnvironmentChecker() {
    }

    /** What the app does about the device it runs on. */
    public enum Verdict { ALLOW, WARN, BLOCK }

    /**
     * A release build stops on a rooted device or with a debugger attached, because the PIN and the
     * student session live in this process. A debug build only warns, so it can still be developed
     * and demonstrated; an emulator only warns in every build.
     */
    public static Verdict assess(boolean rooted, boolean debuggerAttached, boolean emulator, boolean debuggableBuild) {
        if (!debuggableBuild && (rooted || debuggerAttached)) return Verdict.BLOCK;
        if (rooted || debuggerAttached || emulator) return Verdict.WARN;
        return Verdict.ALLOW;
    }

    /** Vietnamese list of what was found, one finding per line. */
    public static String describe(boolean rooted, boolean debuggerAttached, boolean emulator) {
        StringBuilder sb = new StringBuilder();
        if (rooted) sb.append("• Thiết bị có dấu hiệu đã root.\n");
        if (debuggerAttached) sb.append("• Có trình gỡ lỗi (debugger) đang gắn vào ứng dụng.\n");
        if (emulator) sb.append("• Ứng dụng đang chạy trên máy ảo (emulator).\n");
        return sb.toString().trim();
    }

    /**
     * Checks whether the device has root indicators (su binary, Magisk, or test-keys build tags).
     */
    public static boolean isDeviceRooted() {
        String buildTags = Build.TAGS;
        if (buildTags != null && buildTags.contains("test-keys")) {
            return true;
        }
        for (String path : SU_PATHS) {
            if (new File(path).exists()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks if a Java or native debugger is currently attached to the application process.
     */
    public static boolean isDebuggerAttached() {
        return Debug.isDebuggerConnected() || Debug.waitingForDebugger();
    }

    /**
     * Detects whether the application is running inside an Android Emulator.
     */
    public static boolean isRunningOnEmulator() {
        return Build.FINGERPRINT.startsWith("generic")
                || Build.FINGERPRINT.startsWith("unknown")
                || Build.MODEL.contains("google_sdk")
                || Build.MODEL.contains("Emulator")
                || Build.MODEL.contains("Android SDK built for")
                || Build.MANUFACTURER.contains("Genymotion")
                || Build.PRODUCT.contains("sdk_gphone")
                || Build.HARDWARE.contains("goldfish")
                || Build.HARDWARE.contains("ranchu");
    }

    /**
     * Verifies that the AndroidKeyStore provider is initialized and accessible.
     */
    public static boolean isAndroidKeyStoreAvailable() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
