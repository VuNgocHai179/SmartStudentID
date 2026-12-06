package com.example.smartstudentid.security;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import android.content.SharedPreferences;

import org.junit.After;
import org.junit.Test;

import java.lang.reflect.Field;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class SecurityHardeningTest {

    @After
    public void wipe() {
        PinSessionManager.wipeTransientVerifiedPin();
    }

    @Test
    public void encryptedStoreThatCannotOpenIsNeverReplacedByAPlainFile() {
        AtomicInteger wipes = new AtomicInteger();
        SharedPreferences prefs = EncryptedCacheManager.openSecurePrefs(() -> {
            throw new IllegalStateException("keystore key gone");
        }, wipes::incrementAndGet);
        assertTrue(prefs instanceof InMemorySharedPreferences);
        assertEquals(1, wipes.get());
        prefs.edit().putString("session_pin_hash_b64", "h").putInt("n", 2).apply();
        assertEquals("h", prefs.getString("session_pin_hash_b64", null));
        assertEquals(2, prefs.getInt("n", 0));
        prefs.edit().remove("n").apply();
        assertFalse(prefs.contains("n"));
    }

    @Test
    public void encryptedStoreIsWipedAndOpenedAgainOnce() {
        SharedPreferences opened = new InMemorySharedPreferences();
        AtomicInteger calls = new AtomicInteger();
        AtomicInteger wipes = new AtomicInteger();
        SharedPreferences prefs = EncryptedCacheManager.openSecurePrefs(() -> {
            if (calls.incrementAndGet() == 1) throw new java.security.GeneralSecurityException("bad tag");
            return opened;
        }, wipes::incrementAndGet);
        assertSame(opened, prefs);
        assertEquals(1, wipes.get());
        // Edge: a store that opens at once is not wiped
        wipes.set(0);
        assertSame(opened, EncryptedCacheManager.openSecurePrefs(() -> opened, wipes::incrementAndGet));
        assertEquals(0, wipes.get());
    }

    @Test
    public void releaseBuildStopsOnARootedDeviceOrWithADebugger() {
        assertEquals(SecurityEnvironmentChecker.Verdict.BLOCK, SecurityEnvironmentChecker.assess(true, false, false, false));
        assertEquals(SecurityEnvironmentChecker.Verdict.BLOCK, SecurityEnvironmentChecker.assess(false, true, false, false));
        assertEquals(SecurityEnvironmentChecker.Verdict.WARN, SecurityEnvironmentChecker.assess(false, false, true, false));
        assertEquals(SecurityEnvironmentChecker.Verdict.ALLOW, SecurityEnvironmentChecker.assess(false, false, false, false));
        // Edge: a debug build only warns, so it can still be developed and demonstrated
        assertEquals(SecurityEnvironmentChecker.Verdict.WARN, SecurityEnvironmentChecker.assess(true, true, true, true));
        assertEquals(SecurityEnvironmentChecker.Verdict.ALLOW, SecurityEnvironmentChecker.assess(false, false, false, true));
        assertTrue(SecurityEnvironmentChecker.describe(true, false, true).contains("root"));
    }

    @Test
    public void logoutOverwritesThePinHeldInMemory() throws Exception {
        PinSessionManager.setTransientVerifiedPin("123456");
        Field f = PinSessionManager.class.getDeclaredField("transientVerifiedPin");
        f.setAccessible(true);
        char[] first = (char[]) f.get(null);
        // A new PIN overwrites the previous one
        PinSessionManager.setTransientVerifiedPin("654321");
        assertEquals("\0\0\0\0\0\0", new String(first));
        char[] second = PinSessionManager.wipeTransientVerifiedPin();
        assertEquals("\0\0\0\0\0\0", new String(second));
        assertNull(f.get(null));
        // Edge: wiping again with no PIN held is harmless
        assertNull(PinSessionManager.wipeTransientVerifiedPin());
    }

    @Test
    public void keyFromThePinIsUnchangedByWipingTheTemporaryArrays() throws Exception {
        byte[] salt = new byte[16];
        for (int i = 0; i < salt.length; i++) salt[i] = (byte) i;
        byte[] expected = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(new PBEKeySpec("123456".toCharArray(), salt, 10_000, 256)).getEncoded();
        byte[] key = CryptoManager.deriveKeyFromPin("123456", salt).getEncoded();
        assertArrayEquals(expected, key);
        // Edge: another PIN gives another key, and deriving again gives the same one
        assertFalse(java.util.Arrays.equals(expected, CryptoManager.deriveKeyFromPin("123457", salt).getEncoded()));
        assertArrayEquals(key, CryptoManager.deriveKeyFromPin("123456", salt).getEncoded());
    }
}
