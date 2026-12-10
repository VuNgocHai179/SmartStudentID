package com.example.smartstudentid.wallet;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/**
 * Transaction reference shown on receipts ("FT" + 12 digits).
 *
 * It is a hash of the fields that identify one wallet transaction (student, direction, amount, card timestamp),
 * the same fields the server uses to drop duplicates, so the phone and the server derive the same reference
 * and two different transactions only share one by hash collision. Keep in step with
 * {@code DatabaseManager.generateBankTxRef} in the bridge server.
 */
public final class WalletTxRef {

    private static final long MODULUS = 1_000_000_000_000L;

    private WalletTxRef() {
    }

    public static String of(String studentId, boolean credit, long amount, long timestampSeconds) {
        String sid = studentId != null ? studentId.trim().toUpperCase(Locale.ROOT) : "";
        String material = sid + "|" + (credit ? "CREDIT" : "DEBIT") + "|" + amount + "|" + timestampSeconds;
        byte[] digest;
        try {
            digest = MessageDigest.getInstance("SHA-256").digest(material.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        long value = 0L;
        for (int i = 0; i < 8; i++) {
            value = (value << 8) | (digest[i] & 0xFFL);
        }
        return "FT" + String.format(Locale.US, "%012d", (value & Long.MAX_VALUE) % MODULUS);
    }
}
