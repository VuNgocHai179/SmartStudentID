package com.example.smartstudentid.security;

import com.example.smartstudentid.apdu.ApduClient;
import com.example.smartstudentid.apdu.ApduCommands;
import com.example.smartstudentid.apdu.CardResponse;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import javax.crypto.Cipher;

/**
 * Implements RSA-1024 Challenge-Response card authentication and digital signature verification
 * to prevent card cloning and proxy attendance fraud (SEC-03 / MASVS-AUTH & MASVS-CRYPTO).
 */
public class RsaCardVerifier {

    private final ApduClient apduClient;

    public RsaCardVerifier() {
        this.apduClient = ApduClient.getInstance();
    }

    /**
     * Executes a full 16-byte random Nonce Challenge-Response against the connected smart card:
     * 1. Reads Modulus N (INS 0x13, P1=01) and Exponent E (INS 0x13, P1=02) from the card.
     * 2. Generates a 16-byte random challenge nonce.
     * 3. Requests the card to sign the nonce with its on-chip RSA-1024 Private Key (INS 0x14).
     * 4. Verifies the returned signature using SHA1withRSA.
     */
    public VerificationResult performChallengeResponse() {
        return performChallengeResponse(null);
    }

    /**
     * Executes RSA-1024 Challenge-Response authentication:
     * 1. When BridgeServer is online, the Authentication Server generates a 16-byte random challenge
     *    and verifies the chip signature against the card's registered K_pub in SQLite ID Database.
     * 2. Only when BridgeServer is unreachable offline does it fall back to local on-device verification.
     */
    public VerificationResult performChallengeResponse(String explicitStudentId) {
        apduClient.selectCampusApplet();
        String sid = (explicitStudentId != null && !explicitStudentId.trim().isEmpty())
                ? explicitStudentId.trim()
                : apduClient.fetchActiveReaderStudentId();
        if (sid == null || sid.trim().isEmpty()) {
            sid = apduClient.getActiveCardId();
        }

        ApduClient.HttpJsonResult chRes = apduClient.requestServerAuthChallenge(sid);
        if (chRes.isOk()) {
            try {
                JsonObject obj = JsonParser.parseString(chRes.body).getAsJsonObject();
                String challengeId = obj.has("challengeId") ? obj.get("challengeId").getAsString() : "";
                String challengeHex = obj.has("challengeHex") ? obj.get("challengeHex").getAsString() : "";
                String resolvedSid = obj.has("studentId") ? obj.get("studentId").getAsString() : sid;
                byte[] challengeBytes = ApduCommands.hexToBytes(challengeHex);
                if (challengeId.isEmpty() || challengeBytes.length == 0) {
                    return new VerificationResult(false, "", "", "", "Dữ liệu thử thách từ máy chủ không hợp lệ", true);
                }

                CardResponse sigResp = apduClient.sendApdu(
                        ApduCommands.CLA_SMART_STUDENT,
                        ApduCommands.INS_SIGN_CHALLENGE,
                        (byte) 0x00,
                        (byte) 0x00,
                        challengeBytes
                );
                if (!sigResp.isSuccess() || sigResp.getData() == null || sigResp.getData().length != 128) {
                    return new VerificationResult(false, "", "", "",
                            "Thẻ chip không ký được thử thách xác thực (SW=" + sigResp.getSwHex() + ")", true);
                }

                String sigHex = ApduCommands.bytesToHexCompact(sigResp.getData());
                ApduClient.HttpJsonResult verRes = apduClient.verifyServerAuthChallenge(challengeId, resolvedSid, sigHex);
                if (verRes.isOk()) {
                    JsonObject verObj = JsonParser.parseString(verRes.body).getAsJsonObject();
                    boolean ok = verObj.has("verified") && verObj.get("verified").getAsBoolean();
                    String modHex = verObj.has("publicKeyModulusHex") ? verObj.get("publicKeyModulusHex").getAsString() : "";
                    String msg = verObj.has("message") ? verObj.get("message").getAsString()
                            : "RSA-1024 Challenge-Response (Authentication Server + ID Database)";
                    return new VerificationResult(ok, modHex, "010001", sigHex, msg, true);
                }
                if (!verRes.isNetworkError()) {
                    return new VerificationResult(false, "", "", sigHex,
                            verRes.extractMessage("Xác thực Challenge-Response thất bại trên máy chủ"), true);
                }
            } catch (Exception e) {
                return new VerificationResult(false, "", "", "", "Lỗi xử lý Challenge-Response: " + e.getMessage(), true);
            }
        } else if (!chRes.isNetworkError()) {
            return new VerificationResult(false, "", "", "",
                    chRes.extractMessage("Máy chủ từ chối cấp thử thách xác thực thẻ"), true);
        }

        return performLocalOfflineChallengeResponse();
    }

    private VerificationResult performLocalOfflineChallengeResponse() {
        apduClient.selectCampusApplet();
        CardResponse modResp = apduClient.sendApdu(
                ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_GET_PUBLIC_KEY,
                ApduCommands.P1_GET_MODULUS,
                (byte) 0x00,
                null
        );
        CardResponse expResp = apduClient.sendApdu(
                ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_GET_PUBLIC_KEY,
                ApduCommands.P1_GET_EXPONENT,
                (byte) 0x00,
                null
        );

        if (!modResp.isSuccess() || !expResp.isSuccess()
                || modResp.getData().length == 0 || expResp.getData().length == 0) {
            return new VerificationResult(false, "", "", "", "Failed to retrieve RSA Public Key from card", false);
        }

        byte[] nonce = CryptoManager.generateRandomBytes(16);
        CardResponse sigResp = apduClient.sendApdu(
                ApduCommands.CLA_SMART_STUDENT,
                ApduCommands.INS_SIGN_CHALLENGE,
                (byte) 0x00,
                (byte) 0x00,
                nonce
        );

        if (!sigResp.isSuccess() || sigResp.getData().length == 0) {
            return new VerificationResult(false, "", "", "", "Card failed to sign challenge nonce", false);
        }

        boolean valid = verifySignature(modResp.getData(), expResp.getData(), nonce, sigResp.getData());
        return new VerificationResult(
                valid,
                ApduCommands.bytesToHex(modResp.getData()),
                ApduCommands.bytesToHex(expResp.getData()),
                ApduCommands.bytesToHex(sigResp.getData()),
                valid ? "RSA-1024 Challenge-Response Authenticated (Offline Fallback)" : "Signature Verification Failed",
                false
        );
    }

    /**
     * Encrypts plaintext using a card's RSA-1024 Public Key (K_pub) with PKCS#1 v1.5 padding.
     */
    public byte[] encryptWithPublicKey(byte[] modulusBytes, byte[] exponentBytes, byte[] plaintextBytes) {
        try {
            if (plaintextBytes == null || plaintextBytes.length == 0 || plaintextBytes.length > 117) {
                return null;
            }
            BigInteger modulus = new BigInteger(1, modulusBytes);
            BigInteger exponent = new BigInteger(1, exponentBytes);
            RSAPublicKeySpec keySpec = new RSAPublicKeySpec(modulus, exponent);
            PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(keySpec);

            Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            cipher.init(Cipher.ENCRYPT_MODE, publicKey);
            return cipher.doFinal(plaintextBytes);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Verifies an RSA-1024 SHA-1 PKCS#1 v1.5 signature produced by the Java Card Applet.
     */
    public boolean verifySignature(byte[] modulusBytes, byte[] exponentBytes,
                                   byte[] payload, byte[] signatureBytes) {
        try {
            BigInteger modulus = new BigInteger(1, modulusBytes);
            BigInteger exponent = new BigInteger(1, exponentBytes);
            RSAPublicKeySpec keySpec = new RSAPublicKeySpec(modulus, exponent);
            PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(keySpec);

            Signature verifier = Signature.getInstance("SHA1withRSA");
            verifier.initVerify(publicKey);
            verifier.update(payload);
            return verifier.verify(signatureBytes);
        } catch (Exception e) {
            return false;
        }
    }

    public static class VerificationResult {
        private final boolean verified;
        private final String modulusHex;
        private final String exponentHex;
        private final String signatureHex;
        private final String message;
        private final boolean serverVerified;

        public VerificationResult(boolean verified, String modulusHex, String exponentHex,
                                  String signatureHex, String message) {
            this(verified, modulusHex, exponentHex, signatureHex, message, false);
        }

        public VerificationResult(boolean verified, String modulusHex, String exponentHex,
                                  String signatureHex, String message, boolean serverVerified) {
            this.verified = verified;
            this.modulusHex = modulusHex;
            this.exponentHex = exponentHex;
            this.signatureHex = signatureHex;
            this.message = message;
            this.serverVerified = serverVerified;
        }

        public boolean isVerified() {
            return verified;
        }

        public boolean isServerVerified() {
            return serverVerified;
        }

        public String getModulusHex() {
            return modulusHex;
        }

        public String getExponentHex() {
            return exponentHex;
        }

        public String getSignatureHex() {
            return signatureHex;
        }

        public String getMessage() {
            return message;
        }
    }
}
