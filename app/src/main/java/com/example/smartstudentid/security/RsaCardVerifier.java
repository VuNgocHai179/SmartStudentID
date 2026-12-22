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
     * Runs {@link #performChallengeResponse(String)} for whichever student's card is on the reader.
     */
    public VerificationResult performChallengeResponse() {
        return performChallengeResponse(null);
    }

    /**
     * Executes RSA-1024 Challenge-Response authentication: BridgeServer generates a 16-byte random challenge, the
     * card signs it, and BridgeServer verifies the signature against the card's registered K_pub in SQLite.
     * When the card or the server cannot be reached, nothing is verified and
     * {@link VerificationResult#isServerVerified()} is false.
     * <p>Call it right after the campus PIN was verified, with no SELECT in between: the bridge has the card sign a
     * login challenge only inside that PIN session, and a SELECT ends it.
     */
    public VerificationResult performChallengeResponse(String explicitStudentId) {
        String sid = (explicitStudentId != null && !explicitStudentId.trim().isEmpty())
                ? explicitStudentId.trim()
                : apduClient.fetchActiveReaderStudentId();
        if (sid.isEmpty()) {
            return notVerified("Thẻ trên đầu đọc chưa được cấp cho sinh viên nào.", true);
        }

        ApduClient.HttpJsonResult chRes = apduClient.requestServerAuthChallenge(sid);
        if (chRes.isNetworkError()) {
            // The bridge is also the card reader, so losing it is reported like every other card command does
            return notVerified(CardResponse.NO_READER_MESSAGE, false);
        }
        if (!chRes.isOk()) {
            return notVerified(chRes.extractMessage("Máy chủ từ chối xác thực thẻ này"), !chRes.isNetworkError());
        }
        try {
            JsonObject obj = JsonParser.parseString(chRes.body).getAsJsonObject();
            String challengeId = obj.has("challengeId") ? obj.get("challengeId").getAsString() : "";
            String challengeHex = obj.has("challengeHex") ? obj.get("challengeHex").getAsString() : "";
            String resolvedSid = obj.has("studentId") ? obj.get("studentId").getAsString() : sid;
            byte[] challengeBytes = ApduCommands.hexToBytes(challengeHex);
            if (challengeId.isEmpty() || challengeBytes.length == 0) {
                return notVerified("Máy chủ phản hồi không hợp lệ. Vui lòng thử lại.", true);
            }

            CardResponse sigResp = apduClient.sendApdu(
                    ApduCommands.CLA_SMART_STUDENT,
                    ApduCommands.INS_SIGN_CHALLENGE,
                    (byte) 0x00,
                    (byte) 0x00,
                    challengeBytes
            );
            if (!sigResp.isSuccess() || sigResp.getData().length != 128) {
                return notVerified(sigResp.failureMessage("Thẻ không ký được thử thách. Vui lòng thử lại."),
                        sigResp.connectionError() == null);
            }

            String sigHex = ApduCommands.bytesToHexCompact(sigResp.getData());
            ApduClient.HttpJsonResult verRes = apduClient.verifyServerAuthChallenge(challengeId, resolvedSid, sigHex);
            if (!verRes.isOk()) {
                return notVerified(verRes.extractMessage("Không xác thực được thẻ"), !verRes.isNetworkError());
            }
            JsonObject verObj = JsonParser.parseString(verRes.body).getAsJsonObject();
            boolean ok = verObj.has("verified") && verObj.get("verified").getAsBoolean();
            String modHex = verObj.has("publicKeyModulusHex") ? verObj.get("publicKeyModulusHex").getAsString() : "";
            String msg = verObj.has("message") ? verObj.get("message").getAsString()
                    : ok ? "Đã xác thực thẻ" : "Không xác thực được thẻ";
            return new VerificationResult(ok, modHex, "010001", sigHex, msg, true);
        } catch (Exception e) {
            return notVerified("Không xác thực được thẻ. Vui lòng thử lại.", true);
        }
    }

    /** @param answered false when the card or the server could not be reached */
    private static VerificationResult notVerified(String message, boolean answered) {
        return new VerificationResult(false, "", "", "", message, answered);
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

        /** True when the card and the server both answered, so the result is their verdict. */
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
