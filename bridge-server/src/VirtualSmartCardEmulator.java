import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.StringReader;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

final class VirtualSmartCardEmulator {
    static final String CAMPUS_AID_HEX = "A00000006203010C0601";
    static final String WALLET_AID_HEX = "A00000006203010C0701";
    private static final File EEPROM_DIR = new File("bridge-server/data/virtual-eeprom");
    private final boolean persistEeprom;

    boolean walletAppletSelected = false;

    // Applet 1: SmartCampusApplet state (PINs stored solely as salted hashes, never plaintext)
    String activeCardId = "CT070318";
    String activeInfoUtf8 = "CT070318|Vũ Ngọc Hải|15/08/2003|CT7C|Công nghệ thông tin";
    int pinTriesRemaining = 3;
    int pukTriesRemaining = 5;
    boolean pinValidated = false;
    boolean adminSessionValidated = false;
    boolean adminLocked = false;

    byte[] encryptedInfo = new byte[0];
    int plainInfoLen = 0;
    byte[] avatarBuffer = new byte[8192];
    int avatarLength = 0;
    boolean avatarDirty = false;
    boolean ephemeralIssuance = false;

    short trainingScore = 88;
    short attendanceCount = 12;
    short[] borrowedBooks = new short[]{0x0102, 0x0205, 0, 0, 0};
    byte borrowedCount = 2;

    final byte[] activityLogs = new byte[70];
    byte logHead = 0;
    byte logCount = 0;

    KeyPair rsaKeyPair;
    final Map<String, KeyPair> perCardRsaKeyPairs = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, KeyPair> perCardWalletRsaKeyPairs = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, byte[]> perCardPinSalts = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, byte[]> perCardPinHashes = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, byte[]> perCardAesKeys = new java.util.concurrent.ConcurrentHashMap<>();
    byte[] activePinSalt = new byte[16];
    byte[] activePinHash = new byte[32];
    /** Data key (DEK) of the profile. It is random per card and never derived from the PIN, like on the chip. */
    byte[] activeAesKey = newDataKey();
    final Map<String, Integer> perCardPinTries = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, Boolean> perCardAdminLocked = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, Integer> perCardPukTries = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, byte[]> perCardWalletPinSalts = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, byte[]> perCardWalletPinHashes = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, Integer> perCardWalletPinTries = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, Boolean> perCardWalletAdminLocked = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, Integer> perCardWalletPukTries = new java.util.concurrent.ConcurrentHashMap<>();
    /** PUK of each applet as salt(16) || SHA-256(salt || scope || PUK); absent until it is personalised. */
    final Map<String, byte[]> perCardCampusPuk = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, byte[]> perCardWalletPuk = new java.util.concurrent.ConcurrentHashMap<>();
    /** Issuer public key the wallet checks top-ups against; set once at personalisation. */
    final Map<String, byte[]> perCardIssuerModulus = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, byte[]> perCardIssuerExponent = new java.util.concurrent.ConcurrentHashMap<>();
    /** Challenge of INS 0x43, used up by the next top-up. */
    byte[] walletCreditChallenge = null;
    final Map<String, byte[]> perCardActivityLogs = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, Integer> perCardLogHead = new java.util.concurrent.ConcurrentHashMap<>();
    final Map<String, Integer> perCardLogCount = new java.util.concurrent.ConcurrentHashMap<>();

    // Applet 2: BankWalletApplet state (isolated by Applet Firewall)
    byte[] activeWalletPinSalt = new byte[16];
    byte[] activeWalletPinHash = new byte[32];
    int walletPinTries = 3;
    int walletPukTries = 5;
    boolean walletPinValidated = false;
    /** Set by a correct wallet VERIFY and used up by one top-up or payment, like on the applet. */
    boolean walletTransactionAuthorized = false;
    boolean walletAdminSessionValidated = false;
    boolean walletAdminLocked = false;
    int walletBalance = 500000;
    final byte[] walletLogs = new byte[70];
    byte walletLogHead = 0;
    byte walletLogCount = 0;
    KeyPair walletRsaKeyPair;

    VirtualSmartCardEmulator() {
        this(false);
    }

    VirtualSmartCardEmulator(boolean persistEeprom) {
        this.persistEeprom = persistEeprom;
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(1024);
            rsaKeyPair = kpg.generateKeyPair();
            walletRsaKeyPair = kpg.generateKeyPair();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        String cardId = activeCardId;
        String storedInfo = readProfileFromEeprom(cardId);
        activeCardId = ""; // nothing is mounted yet, so the stored PIN and PUK tries are loaded too
        loadSnapshot(cardId, storedInfo != null ? storedInfo : activeInfoUtf8, "");
    }
    /**
     * Keeps the IV and ciphertext already held in memory or in the EEPROM file when they decrypt to this
     * profile under the card's data key, so mounting the same card again does not change its raw bytes.
     */
    private boolean keepStoredProfile(String cardId, String infoUtf8, byte[] storedInEeprom) {
        if (cardId == null || infoUtf8 == null) return false;
        String info = infoUtf8.trim();
        if (!info.startsWith(cardId.trim() + "|")) return false;
        byte[] plain = info.getBytes(StandardCharsets.UTF_8);
        if (plainInfoLen == plain.length && adoptStoredProfile(encryptedInfo, info, plain)) return true;
        return adoptStoredProfile(storedInEeprom, info, plain);
    }

    /** IV and ciphertext of the profile in this card's EEPROM file, or null for none or the old zero-IV format. */
    private byte[] storedProfileInEeprom(String cardId) {
        if (!persistEeprom || cardId == null) return null;
        File f = eepromFileFor(cardId);
        if (!f.isFile()) return null;
        try {
            Properties props = new Properties();
            props.load(new StringReader(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8)));
            if (!"1".equals(props.getProperty("campus.infoIv"))) return null;
            return Base64.getDecoder().decode(props.getProperty("campus.encryptedInfo", ""));
        } catch (Exception e) {
            return null;
        }
    }

    private boolean adoptStoredProfile(byte[] candidate, String info, byte[] plain) {
        if (candidate == null || candidate.length < 32 || candidate.length % 16 != 0
                || candidate.length - 16 < plain.length) return false;
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, activeAesKeySpec(),
                    new javax.crypto.spec.IvParameterSpec(Arrays.copyOf(candidate, 16)));
            byte[] out = cipher.doFinal(candidate, 16, candidate.length - 16);
            if (!Arrays.equals(Arrays.copyOf(out, plain.length), plain)) return false;
            this.activeInfoUtf8 = info;
            this.encryptedInfo = candidate.clone();
            this.plainInfoLen = plain.length;
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** Profile saved in the EEPROM file of this card, or null when there is none that belongs to it. */
    private String readProfileFromEeprom(String cardId) {
        File f = eepromFileFor(cardId);
        if (!persistEeprom || !f.isFile()) return null;
        try {
            Properties props = new Properties();
            props.load(new StringReader(new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8)));
            byte[] key = decodeB64Fixed(props.getProperty("campus.aesKey"), 16);
            byte[] stored = Base64.getDecoder().decode(props.getProperty("campus.encryptedInfo", ""));
            int length = BridgeServer.parseIntSafe(props.getProperty("campus.plainInfoLen"), 0);
            if (key == null || stored.length == 0 || length <= 0 || length > stored.length) return null;
            // Files written before the random IV hold the ciphertext alone, under a zero IV
            boolean withIv = "1".equals(props.getProperty("campus.infoIv"));
            if (withIv && stored.length < 32) return null;
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new javax.crypto.spec.IvParameterSpec(withIv ? Arrays.copyOf(stored, 16) : new byte[16]));
            byte[] body = withIv ? Arrays.copyOfRange(stored, 16, stored.length) : stored;
            if (length > body.length) return null;
            String info = new String(cipher.doFinal(body), 0, length, StandardCharsets.UTF_8);
            return info.startsWith(cardId + "|") ? info : null;
        } catch (Exception e) {
            System.err.println("[Virtual card] Cannot read the profile in " + f + ": " + e.getMessage());
            return null;
        }
    }

    private static byte[] hashScopedPin(byte[] salt, String scope, String pin) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            if (salt != null) sha.update(salt);
            sha.update(scope.getBytes(StandardCharsets.UTF_8));
            sha.update((pin != null ? pin : "").getBytes(StandardCharsets.UTF_8));
            return sha.digest();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] newDataKey() {
        byte[] key = new byte[16];
        BridgeServer.SECURE_RANDOM.nextBytes(key);
        return key;
    }

    private boolean verifyCampusPin(String pin) {
        if (pin == null || activePinHash == null || activePinHash.length == 0) return false;
        return MessageDigest.isEqual(activePinHash, hashScopedPin(activePinSalt, "CAMPUS_PIN:", pin));
    }

    private boolean verifyWalletPin(String pin) {
        if (pin == null || activeWalletPinHash == null || activeWalletPinHash.length == 0) return false;
        return MessageDigest.isEqual(activeWalletPinHash, hashScopedPin(activeWalletPinSalt, "WALLET_PIN:", pin));
    }

    private void setActiveCampusPin(String pin) {
        String safePin = (pin != null && !pin.isEmpty()) ? pin : "123456";
        if (this.activePinSalt == null || this.activePinSalt.length != 16) {
            this.activePinSalt = new byte[16];
            BridgeServer.SECURE_RANDOM.nextBytes(this.activePinSalt);
        }
        this.activePinHash = hashScopedPin(this.activePinSalt, "CAMPUS_PIN:", safePin);
    }

    private void setActiveWalletPin(String pin) {
        String safePin = (pin != null && !pin.isEmpty()) ? pin : "123456";
        if (this.activeWalletPinSalt == null || this.activeWalletPinSalt.length != 16) {
            this.activeWalletPinSalt = new byte[16];
            BridgeServer.SECURE_RANDOM.nextBytes(this.activeWalletPinSalt);
        }
        this.activeWalletPinHash = hashScopedPin(this.activeWalletPinSalt, "WALLET_PIN:", safePin);
    }

    private SecretKeySpec activeAesKeySpec() {
        return new SecretKeySpec(activeAesKey, "AES");
    }

    static File eepromFileFor(String cardKey) {
        String safe = cardKey.replaceAll("[^A-Za-z0-9_-]", "_");
        return new File(EEPROM_DIR, safe + ".eeprom.properties");
    }

    void clearPersistedEeprom(String studentId) {
        if (!persistEeprom || studentId == null || studentId.trim().isEmpty()) return;
        File f = eepromFileFor(studentId.trim().toUpperCase(Locale.ROOT));
        if (f.exists()) {
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    private static void encodeKeyPair(Properties props, String prefix, KeyPair kp) {
        if (kp == null) return;
        if (kp.getPrivate() != null) {
            props.setProperty(prefix + ".rsaPriv", Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()));
        }
        if (kp.getPublic() != null) {
            props.setProperty(prefix + ".rsaPub", Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
        }
    }

    private static KeyPair decodeKeyPair(Properties props, String prefix) {
        String privB64 = props.getProperty(prefix + ".rsaPriv");
        String pubB64 = props.getProperty(prefix + ".rsaPub");
        if (privB64 == null || pubB64 == null || privB64.isEmpty() || pubB64.isEmpty()) return null;
        try {
            KeyFactory kf = KeyFactory.getInstance("RSA");
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(privB64)));
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pubB64)));
            return new KeyPair(pub, priv);
        } catch (Exception e) {
            return null;
        }
    }

    private synchronized void loadCardEepromFromDiskIfPresent(String key) {
        if (!persistEeprom || key == null || key.isEmpty() || perCardPinHashes.containsKey(key)) {
            return;
        }
        File f = eepromFileFor(key);
        if (!f.isFile()) return;
        try {
            String content = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            Properties props = new Properties();
            props.load(new StringReader(content));

            byte[] cSalt = decodeB64Fixed(props.getProperty("campus.pinSalt"), 16);
            byte[] cHash = decodeB64Fixed(props.getProperty("campus.pinHash"), 32);
            byte[] cAes = decodeB64Fixed(props.getProperty("campus.aesKey"), 16);
            if (cSalt != null && cAes != null && isPinHash(cHash)) {
                perCardPinSalts.put(key, cSalt);
                perCardPinHashes.put(key, cHash);
                perCardAesKeys.put(key, cAes);
            }
            if (props.containsKey("campus.pinTries")) {
                perCardPinTries.put(key, BridgeServer.parseIntSafe(props.getProperty("campus.pinTries"), 3));
            }
            if (props.containsKey("campus.pukTries")) {
                perCardPukTries.put(key, BridgeServer.parseIntSafe(props.getProperty("campus.pukTries"), 5));
            }
            if (props.containsKey("campus.adminLocked")) {
                perCardAdminLocked.put(key, Boolean.parseBoolean(props.getProperty("campus.adminLocked")));
            }
            KeyPair cKp = decodeKeyPair(props, "campus");
            if (cKp != null) perCardRsaKeyPairs.put(key, cKp);

            byte[] wSalt = decodeB64Fixed(props.getProperty("wallet.pinSalt"), 16);
            byte[] wHash = decodeB64Fixed(props.getProperty("wallet.pinHash"), 32);
            if (wSalt != null && isPinHash(wHash)) {
                perCardWalletPinSalts.put(key, wSalt);
                perCardWalletPinHashes.put(key, wHash);
            }
            if (props.containsKey("wallet.pinTries")) {
                perCardWalletPinTries.put(key, BridgeServer.parseIntSafe(props.getProperty("wallet.pinTries"), 3));
            }
            if (props.containsKey("wallet.pukTries")) {
                perCardWalletPukTries.put(key, BridgeServer.parseIntSafe(props.getProperty("wallet.pukTries"), 5));
            }
            if (props.containsKey("wallet.adminLocked")) {
                perCardWalletAdminLocked.put(key, Boolean.parseBoolean(props.getProperty("wallet.adminLocked")));
            }
            KeyPair wKp = decodeKeyPair(props, "wallet");
            if (wKp != null) perCardWalletRsaKeyPairs.put(key, wKp);
            byte[] cPuk = decodeB64Fixed(props.getProperty("campus.pukRecord"), 48);
            if (cPuk != null) perCardCampusPuk.put(key, cPuk);
            byte[] wPuk = decodeB64Fixed(props.getProperty("wallet.pukRecord"), 48);
            if (wPuk != null) perCardWalletPuk.put(key, wPuk);
            byte[] iMod = decodeB64Fixed(props.getProperty("wallet.issuerModulus"), 128);
            byte[] iExp = decodeB64(props.getProperty("wallet.issuerExponent"));
            if (iMod != null) perCardIssuerModulus.put(key, iMod);
            if (iExp != null && iExp.length >= 1 && iExp.length <= 4) perCardIssuerExponent.put(key, iExp);
            byte[] cLogs = decodeB64Fixed(props.getProperty("campus.activityLogs"), 70);
            if (cLogs != null) {
                perCardActivityLogs.put(key, cLogs);
                perCardLogHead.put(key, Math.max(0, Math.min(9, BridgeServer.parseIntSafe(props.getProperty("campus.logHead"), 0))));
                perCardLogCount.put(key, Math.max(0, Math.min(10, BridgeServer.parseIntSafe(props.getProperty("campus.logCount"), 0))));
            }
        } catch (Exception ignored) {
        }
    }

    /** Earlier versions could save an all-zero hash, which no PIN matches; such a card gets its issued PIN. */
    private static boolean isPinHash(byte[] hash) {
        return hash != null && !Arrays.equals(hash, new byte[hash.length]);
    }

    private static byte[] decodeB64(String b64) {
        if (b64 == null || b64.isEmpty()) return null;
        try {
            return Base64.getDecoder().decode(b64);
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] decodeB64Fixed(String b64, int expectedLen) {
        if (b64 == null || b64.isEmpty()) return null;
        try {
            byte[] decoded = Base64.getDecoder().decode(b64);
            return decoded.length == expectedLen ? decoded : null;
        } catch (Exception e) {
            return null;
        }
    }

    private synchronized void persistCardEepromToDisk(String rawKey) {
        if (!persistEeprom || rawKey == null || rawKey.trim().isEmpty()) return;
        String key = rawKey.trim().toUpperCase(Locale.ROOT);
        try {
            if (!EEPROM_DIR.exists() && !EEPROM_DIR.mkdirs()) return;
            Properties props = new Properties();
            byte[] cSalt = perCardPinSalts.get(key);
            byte[] cHash = perCardPinHashes.get(key);
            byte[] cAes = perCardAesKeys.get(key);
            if (cSalt != null) props.setProperty("campus.pinSalt", Base64.getEncoder().encodeToString(cSalt));
            if (cHash != null) props.setProperty("campus.pinHash", Base64.getEncoder().encodeToString(cHash));
            if (cAes != null) props.setProperty("campus.aesKey", Base64.getEncoder().encodeToString(cAes));
            props.setProperty("campus.pinTries", String.valueOf(perCardPinTries.getOrDefault(key, 3)));
            props.setProperty("campus.pukTries", String.valueOf(perCardPukTries.getOrDefault(key, 5)));
            props.setProperty("campus.adminLocked", String.valueOf(perCardAdminLocked.getOrDefault(key, false)));
            encodeKeyPair(props, "campus", perCardRsaKeyPairs.get(key));

            byte[] wSalt = perCardWalletPinSalts.get(key);
            byte[] wHash = perCardWalletPinHashes.get(key);
            if (wSalt != null) props.setProperty("wallet.pinSalt", Base64.getEncoder().encodeToString(wSalt));
            if (wHash != null) props.setProperty("wallet.pinHash", Base64.getEncoder().encodeToString(wHash));
            props.setProperty("wallet.pinTries", String.valueOf(perCardWalletPinTries.getOrDefault(key, 3)));
            props.setProperty("wallet.pukTries", String.valueOf(perCardWalletPukTries.getOrDefault(key, 5)));
            props.setProperty("wallet.adminLocked", String.valueOf(perCardWalletAdminLocked.getOrDefault(key, false)));
            encodeKeyPair(props, "wallet", perCardWalletRsaKeyPairs.get(key));
            putB64(props, "campus.pukRecord", perCardCampusPuk.get(key));
            putB64(props, "wallet.pukRecord", perCardWalletPuk.get(key));
            putB64(props, "wallet.issuerModulus", perCardIssuerModulus.get(key));
            putB64(props, "wallet.issuerExponent", perCardIssuerExponent.get(key));
            byte[] cLogs = perCardActivityLogs.get(key);
            if (cLogs != null) {
                putB64(props, "campus.activityLogs", cLogs);
                props.setProperty("campus.logHead", String.valueOf(perCardLogHead.getOrDefault(key, 0)));
                props.setProperty("campus.logCount", String.valueOf(perCardLogCount.getOrDefault(key, 0)));
            }

            if (key.equalsIgnoreCase(activeCardId) && encryptedInfo != null && encryptedInfo.length > 0) {
                props.setProperty("campus.encryptedInfo", Base64.getEncoder().encodeToString(encryptedInfo));
                props.setProperty("campus.plainInfoLen", String.valueOf(plainInfoLen));
                props.setProperty("campus.infoIv", "1");
            }

            StringWriter sw = new StringWriter();
            props.store(sw, "Virtual Smart Card EEPROM (salted hashes only, no plaintext PINs)");
            File target = eepromFileFor(key);
            File tmp = new File(EEPROM_DIR, target.getName() + ".tmp");
            Files.write(tmp.toPath(), sw.toString().getBytes(StandardCharsets.UTF_8));
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } catch (Exception ignored) {
        }
    }

    private static void putB64(Properties props, String name, byte[] value) {
        if (value != null) props.setProperty(name, Base64.getEncoder().encodeToString(value));
    }

    /**
     * PUK and issuer key belong to the chip, not to the profile on it: a blank chip that is given its student
     * id keeps the ones it was personalised with before.
     */
    private void moveChipSecretsTo(String oldKey, String newKey) {
        if (oldKey.equals(newKey)) return;
        for (Map<String, byte[]> m : Arrays.asList(perCardCampusPuk, perCardWalletPuk,
                perCardIssuerModulus, perCardIssuerExponent)) {
            byte[] v = m.remove(oldKey);
            if (v != null && !m.containsKey(newKey)) m.put(newKey, v);
        }
    }

    private String activeKey() {
        return activeCardId != null ? activeCardId.trim().toUpperCase(Locale.ROOT) : "";
    }

    private static byte[] newPukRecord(String scope, String puk) {
        byte[] salt = new byte[16];
        BridgeServer.SECURE_RANDOM.nextBytes(salt);
        byte[] rec = Arrays.copyOf(salt, 48);
        System.arraycopy(hashScopedPin(salt, scope, puk), 0, rec, 16, 32);
        return rec;
    }

    private static boolean pukMatches(byte[] rec, String scope, String puk) {
        return rec != null && rec.length == 48 && MessageDigest.isEqual(Arrays.copyOfRange(rec, 16, 48),
                hashScopedPin(Arrays.copyOfRange(rec, 0, 16), scope, puk));
    }

    /**
     * PUK record of the mounted card, or null before the card has one. A card the server keeps for a student
     * was personalised at issuance with the PUK the DB holds for that student.
     */
    private byte[] pukRecordOfActiveCard(Map<String, byte[]> records, String scope) {
        String key = activeKey();
        byte[] rec = records.get(key);
        if (rec == null && persistEeprom && BridgeServer.dbInitialized && !key.isEmpty()) {
            String puk = DatabaseManager.getOrCreateCardPuk(key);
            if (puk.length() == 8) {
                rec = newPukRecord(scope, puk);
                records.put(key, rec);
                if (!ephemeralIssuance) persistCardEepromToDisk(key);
            }
        }
        return rec;
    }

    void resetCardRuntimeStateForReissue(String studentId) {
        if (studentId == null || studentId.trim().isEmpty()) return;
        String key = studentId.trim().toUpperCase(Locale.ROOT);
        // A reissued card is a new card: it gets the new PUK and the issuer key again
        perCardCampusPuk.remove(key);
        perCardWalletPuk.remove(key);
        perCardIssuerModulus.remove(key);
        perCardIssuerExponent.remove(key);
        perCardActivityLogs.remove(key);
        perCardLogHead.remove(key);
        perCardLogCount.remove(key);
        perCardPinTries.put(key, 3);
        perCardWalletPinTries.put(key, 3);
        perCardAdminLocked.put(key, false);
        perCardWalletAdminLocked.put(key, false);
        perCardPukTries.put(key, 5);
        perCardWalletPukTries.put(key, 5);
        if (studentId.equalsIgnoreCase(activeCardId)) {
            this.ephemeralIssuance = false;
            this.adminLocked = false;
            this.walletAdminLocked = false;
            this.pinValidated = false;
            this.walletPinValidated = false;
            this.adminSessionValidated = false;
            this.walletAdminSessionValidated = false;
            setActiveCampusPin("123456");
            setActiveWalletPin("123456");
            this.pinTriesRemaining = 3;
            this.walletPinTries = 3;
            this.pukTriesRemaining = 5;
            this.walletPukTries = 5;
            Arrays.fill(this.activityLogs, (byte) 0);
            this.logHead = 0;
            this.logCount = 0;
            saveActiveKeyPairsToCache();
            persistAvatarIfNeeded();
        } else {
            perCardRsaKeyPairs.remove(key);
            perCardWalletRsaKeyPairs.remove(key);
            perCardPinSalts.remove(key);
            perCardPinHashes.remove(key);
            perCardAesKeys.remove(key);
            perCardWalletPinSalts.remove(key);
            perCardWalletPinHashes.remove(key);
            clearPersistedEeprom(studentId);
        }
    }

    void saveActiveKeyPairsToCache() {
        if (activeCardId == null || activeCardId.trim().isEmpty()) return;
        saveCurrentCardRuntimeState();
    }

    /**
     * The database has one lock flag for a PIN blocked by wrong tries and for a counter lock. The card's own
     * state tells them apart; a card it knows nothing about counts as counter-locked, the safe side.
     */
    private boolean counterLocked(String key, boolean lockedInDb) {
        return lockedInDb && perCardAdminLocked.getOrDefault(key, true);
    }

    void syncCardLockStateFromServer(String studentId, boolean locked, boolean includeWallet) {
        if (studentId == null || studentId.trim().isEmpty()) return;
        String key = studentId.trim().toUpperCase(Locale.ROOT);
        loadCardEepromFromDiskIfPresent(key);
        perCardAdminLocked.put(key, locked);
        perCardPinTries.put(key, locked ? 0 : 3);
        // Unlocking keeps the student's own PINs, like the applet
        if (includeWallet) {
            perCardWalletAdminLocked.put(key, locked);
            perCardWalletPinTries.put(key, locked ? 0 : 3);
        }
        if (studentId.equalsIgnoreCase(activeCardId)) {
            this.adminLocked = locked;
            this.pinValidated = false;
            this.adminSessionValidated = false;
            this.pinTriesRemaining = locked ? 0 : 3;
            if (includeWallet) {
                this.walletAdminLocked = locked;
                this.walletPinValidated = false;
                this.walletAdminSessionValidated = false;
                this.walletPinTries = locked ? 0 : 3;
            }
            saveCurrentCardRuntimeState();
        } else {
            persistCardEepromToDisk(key);
        }
    }

    private void saveCurrentCardRuntimeState() {
        if (ephemeralIssuance || activeCardId == null || activeCardId.trim().isEmpty()) {
            return;
        }
        String key = activeCardId.trim().toUpperCase(Locale.ROOT);
        if (rsaKeyPair != null) perCardRsaKeyPairs.put(key, rsaKeyPair);
        if (walletRsaKeyPair != null) perCardWalletRsaKeyPairs.put(key, walletRsaKeyPair);
        if (activePinSalt != null && activePinSalt.length == 16) perCardPinSalts.put(key, activePinSalt);
        if (activePinHash != null && activePinHash.length == 32) perCardPinHashes.put(key, activePinHash);
        if (activeAesKey != null && activeAesKey.length == 16) perCardAesKeys.put(key, activeAesKey);
        perCardPinTries.put(key, pinTriesRemaining);
        perCardAdminLocked.put(key, adminLocked);
        perCardPukTries.put(key, pukTriesRemaining);
        if (activeWalletPinSalt != null && activeWalletPinSalt.length == 16) {
            perCardWalletPinSalts.put(key, activeWalletPinSalt);
        }
        if (activeWalletPinHash != null && activeWalletPinHash.length == 32) {
            perCardWalletPinHashes.put(key, activeWalletPinHash);
        }
        perCardWalletPinTries.put(key, walletPinTries);
        perCardWalletAdminLocked.put(key, walletAdminLocked);
        perCardWalletPukTries.put(key, walletPukTries);
        perCardActivityLogs.put(key, Arrays.copyOf(activityLogs, activityLogs.length));
        perCardLogHead.put(key, logHead & 0xFF);
        perCardLogCount.put(key, logCount & 0xFF);
        persistCardEepromToDisk(key);
    }

    private void reloadActivityLogsForKey(String key) {
        byte[] saved = key != null ? perCardActivityLogs.get(key) : null;
        if (saved != null && saved.length == activityLogs.length) {
            System.arraycopy(saved, 0, activityLogs, 0, activityLogs.length);
            logHead = (byte) Math.max(0, Math.min(9, perCardLogHead.getOrDefault(key, 0)));
            logCount = (byte) Math.max(0, Math.min(10, perCardLogCount.getOrDefault(key, 0)));
        } else {
            Arrays.fill(activityLogs, (byte) 0);
            logHead = 0;
            logCount = 0;
        }
    }

    /** Switches to the RSA key pairs and per-card PIN salts of the mounted card, loading EEPROM from disk if present. */
    void useKeyPairOfActiveCard() {
        if (activeCardId == null || activeCardId.trim().isEmpty()) return;
        String key = activeCardId.trim().toUpperCase(Locale.ROOT);
        loadCardEepromFromDiskIfPresent(key);
        KeyPair cachedKp = perCardRsaKeyPairs.computeIfAbsent(key, k -> {
            try {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(1024);
                return kpg.generateKeyPair();
            } catch (Exception e) {
                return rsaKeyPair;
            }
        });
        if (cachedKp != null) this.rsaKeyPair = cachedKp;

        KeyPair cachedWalletKp = perCardWalletRsaKeyPairs.computeIfAbsent(key, k -> {
            try {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(1024);
                return kpg.generateKeyPair();
            } catch (Exception e) {
                return walletRsaKeyPair;
            }
        });
        if (cachedWalletKp != null) this.walletRsaKeyPair = cachedWalletKp;

        this.activePinSalt = perCardPinSalts.computeIfAbsent(key, k -> {
            byte[] salt = new byte[16];
            BridgeServer.SECURE_RANDOM.nextBytes(salt);
            return salt;
        });
        this.activeWalletPinSalt = perCardWalletPinSalts.computeIfAbsent(key, k -> {
            byte[] salt = new byte[16];
            BridgeServer.SECURE_RANDOM.nextBytes(salt);
            return salt;
        });
    }

    void loadSnapshot(String cardId, String infoUtf8, String pin) {
        boolean sameCard = cardId != null && cardId.equalsIgnoreCase(this.activeCardId);
        boolean wasEphemeral = this.ephemeralIssuance;
        if (!sameCard && !wasEphemeral) {
            persistAvatarIfNeeded();
            saveCurrentCardRuntimeState();
        }
        this.ephemeralIssuance = false;
        this.adminSessionValidated = false;
        this.walletAdminSessionValidated = false;
        this.pinValidated = false;
        this.walletPinValidated = false;
        this.activeCardId = cardId;
        String key = cardId != null ? cardId.trim().toUpperCase(Locale.ROOT) : "";
        useKeyPairOfActiveCard();
        reloadActivityLogsForKey(key);
        this.activeInfoUtf8 = infoUtf8;
        // Read before the runtime state of this card is saved again below, which rewrites its EEPROM file
        byte[] storedProfile = storedProfileInEeprom(cardId);
        boolean explicitPin = pin != null && !pin.trim().isEmpty();
        boolean lockedInDb = (BridgeServer.dbInitialized && DatabaseManager.isCardLocked(cardId))
                || (BridgeServer.dbInitialized && "EXPIRED".equalsIgnoreCase(DatabaseManager.getCardStatus(cardId)));
        if (sameCard && !wasEphemeral && !explicitPin && perCardPinHashes.containsKey(key)) {
            this.activePinHash = perCardPinHashes.get(key);
            this.activeAesKey = perCardAesKeys.get(key);
            if (perCardWalletPinHashes.containsKey(key)) {
                this.activeWalletPinHash = perCardWalletPinHashes.get(key);
            }
            if (lockedInDb) {
                this.adminLocked = counterLocked(key, true);
                this.pinTriesRemaining = 0;
            }
        } else {
            String fallbackPin = explicitPin ? pin.trim()
                    : (BridgeServer.dbInitialized ? DatabaseManager.getCardDefaultPin(cardId) : "123456");
            // The profile below is encrypted again with this card's own data key, or a new one
            this.activeAesKey = perCardAesKeys.containsKey(key) ? perCardAesKeys.get(key) : newDataKey();
            if (explicitPin) {
                setActiveCampusPin(fallbackPin);
                setActiveWalletPin(fallbackPin);
            } else if (perCardPinHashes.containsKey(key) && perCardAesKeys.containsKey(key)) {
                this.activePinHash = perCardPinHashes.get(key);
                this.activeAesKey = perCardAesKeys.get(key);
            } else {
                setActiveCampusPin(fallbackPin);
            }
            if (!explicitPin && perCardWalletPinHashes.containsKey(key)) {
                this.activeWalletPinHash = perCardWalletPinHashes.get(key);
            } else if (!explicitPin) {
                setActiveWalletPin(fallbackPin);
            }
            this.pukTriesRemaining = perCardPukTries.getOrDefault(key, 5);
            this.adminLocked = BridgeServer.dbInitialized ? counterLocked(key, lockedInDb) : perCardAdminLocked.getOrDefault(key, false);
            this.pinTriesRemaining = (this.adminLocked || lockedInDb) ? 0 : perCardPinTries.getOrDefault(key, 3);
            this.walletPukTries = perCardWalletPukTries.getOrDefault(key, 5);
            this.walletAdminLocked = counterLocked(key, lockedInDb) || perCardWalletAdminLocked.getOrDefault(key, false);
            this.walletPinTries = this.walletAdminLocked ? 0 : perCardWalletPinTries.getOrDefault(key, 3);
            saveCurrentCardRuntimeState();
        }
        // A real card keeps its stored ciphertext across power cycles; only a changed profile gets a new IV
        if (!keepStoredProfile(cardId, infoUtf8, storedProfile)) {
            encryptAndStoreInfo(infoUtf8.getBytes(StandardCharsets.UTF_8));
        }
        if (!sameCard || this.avatarLength == 0) {
            reloadAvatarFromDatabase();
        }
        reloadWalletBalanceFromDatabase();
        reloadBorrowedBooksFromDatabase();
        reloadAcademicStatusFromDatabase();
        BridgeServer.syncVirtualCardPublicKeyToDb(false);
        BridgeServer.syncVirtualWalletPublicKeyToDb(false);
    }

    void reloadAcademicStatusFromDatabase() {
        if (!BridgeServer.dbInitialized || activeCardId == null || activeCardId.trim().isEmpty()) {
            return;
        }
        int[] flags = DatabaseManager.getCardAcademicFlags(activeCardId);
        if (flags != null && flags.length >= 2) {
            this.trainingScore = (short) Math.max(0, Math.min(100, flags[0]));
            this.attendanceCount = (short) Math.max(0, flags[1]);
        }
    }

    void loadBlankForIssuance(String cardId, String infoUtf8, String pin, boolean preserveExistingAssets) {
        boolean sameCard = cardId != null && cardId.equalsIgnoreCase(this.activeCardId);
        if (!sameCard && !this.ephemeralIssuance) {
            persistAvatarIfNeeded();
            saveCurrentCardRuntimeState();
        }
        this.ephemeralIssuance = true;
        this.walletAppletSelected = false;
        this.activeCardId = cardId;
        this.activeInfoUtf8 = infoUtf8;
        String initPin = (pin != null && !pin.isEmpty()) ? pin : "123456";
        this.activePinSalt = new byte[16];
        BridgeServer.SECURE_RANDOM.nextBytes(this.activePinSalt);
        this.activeWalletPinSalt = new byte[16];
        BridgeServer.SECURE_RANDOM.nextBytes(this.activeWalletPinSalt);
        this.activeAesKey = newDataKey();
        setActiveCampusPin(initPin);
        setActiveWalletPin(initPin);
        this.adminLocked = false;
        this.walletAdminLocked = false;
        this.pinTriesRemaining = 3;
        this.walletPinTries = 3;
        this.pukTriesRemaining = 5;
        this.walletPukTries = 5;
        this.pinValidated = false;
        this.adminSessionValidated = false;
        this.walletPinValidated = false;
        this.walletAdminSessionValidated = false;
        this.avatarDirty = false;
        encryptAndStoreInfo(infoUtf8.getBytes(StandardCharsets.UTF_8));
        if (preserveExistingAssets) {
            if (!sameCard || this.avatarLength == 0) {
                reloadAvatarFromDatabase();
            }
            reloadWalletBalanceFromDatabase();
            reloadBorrowedBooksFromDatabase();
            reloadActivityLogsForKey(cardId != null ? cardId.trim().toUpperCase(Locale.ROOT) : "");
        } else {
            this.avatarLength = 0;
            this.walletBalance = 0;
            Arrays.fill(this.borrowedBooks, (short) 0);
            this.borrowedCount = 0;
            Arrays.fill(this.activityLogs, (byte) 0);
            this.logHead = 0;
            this.logCount = 0;
        }
    }

    void reloadWalletBalanceFromDatabase() {
        if (!BridgeServer.dbInitialized || activeCardId == null || activeCardId.trim().isEmpty()) {
            this.walletBalance = 0;
            return;
        }
        try {
            this.walletBalance = DatabaseManager.getCardWalletBalance(activeCardId);
        } catch (Exception ignored) {
        }
    }

    void reloadBorrowedBooksFromDatabase() {
        Arrays.fill(this.borrowedBooks, (short) 0);
        this.borrowedCount = 0;
        if (!BridgeServer.dbInitialized || activeCardId == null || activeCardId.trim().isEmpty()) {
            return;
        }
        try {
            List<Integer> codes = DatabaseManager.getBorrowedBookCodesForStudent(activeCardId);
            for (int i = 0; i < codes.size() && i < 5; i++) {
                this.borrowedBooks[i] = (short) (codes.get(i) & 0xFFFF);
                this.borrowedCount++;
            }
        } catch (Exception ignored) {
        }
    }

    void persistAvatarIfNeeded() {
        if (ephemeralIssuance || !avatarDirty || activeCardId == null || activeCardId.trim().isEmpty() || avatarLength <= 0) {
            return;
        }
        try {
            byte[] currentBytes = Arrays.copyOf(avatarBuffer, avatarLength);
            String b64 = Base64.getEncoder().encodeToString(currentBytes);
            boolean updated = DatabaseManager.saveCardAvatarBase64(activeCardId, b64);
            if (!updated) {
                BridgeServer.syncActiveCardInfoToDatabase();
                DatabaseManager.saveCardAvatarBase64(activeCardId, b64);
            }
            avatarDirty = false;
        } catch (Exception ignored) {
        }
    }

    void reloadAvatarFromDatabase() {
        this.avatarLength = 0;
        this.avatarDirty = false;
        if (!BridgeServer.dbInitialized || activeCardId == null || activeCardId.trim().isEmpty()) {
            return;
        }
        try {
            String b64 = DatabaseManager.getCardAvatarBase64(activeCardId);
            if (b64 != null && !b64.isEmpty()) {
                byte[] decoded = Base64.getDecoder().decode(b64);
                if (decoded.length > 0 && decoded.length <= avatarBuffer.length) {
                    System.arraycopy(decoded, 0, avatarBuffer, 0, decoded.length);
                    this.avatarLength = decoded.length;
                }
            }
        } catch (Exception ignored) {
        }
    }

    /**
     * Restores the persistent PUK lock state when a card is mounted on the virtual reader.
     */
    void applyLockState(boolean locked) {
        this.adminLocked = counterLocked(activeCardId == null ? "" : activeCardId.trim().toUpperCase(Locale.ROOT), locked);
        this.pinValidated = false;
        if (locked) {
            this.pinTriesRemaining = 0;
        }
        saveCurrentCardRuntimeState();
    }

    private void encryptAndStoreInfo(byte[] plain) {
        try {
            String utf8 = new String(plain, StandardCharsets.UTF_8).trim();
            if (utf8.contains("|")) {
                this.activeInfoUtf8 = utf8;
                String[] parts = utf8.split("\\|");
                if (parts.length > 0 && !parts[0].isEmpty()) {
                    String oldKey = activeKey();
                    this.activeCardId = parts[0];
                    moveChipSecretsTo(oldKey, activeKey());
                }
            }
            plainInfoLen = plain.length;
            int paddedLen = ((plain.length + 16) / 16) * 16;
            byte padVal = (byte) (paddedLen - plain.length);
            byte[] padded = Arrays.copyOf(plain, paddedLen);
            Arrays.fill(padded, plain.length, paddedLen, padVal);

            // Like the applet: IV[16] || AES-CBC(profile || padding), with a new random IV each time
            byte[] iv = new byte[16];
            BridgeServer.SECURE_RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, activeAesKeySpec(), new javax.crypto.spec.IvParameterSpec(iv));
            byte[] body = cipher.doFinal(padded);
            byte[] stored = Arrays.copyOf(iv, 16 + body.length);
            System.arraycopy(body, 0, stored, 16, body.length);
            encryptedInfo = stored;
        } catch (Exception ignored) {
        }
    }

    byte[] processApdu(byte[] apdu) {
        if (apdu == null || apdu.length < 4) {
            return swOnly(0x6F00);
        }
        int cla = apdu[0] & 0xFF;
        int ins = apdu[1] & 0xFF;
        int p1 = apdu[2] & 0xFF;
        int p2 = apdu[3] & 0xFF;
        int lc = (apdu.length > 4) ? (apdu[4] & 0xFF) : 0;
        byte[] cdata = (apdu.length >= 5 + lc && lc > 0)
                ? Arrays.copyOfRange(apdu, 5, 5 + lc)
                : new byte[0];

        if (cla == 0x00 && ins == 0xA4) {
            String aidHex = BridgeServer.bytesToHex(cdata);
            // Switching active applet resets PIN & Admin validation flags (Java Card CLEAR_ON_DESELECT)
            pinValidated = false;
            adminSessionValidated = false;
            walletPinValidated = false;
            walletAdminSessionValidated = false;
            walletCreditChallenge = null;
            if (WALLET_AID_HEX.equalsIgnoreCase(aidHex)) {
                walletAppletSelected = true;
                return withSw(new byte[]{
                        (byte) (walletAdminLocked ? 0 : walletPinTries),
                        (byte) (walletAdminLocked ? 0 : 1)
                }, 0x9000);
            }
            walletAppletSelected = false;
            return withSw(new byte[]{
                    (byte) (adminLocked ? 0 : pinTriesRemaining),
                    (byte) (plainInfoLen > 0 ? 1 : 0)
            }, 0x9000);
        }
        if (cla != 0x80) {
            return swOnly(0x6E00);
        }

        try {
            if (walletAppletSelected) {
                return processWalletAppletApdu(ins, p1, p2, cdata);
            }
            return processCampusAppletApdu(ins, p1, p2, cdata);
        } catch (Exception e) {
            return swOnly(0x6F00);
        }
    }

    private byte[] processWalletAppletApdu(int ins, int p1, int p2, byte[] cdata) throws Exception {
        switch (ins) {
            case 0x10: {
                if (walletAdminLocked || walletPinTries == 0) return swOnly(0x6983);
                if (cdata.length != BridgeServer.CARD_PIN_LENGTH) return swOnly(0x6700);
                String inputPin = new String(cdata, StandardCharsets.UTF_8);
                if (verifyWalletPin(inputPin)) {
                    walletPinTries = 3;
                    walletPinValidated = true;
                    walletTransactionAuthorized = true;
                    saveCurrentCardRuntimeState();
                    return swOnly(0x9000);
                } else {
                    walletPinTries--;
                    walletPinValidated = false;
                    // Like the applet: wrong PINs block the wallet PIN only; the counter lock stays off
                    saveCurrentCardRuntimeState();
                    return swOnly(walletPinTries == 0 ? 0x6983 : (0x63C0 | walletPinTries));
                }
            }
            case 0x11: {
                if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                if (cdata.length < 2) return swOnly(0x6700);
                int oldLen = cdata[0] & 0xFF;
                if (1 + oldLen >= cdata.length) return swOnly(0x6700);
                int newLen = cdata[1 + oldLen] & 0xFF;
                if (2 + oldLen + newLen != cdata.length || newLen != BridgeServer.CARD_PIN_LENGTH) return swOnly(0x6700);
                String oldPin = new String(cdata, 1, oldLen, StandardCharsets.UTF_8);
                if (!verifyWalletPin(oldPin)) {
                    walletPinValidated = false;
                    walletPinTries = Math.max(0, walletPinTries - 1);
                    if (walletPinTries == 0) {
                        walletAdminLocked = true;
                    }
                    saveCurrentCardRuntimeState();
                    return swOnly(walletPinTries == 0 ? 0x6983 : (0x63C0 | walletPinTries));
                }
                setActiveWalletPin(new String(cdata, 2 + oldLen, newLen, StandardCharsets.UTF_8));
                saveCurrentCardRuntimeState();
                return swOnly(0x9000);
            }
            case 0x12: {
                if (p1 != 0x00 && p1 != 0x01 && p1 != 0x03) {
                    return swOnly(0x6A86);
                }
                if (walletPukTries <= 0) {
                    walletAdminSessionValidated = false;
                    return swOnly(0x6984);
                }
                byte[] walletPukRecord = pukRecordOfActiveCard(perCardWalletPuk, "WALLET_PUK:");
                if (walletPukRecord == null) return swOnly(0x6985);
                // Like the applet: a wallet the counter locked cannot be reset by the student
                if (p1 == 0x03 && walletAdminLocked) return swOnly(0x6985);
                int walletPukLen = p1 == 0x03 ? 14 : 8;
                String puk = new String(cdata, 0, Math.min(8, cdata.length), StandardCharsets.UTF_8);
                if (cdata.length != walletPukLen || !pukMatches(walletPukRecord, "WALLET_PUK:", puk)) {
                    walletAdminSessionValidated = false;
                    walletPukTries = Math.max(0, walletPukTries - 1);
                    saveCurrentCardRuntimeState();
                    return swOnly(walletPukTries == 0 ? 0x6984 : (0x63C0 | walletPukTries));
                }
                walletPukTries = 5;
                walletAdminSessionValidated = false;
                if (p1 == 0x01) {
                    walletAdminLocked = true;
                    walletPinTries = 0;
                    walletPinValidated = false;
                } else {
                    String curStatus = DatabaseManager.getCardStatus(activeCardId);
                    if ("REVOKED".equals(curStatus)) {
                        return swOnly(0x6985);
                    }
                    if (p1 == 0x03) {
                        setActiveWalletPin(new String(cdata, 8, 6, StandardCharsets.UTF_8));
                    } else {
                        // Unblock keeps the student's own wallet PIN
                        walletAdminLocked = false;
                    }
                    walletPinTries = 3;
                    walletPinValidated = false;
                }
                saveCurrentCardRuntimeState();
                return swOnly(0x9000);
            }
            case 0x13: {
                if (p1 == 0x00) {
                    if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                    kpg.initialize(1024);
                    walletRsaKeyPair = kpg.generateKeyPair();
                    if (!ephemeralIssuance && activeCardId != null && !activeCardId.trim().isEmpty()) {
                        saveCurrentCardRuntimeState();
                    }
                    BridgeServer.syncVirtualWalletPublicKeyToDb(true);
                } else {
                    BridgeServer.syncVirtualWalletPublicKeyToDb(false);
                }
                RSAPublicKey pub = (RSAPublicKey) walletRsaKeyPair.getPublic();
                if (p1 == 0x02) {
                    return withSw(pub.getPublicExponent().toByteArray(), 0x9000);
                }
                return withSw(BridgeServer.extractRsaModulusBytes(pub), 0x9000);
            }
            case 0x16: {
                if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                String key = activeKey();
                if (p1 == 0x00) {
                    if (cdata.length != 8) return swOnly(0x6700);
                    if (pukRecordOfActiveCard(perCardWalletPuk, "WALLET_PUK:") != null) return swOnly(0x6985);
                    perCardWalletPuk.put(key, newPukRecord("WALLET_PUK:", new String(cdata, StandardCharsets.UTF_8)));
                } else if (p1 == 0x01) {
                    if (cdata.length != 128) return swOnly(0x6700);
                    if (perCardIssuerModulus.containsKey(key)) return swOnly(0x6985);
                    perCardIssuerModulus.put(key, cdata.clone());
                } else if (p1 == 0x02) {
                    if (cdata.length < 1 || cdata.length > 4) return swOnly(0x6700);
                    if (perCardIssuerExponent.containsKey(key)) return swOnly(0x6985);
                    perCardIssuerExponent.put(key, cdata.clone());
                } else {
                    return swOnly(0x6A86);
                }
                if (!ephemeralIssuance) persistCardEepromToDisk(key);
                return swOnly(0x9000);
            }
            case 0x43: {
                if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                String key = activeKey();
                if (!perCardIssuerModulus.containsKey(key) || !perCardIssuerExponent.containsKey(key)) {
                    return swOnly(0x6985);
                }
                walletCreditChallenge = new byte[8];
                BridgeServer.SECURE_RANDOM.nextBytes(walletCreditChallenge);
                return withSw(walletCreditChallenge.clone(), 0x9000);
            }
            case 0x33: {
                if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                bos.write(walletLogCount);
                for (int i = 0; i < walletLogCount; i++) {
                    int idx = (walletLogHead - 1 - i + 10) % 10;
                    bos.write(walletLogs, idx * 7, 7);
                }
                return withSw(bos.toByteArray(), 0x9000);
            }
            case 0x40:
                return handleWalletMutation(true, cdata);
            case 0x41:
                return handleWalletMutation(false, cdata);
            case 0x42: {
                if (!walletPinValidated || walletAdminLocked) return swOnly(0x6982);
                return withSw(new byte[]{
                        (byte) ((walletBalance >> 24) & 0xFF),
                        (byte) ((walletBalance >> 16) & 0xFF),
                        (byte) ((walletBalance >> 8) & 0xFF),
                        (byte) (walletBalance & 0xFF)
                }, 0x9000);
            }
            default:
                return swOnly(0x6D00);
        }
    }

    private byte[] processCampusAppletApdu(int ins, int p1, int p2, byte[] cdata) throws Exception {
        switch (ins) {
                case 0x10: {
                    if (adminLocked || pinTriesRemaining == 0) return swOnly(0x6983);
                    if (cdata.length != BridgeServer.CARD_PIN_LENGTH) return swOnly(0x6700);
                    String inputPin = new String(cdata, StandardCharsets.UTF_8);
                    if (verifyCampusPin(inputPin)) {
                        pinTriesRemaining = 3;
                        pinValidated = true;
                        saveCurrentCardRuntimeState();
                        return swOnly(0x9000);
                    } else {
                        pinTriesRemaining--;
                        pinValidated = false;
                        if (pinTriesRemaining == 0) {
                            // Like the applet: wrong PINs block the PIN only; the counter lock stays off
                            DatabaseManager.updateCardLockState(activeCardId, true);
                        }
                        saveCurrentCardRuntimeState();
                        return swOnly(pinTriesRemaining == 0 ? 0x6983 : (0x63C0 | pinTriesRemaining));
                    }
                }
                case 0x11: {
                    if (!pinValidated || adminLocked) return swOnly(0x6982);
                    if (cdata.length < 2) return swOnly(0x6700);
                    int oldLen = cdata[0] & 0xFF;
                    if (1 + oldLen >= cdata.length) return swOnly(0x6700);
                    byte newLen = cdata[1 + oldLen];
                    if (2 + oldLen + (newLen & 0xFF) != cdata.length
                            || newLen != BridgeServer.CARD_PIN_LENGTH) return swOnly(0x6700);
                    String oldPin = new String(cdata, 1, oldLen, StandardCharsets.UTF_8);
                    if (!verifyCampusPin(oldPin)) {
                        pinValidated = false;
                        pinTriesRemaining = Math.max(0, pinTriesRemaining - 1);
                        if (pinTriesRemaining == 0) {
                            DatabaseManager.updateCardLockState(activeCardId, true);
                        }
                        saveCurrentCardRuntimeState();
                        return swOnly(pinTriesRemaining == 0 ? 0x6983 : (0x63C0 | pinTriesRemaining));
                    }
                    // Only the PIN changes; the profile stays encrypted under the same data key, as on the chip
                    setActiveCampusPin(new String(cdata, 2 + oldLen, newLen, StandardCharsets.UTF_8));
                    saveCurrentCardRuntimeState();
                    return swOnly(0x9000);
                }
                case 0x12: {
                    if (p1 != 0x00 && p1 != 0x01 && p1 != 0x02 && p1 != 0x03) {
                        return swOnly(0x6A86);
                    }
                    if (pukTriesRemaining <= 0) {
                        adminSessionValidated = false;
                        return swOnly(0x6984);
                    }
                    byte[] campusPukRecord = pukRecordOfActiveCard(perCardCampusPuk, "CAMPUS_PUK:");
                    if (campusPukRecord == null) return swOnly(0x6985);
                    // Like the applet: a card the counter locked cannot be reset by the student
                    if (p1 == 0x03 && adminLocked) return swOnly(0x6985);
                    int campusPukLen = p1 == 0x03 ? 14 : 8;
                    String puk = new String(cdata, 0, Math.min(8, cdata.length), StandardCharsets.UTF_8);
                    if (cdata.length != campusPukLen || !pukMatches(campusPukRecord, "CAMPUS_PUK:", puk)) {
                        adminSessionValidated = false;
                        pukTriesRemaining = Math.max(0, pukTriesRemaining - 1);
                        saveCurrentCardRuntimeState();
                        return swOnly(pukTriesRemaining == 0 ? 0x6984 : (0x63C0 | pukTriesRemaining));
                    }
                    pukTriesRemaining = 5;
                    if (p1 == 0x02) {
                        String curStatus = DatabaseManager.getCardStatus(activeCardId);
                        if ("REVOKED".equals(curStatus)) {
                            return swOnly(0x6985);
                        }
                        adminSessionValidated = true;
                        saveCurrentCardRuntimeState();
                        return swOnly(0x9000);
                    }
                    adminSessionValidated = false;
                    if (p1 == 0x01) {
                        adminLocked = true;
                        pinTriesRemaining = 0;
                        pinValidated = false;
                        DatabaseManager.updateCardLockState(activeCardId, true);
                    } else {
                        String curStatus = DatabaseManager.getCardStatus(activeCardId);
                        if ("REVOKED".equals(curStatus)) {
                            return swOnly(0x6985);
                        }
                        pinTriesRemaining = 3;
                        pinValidated = false;
                        if (p1 == 0x03) {
                            setActiveCampusPin(new String(cdata, 8, 6, StandardCharsets.UTF_8));
                        } else {
                            // Unblock keeps the student's own PIN
                            adminLocked = false;
                            DatabaseManager.updateCardUnblockFromApdu(activeCardId);
                        }
                    }
                    saveCurrentCardRuntimeState();
                    return swOnly(0x9000);
                }
                case 0x16: {
                    if (!pinValidated || adminLocked) return swOnly(0x6982);
                    if (cdata.length != 8) return swOnly(0x6700);
                    if (pukRecordOfActiveCard(perCardCampusPuk, "CAMPUS_PUK:") != null) return swOnly(0x6985);
                    perCardCampusPuk.put(activeKey(), newPukRecord("CAMPUS_PUK:", new String(cdata, StandardCharsets.UTF_8)));
                    if (!ephemeralIssuance) persistCardEepromToDisk(activeKey());
                    return swOnly(0x9000);
                }
                case 0x13: {
                    if (p1 == 0x00) {
                        if (adminLocked || (!pinValidated && !adminSessionValidated)) return swOnly(0x6982);
                        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                        kpg.initialize(1024);
                        rsaKeyPair = kpg.generateKeyPair();
                        if (!ephemeralIssuance && activeCardId != null && !activeCardId.trim().isEmpty()) {
                            saveCurrentCardRuntimeState();
                        }
                        BridgeServer.syncVirtualCardPublicKeyToDb(true);
                    } else {
                        BridgeServer.syncVirtualCardPublicKeyToDb(false);
                    }
                    RSAPublicKey pub = (RSAPublicKey) rsaKeyPair.getPublic();
                    if (p1 == 0x02) {
                        return withSw(pub.getPublicExponent().toByteArray(), 0x9000);
                    }
                    return withSw(BridgeServer.extractRsaModulusBytes(pub), 0x9000);
                }
                case 0x14: {
                    // Like the applet: a card the counter locked does not sign. A card locked by wrong PINs still
                    // proves itself for the forgotten-PIN flow; the server refuses its login by its status.
                    if (adminLocked) return swOnly(0x6983);
                    if (cdata.length < 16) return swOnly(0x6700);
                    if (cdata.length > 16 && !pinValidated) return swOnly(0x6982);
                    Signature sig = Signature.getInstance("SHA1withRSA");
                    sig.initSign(rsaKeyPair.getPrivate());
                    sig.update(cdata);
                    return withSw(sig.sign(), 0x9000);
                }
                case 0x15: {
                    if (!pinValidated || adminLocked) return swOnly(0x6982);
                    if (cdata.length != 128) return swOnly(0x6700);
                    try {
                        Cipher rsaDec = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                        rsaDec.init(Cipher.DECRYPT_MODE, rsaKeyPair.getPrivate());
                        byte[] plain = rsaDec.doFinal(cdata);
                        return withSw(plain, 0x9000);
                    } catch (Exception e) {
                        return swOnly(0x6984);
                    }
                }
                case 0x20: {
                    if (adminLocked || (!pinValidated && !adminSessionValidated)) return swOnly(0x6982);
                    if (cdata.length == 0 || cdata.length > BridgeServer.MAX_PROFILE_BYTES) return swOnly(0x6700);
                    String mountedId = activeCardId;
                    encryptAndStoreInfo(cdata);
                    if (activeCardId.equalsIgnoreCase(mountedId)) {
                        saveCurrentCardRuntimeState();
                    }
                    BridgeServer.syncActiveCardInfoToDatabase();
                    BridgeServer.tapEventId = System.currentTimeMillis();
                    return swOnly(0x9000);
                }
                case 0x21: {
                    if (p1 == 0x01) {
                        // Only inside a PIN or PUK session, like the applet
                        if (!pinValidated && !adminSessionValidated) return swOnly(0x6982);
                        return withSw(encryptedInfo, 0x9000);
                    }
                    if (!pinValidated || adminLocked) return swOnly(0x6982);
                    Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
                    cipher.init(Cipher.DECRYPT_MODE, activeAesKeySpec(),
                            new javax.crypto.spec.IvParameterSpec(Arrays.copyOf(encryptedInfo, 16)));
                    byte[] dec = cipher.doFinal(encryptedInfo, 16, encryptedInfo.length - 16);
                    return withSw(Arrays.copyOf(dec, plainInfoLen), 0x9000);
                }
                case 0x22: {
                    if (adminLocked || (!pinValidated && !adminSessionValidated)) return swOnly(0x6982);
                    int offset = (p1 << 8) | p2;
                    if (offset + cdata.length <= avatarBuffer.length) {
                        System.arraycopy(cdata, 0, avatarBuffer, offset, cdata.length);
                        if (offset == 0 || offset + cdata.length > avatarLength) {
                            avatarLength = offset + cdata.length;
                        }
                        avatarDirty = true;
                        if (cdata.length < 240 || offset + cdata.length >= avatarBuffer.length) {
                            persistAvatarIfNeeded();
                        }
                    }
                    return swOnly(0x9000);
                }
                case 0x23: {
                    if (!pinValidated || adminLocked) return swOnly(0x6982);
                    int offset = (p1 << 8) | p2;
                    if (offset == 0) {
                        if (avatarDirty) {
                            persistAvatarIfNeeded();
                        }
                        if (avatarLength == 0) {
                            reloadAvatarFromDatabase();
                        }
                    }
                    if (offset >= avatarLength) return withSw(new byte[0], 0x9000);
                    int len = Math.min(240, avatarLength - offset);
                    return withSw(Arrays.copyOfRange(avatarBuffer, offset, offset + len), 0x9000);
                }
                case 0x30: {
                    if (!pinValidated || adminLocked) return swOnly(0x6982);
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    bos.write((trainingScore >> 8) & 0xFF);
                    bos.write(trainingScore & 0xFF);
                    bos.write((attendanceCount >> 8) & 0xFF);
                    bos.write(attendanceCount & 0xFF);
                    bos.write(0); // reserved
                    bos.write(borrowedCount);
                    for (int i = 0; i < borrowedCount; i++) {
                        bos.write((borrowedBooks[i] >> 8) & 0xFF);
                        bos.write(borrowedBooks[i] & 0xFF);
                    }
                    return withSw(bos.toByteArray(), 0x9000);
                }
                case 0x31:
                case 0x32: {
                    // A book loan or return needs only a usable card; attendance needs the PIN
                    if ((ins == 0x31 && p1 == 0x02) || ins == 0x32) {
                        if (adminLocked || pinTriesRemaining == 0) return swOnly(0x6983);
                    } else if (!pinValidated || adminLocked) {
                        return swOnly(0x6982);
                    }
                    if (cdata.length < 6) return swOnly(0x6700);

                    if (ins == 0x31 && p1 == 0x01) {
                        attendanceCount++;
                        if (trainingScore < 100) trainingScore++;
                        addLog((byte) 1, cdata);
                    } else if (ins == 0x31 && p1 == 0x02) {
                        if (borrowedCount >= 5) {
                            return swOnly(0x6A84);
                        }
                        short bookCode = (short) (((cdata[0] & 0xFF) << 8) | (cdata[1] & 0xFF));
                        for (int i = 0; i < borrowedCount; i++) {
                            if (borrowedBooks[i] == bookCode) {
                                return swOnly(0x6985);
                            }
                        }
                        borrowedBooks[borrowedCount++] = bookCode;
                        addLog((byte) 2, cdata);
                    } else if (ins == 0x32 && p1 == 0x01) {
                        short bookCode = (short) (((cdata[0] & 0xFF) << 8) | (cdata[1] & 0xFF));
                        int foundIdx = -1;
                        for (int i = 0; i < borrowedCount; i++) {
                            if (borrowedBooks[i] == bookCode) {
                                foundIdx = i;
                                break;
                            }
                        }
                        if (foundIdx < 0) {
                            return swOnly(0x6A83);
                        }
                        for (int i = foundIdx; i < borrowedCount - 1; i++) {
                            borrowedBooks[i] = borrowedBooks[i + 1];
                        }
                        borrowedBooks[borrowedCount - 1] = 0;
                        borrowedCount--;
                        addLog((byte) 3, cdata);
                    } else {
                        return swOnly(0x6A86);
                    }

                    Signature sig = Signature.getInstance("SHA1withRSA");
                    sig.initSign(rsaKeyPair.getPrivate());
                    sig.update(BridgeServer.receiptMessage(ins, p1, cdata));
                    byte[] sigBytes = sig.sign();
                    return withSw(sigBytes, 0x9000);
                }
                case 0x33: {
                    if (!pinValidated || adminLocked) return swOnly(0x6982);
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    bos.write(logCount);
                    for (int i = 0; i < logCount; i++) {
                        int idx = (logHead - 1 - i + 10) % 10;
                        bos.write(activityLogs, idx * 7, 7);
                    }
                    return withSw(bos.toByteArray(), 0x9000);
                }
                default:
                    return swOnly(0x6D00);
        }
    }

    private static final int MAX_WALLET_BALANCE = 50_000_000;

    private byte[] handleWalletMutation(boolean isCredit, byte[] cdata) throws Exception {
        if (!walletPinValidated || !walletTransactionAuthorized || walletAdminLocked) return swOnly(0x6982);
        String cardStatus = DatabaseManager.getCardStatus(activeCardId);
        if ("REVOKED".equals(cardStatus) || "EXPIRED".equals(cardStatus)) {
            return swOnly(0x6985);
        }
        if (isCredit) {
            // Only the issuer adds money: it signs the challenge of INS 0x43 with the amount and time
            if (cdata.length != 8 + 128) return swOnly(0x6700);
            byte[] challenge = walletCreditChallenge;
            walletCreditChallenge = null;
            if (challenge == null) return swOnly(0x6985);
            if (!issuerSigned(challenge, cdata)) return swOnly(0x6982);
        } else if (cdata.length < 8) {
            return swOnly(0x6700);
        }
        int amount = ((cdata[0] & 0xFF) << 24)
                | ((cdata[1] & 0xFF) << 16)
                | ((cdata[2] & 0xFF) << 8)
                | (cdata[3] & 0xFF);
        long ts = ((long) (cdata[4] & 0xFF) << 24)
                | ((long) (cdata[5] & 0xFF) << 16)
                | ((long) (cdata[6] & 0xFF) << 8)
                | (cdata[7] & 0xFF);
        if (ts <= 0) ts = System.currentTimeMillis() / 1000L;
        if (amount <= 0) return swOnly(0x6984);

        int balanceBefore = walletBalance;
        if (isCredit) {
            if ((long) walletBalance + amount > MAX_WALLET_BALANCE) return swOnly(0x6A84);
            walletBalance += amount;
        } else {
            if (walletBalance < amount) return swOnly(0x6985);
            walletBalance -= amount;
        }
        walletTransactionAuthorized = false;

        byte logCode = (byte) (isCredit ? 0x40 : 0x41);
        byte[] receiptPayload = BridgeServer.buildCanonicalWalletReceipt(logCode, amount, walletBalance, (int) ts);
        Signature sig = Signature.getInstance("SHA1withRSA");
        sig.initSign(walletRsaKeyPair.getPrivate());
        sig.update(receiptPayload);
        byte[] sigBytes = sig.sign();
        String sigHex = BridgeServer.bytesToHex(sigBytes);

        byte logType = (byte) (isCredit ? 5 : 6);
        addWalletLog(logType, new byte[]{0x00, logCode, receiptPayload[9], receiptPayload[10], receiptPayload[11], receiptPayload[12]});
        DatabaseManager.recordChipWalletMutation(
                activeCardId,
                isCredit ? "CREDIT" : "DEBIT",
                amount,
                walletBalance,
                ts,
                sigHex,
                balanceBefore
        );
        return withSw(sigBytes, 0x9000);
    }

    private boolean issuerSigned(byte[] challenge, byte[] cdata) {
        String key = activeKey();
        byte[] mod = perCardIssuerModulus.get(key);
        byte[] exp = perCardIssuerExponent.get(key);
        if (mod == null || exp == null) return false;
        try {
            PublicKey issuer = KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(new BigInteger(1, mod), new BigInteger(1, exp)));
            Signature sig = Signature.getInstance("SHA1withRSA");
            sig.initVerify(issuer);
            sig.update(challenge);
            sig.update(cdata, 0, 8);
            return sig.verify(Arrays.copyOfRange(cdata, 8, 8 + 128));
        } catch (Exception e) {
            return false;
        }
    }

    private void addWalletLog(byte type, byte[] cdata) {
        int pos = walletLogHead * 7;
        walletLogs[pos] = type;
        int copyLen = Math.min(6, cdata.length);
        System.arraycopy(cdata, 0, walletLogs, pos + 1, copyLen);
        walletLogHead = (byte) ((walletLogHead + 1) % 10);
        if (walletLogCount < 10) walletLogCount++;
    }

    private void addLog(byte type, byte[] cdata) {
        int pos = logHead * 7;
        activityLogs[pos] = type;
        int copyLen = Math.min(6, cdata.length);
        System.arraycopy(cdata, 0, activityLogs, pos + 1, copyLen);
        logHead = (byte) ((logHead + 1) % 10);
        if (logCount < 10) logCount++;
        saveCurrentCardRuntimeState();
    }

    private byte[] swOnly(int sw) {
        return new byte[]{(byte) ((sw >> 8) & 0xFF), (byte) (sw & 0xFF)};
    }

    private byte[] withSw(byte[] data, int sw) {
        byte[] res = Arrays.copyOf(data, data.length + 2);
        res[data.length] = (byte) ((sw >> 8) & 0xFF);
        res[data.length + 1] = (byte) (sw & 0xFF);
        return res;
    }
}
