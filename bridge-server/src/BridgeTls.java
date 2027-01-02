import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.Base64;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * The certificate that proves to the phone that it talks to this bridge. It is made once and signed by itself: the app
 * gets a copy when it is built and trusts no other, so a new certificate means the app has to be built again.
 *
 * The app build runs this file on its own ("java BridgeTls.java <certificate file>"), so it uses no other class here.
 * "export <file>" and "import <file>" instead of the certificate file write and read a backup of the key.
 */
final class BridgeTls {

    static final File KEYSTORE_FILE = new File("bridge-server/data/bridge-tls.p12");
    private static final String ALIAS = "bridge";
    private static final int MIN_BACKUP_PASSWORD_LENGTH = 12;

    private BridgeTls() {
    }

    /** Writes the bridge's certificate, without its key, to the given file. */
    public static void main(String[] args) throws Exception {
        if (args.length == 2 && (args[0].equals("export") || args[0].equals("import"))) {
            backup(args[0].equals("export"), new File(args[1]));
            return;
        }
        String pem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(certificate(KEYSTORE_FILE).getEncoded())
                + "\n-----END CERTIFICATE-----\n";
        Files.write(new File(args[0]).toPath(), pem.getBytes(StandardCharsets.US_ASCII));
    }

    static SSLContext serverContext(File keystoreFile) throws Exception {
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(load(keystoreFile), password(keystoreFile));
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        return context;
    }

    static Certificate certificate(File keystoreFile) throws Exception {
        return load(keystoreFile).getCertificate(ALIAS);
    }

    /** A file that cannot be read is an error, not a reason for a new key: the installed apps know the old one. */
    private static KeyStore load(File keystoreFile) throws Exception {
        if (!keystoreFile.exists()) create(keystoreFile);
        return open(keystoreFile, password(keystoreFile));
    }

    private static KeyStore open(File file, char[] password) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(file)) {
            store.load(in, password);
        }
        if (!store.isKeyEntry(ALIAS)) throw new IOException("No bridge key in " + file);
        return store;
    }

    private static void create(File keystoreFile) throws Exception {
        Path dir = keystoreFile.getAbsoluteFile().getParentFile().toPath();
        Files.createDirectories(dir);
        Path work = Files.createTempDirectory(dir, "tls");
        Path made = work.resolve("new.p12");
        try {
            // The app checks the certificate itself, so the changing Wi-Fi address of this PC need not be in it
            ProcessBuilder command = new ProcessBuilder(System.getProperty("java.home") + "/bin/keytool", "-genkeypair",
                    "-alias", ALIAS, "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                    "-validity", "3650", "-dname", "CN=SmartStudentID Bridge",
                    "-ext", "SAN=dns:localhost,ip:127.0.0.1,ip:10.0.2.2",
                    "-storetype", "PKCS12", "-keystore", made.toString(), "-storepass:env", "BRIDGE_TLS_PASSWORD")
                    .redirectErrorStream(true);
            // Not on the command line, which other programs can see
            command.environment().put("BRIDGE_TLS_PASSWORD", new String(password(keystoreFile)));
            Process keytool = command.start();
            String output = new String(keytool.getInputStream().readAllBytes());
            if (keytool.waitFor() != 0) throw new IOException("keytool failed: " + output);
            Files.move(made, keystoreFile.toPath());
        } catch (FileAlreadyExistsException e) {
            // The app build and the bridge started together; the first certificate stays
        } finally {
            Files.deleteIfExists(made);
            Files.deleteIfExists(work);
        }
    }

    /** bridge-tls.p12 has its password in bridge-tls.pass, sealed by Windows. */
    private static File passwordFile(File keystoreFile) {
        return new File(keystoreFile.getPath().replaceFirst("\\.p12$", "") + ".pass");
    }

    /**
     * The password of the key file, made before the key. Only the Windows account that made it, on the same PC, can open
     * it again, so a copy of bridge-server/data does not give out the key.
     */
    private static char[] password(File keystoreFile) throws Exception {
        boolean keyExists = keystoreFile.exists();
        File file = passwordFile(keystoreFile);
        if (!file.exists()) {
            if (keyExists) {
                throw new IOException(keystoreFile + " has no password file " + file
                        + ". Put it back, or run: java bridge-server/src/BridgeTls.java import <key file>");
            }
            try {
                writePassword(file, newPassword());
            } catch (FileAlreadyExistsException e) {
                // The app build and the bridge started together; the first password stays
            }
        }
        byte[] sealed = Files.readAllBytes(file.toPath());
        try {
            return new String(windowsSeal("Unprotect", Base64.getDecoder().decode(sealed)), StandardCharsets.US_ASCII).toCharArray();
        } catch (IOException | IllegalArgumentException e) {
            throw new IOException(file + " does not open. It opens only on the PC and in the Windows account that made it: "
                    + e.getMessage(), e);
        }
    }

    private static char[] newPassword() {
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        return Base64.getEncoder().encodeToString(random).toCharArray();
    }

    private static void writePassword(File file, char[] password, StandardCopyOption... options) throws Exception {
        byte[] sealed = windowsSeal("Protect", new String(password).getBytes(StandardCharsets.US_ASCII));
        Path dir = file.getAbsoluteFile().getParentFile().toPath();
        Files.createDirectories(dir);
        Path made = Files.createTempFile(dir, "tls", ".pass");
        try {
            Files.write(made, Base64.getEncoder().encode(sealed));
            Files.move(made, file.toPath(), options);
        } finally {
            Files.deleteIfExists(made);
        }
    }

    /** Protect or Unprotect of the Windows data protection API (DPAPI), for the current account. Java has no call for it. */
    private static byte[] windowsSeal(String method, byte[] data) throws Exception {
        Process powershell = new ProcessBuilder(
                System.getenv("SystemRoot") + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; "
                        + "[void][Reflection.Assembly]::LoadWithPartialName('System.Security'); "
                        + "$data = [Convert]::FromBase64String([Console]::In.ReadLine()); "
                        + "[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::" + method
                        + "($data, $null, 'CurrentUser'))")
                .redirectErrorStream(true).start();
        try (OutputStream in = powershell.getOutputStream()) {
            in.write((Base64.getEncoder().encodeToString(data) + "\n").getBytes(StandardCharsets.US_ASCII));
        }
        String output = new String(powershell.getInputStream().readAllBytes()).trim();
        if (powershell.waitFor() != 0) throw new IOException("Windows " + method + " failed: " + output);
        return Base64.getDecoder().decode(output);
    }

    /** Copies the key and its certificate to a new file under a password of the user's own, for another PC or a new Windows. */
    static void exportKey(File keystoreFile, File backup, char[] password) throws Exception {
        if (!keystoreFile.exists()) throw new IOException("No key to export: " + keystoreFile);
        copyKey(load(keystoreFile), password(keystoreFile), backup, password);
    }

    /** Takes over the key of a backup, so the installed apps still know this bridge. Another key already here is kept. */
    static void importKey(File backup, char[] password, File keystoreFile) throws Exception {
        KeyStore store = open(backup, password);
        boolean itself = keystoreFile.exists() && Files.isSameFile(backup.toPath(), keystoreFile.toPath());
        if (keystoreFile.exists() && !itself) {
            throw new IOException(keystoreFile + " is already there. Move it and its .pass file away first");
        }
        char[] own = newPassword();
        writePassword(passwordFile(keystoreFile), own, StandardCopyOption.REPLACE_EXISTING);
        copyKey(store, password, keystoreFile, own, itself ? new StandardCopyOption[]{StandardCopyOption.REPLACE_EXISTING}
                : new StandardCopyOption[0]);
    }

    private static void copyKey(KeyStore from, char[] password, File to, char[] newPassword, StandardCopyOption... options)
            throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry(ALIAS, from.getKey(ALIAS, password), newPassword, from.getCertificateChain(ALIAS));
        Path dir = to.getAbsoluteFile().getParentFile().toPath();
        Files.createDirectories(dir);
        Path made = Files.createTempFile(dir, "tls", ".p12");
        try {
            try (OutputStream out = Files.newOutputStream(made)) {
                store.store(out, newPassword);
            }
            Files.move(made, to.toPath(), options);
        } finally {
            Files.deleteIfExists(made);
        }
    }

    private static void backup(boolean export, File file) throws Exception {
        java.io.Console console = System.console();
        if (console == null) throw new IOException("Run this in a terminal: it asks for the password of the backup");
        char[] password = console.readPassword("Password of %s: ", file);
        if (password == null) return;
        if (export) {
            if (password.length < MIN_BACKUP_PASSWORD_LENGTH) {
                throw new IOException("The password needs at least " + MIN_BACKUP_PASSWORD_LENGTH + " characters");
            }
            if (!Arrays.equals(password, console.readPassword("Again: "))) throw new IOException("The two passwords differ");
            exportKey(KEYSTORE_FILE, file, password);
        } else {
            importKey(file, password, KEYSTORE_FILE);
        }
        System.out.println((export ? "Exported to " : "Imported from ") + file);
    }
}
