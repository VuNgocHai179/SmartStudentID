import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Base64;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * The certificate that proves to the phone that it talks to this bridge. It is made once and signed by itself: the app
 * gets a copy when it is built and trusts no other, so a new certificate means the app has to be built again.
 *
 * The app build runs this file on its own ("java BridgeTls.java <certificate file>"), so it uses no other class here.
 */
final class BridgeTls {

    static final File KEYSTORE_FILE = new File("bridge-server/data/bridge-tls.p12");
    private static final String ALIAS = "bridge";
    // PKCS12 needs a password. Whoever can read the file can read this too: what protects the key is the file itself.
    private static final char[] PASSWORD = "smartstudent-bridge".toCharArray();

    private BridgeTls() {
    }

    /** Writes the bridge's certificate, without its key, to the given file. */
    public static void main(String[] args) throws Exception {
        String pem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(certificate(KEYSTORE_FILE).getEncoded())
                + "\n-----END CERTIFICATE-----\n";
        Files.write(new File(args[0]).toPath(), pem.getBytes(StandardCharsets.US_ASCII));
    }

    static SSLContext serverContext(File keystoreFile) throws Exception {
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(load(keystoreFile), PASSWORD);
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
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(keystoreFile)) {
            store.load(in, PASSWORD);
        }
        if (!store.isKeyEntry(ALIAS)) throw new IOException("No bridge key in " + keystoreFile);
        return store;
    }

    private static void create(File keystoreFile) throws Exception {
        Path dir = keystoreFile.getAbsoluteFile().getParentFile().toPath();
        Files.createDirectories(dir);
        Path work = Files.createTempDirectory(dir, "tls");
        Path made = work.resolve("new.p12");
        try {
            // The app checks the certificate itself, so the changing Wi-Fi address of this PC need not be in it
            Process keytool = new ProcessBuilder(System.getProperty("java.home") + "/bin/keytool", "-genkeypair",
                    "-alias", ALIAS, "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                    "-validity", "3650", "-dname", "CN=SmartStudentID Bridge",
                    "-ext", "SAN=dns:localhost,ip:127.0.0.1,ip:10.0.2.2",
                    "-storetype", "PKCS12", "-keystore", made.toString(), "-storepass", new String(PASSWORD))
                    .redirectErrorStream(true).start();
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
}
