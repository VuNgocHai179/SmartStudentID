package com.example.smartstudentid.apdu;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/** The app sends PINs and sessions to the bridge it was built for, whatever its address, and to no other server. */
public class BridgeTrustTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();
    private final BridgeTrust bundled = BridgeTrust.current;
    private final String[] knownBridges = ApduClient.candidateBaseUrls;
    private final Supplier<String> realSearch = ApduClient.bridgeSearch;
    private final String realBaseUrl = ApduClient.getInstance().getServerBaseUrl();
    private final List<ServerSocket> servers = new ArrayList<>();
    /** Request lines that some server could read. */
    private final List<String> received = new CopyOnWriteArrayList<>();

    @Before
    public void stayOnThisServer() {
        ApduClient.candidateBaseUrls = new String[0];
        ApduClient.bridgeSearch = () -> null;
    }

    @After
    public void restore() throws Exception {
        for (ServerSocket server : servers) server.close();
        BridgeTrust.current = bundled;
        ApduClient.candidateBaseUrls = knownBridges;
        ApduClient.bridgeSearch = realSearch;
        ApduClient.getInstance().setServerBaseUrl(realBaseUrl);
    }

    @Test
    public void theBridgeIsKnownByItsCertificateAtAnyAddress() throws Exception {
        // The certificate names another host, as the PC's address on a new Wi-Fi is not in it either
        KeyStore bridge = newKey("bridge");
        trust(bridge);
        String url = serve(bridge);

        assertTrue(BridgeFinder.isBridge(url));
        ApduClient.getInstance().setServerBaseUrl(url);
        assertTrue(ApduClient.getInstance().postJsonWithResult("/api/cards", "{}").isOk());
        assertTrue(BridgeTrust.isBridgeCertificate(bridge.getCertificate("k").getEncoded()));
    }

    @Test
    public void aServerWithAnotherCertificateGetsNothing() throws Exception {
        trust(newKey("bridge"));
        KeyStore impostor = newKey("bridge"); // same name, other key
        String url = serve(impostor);

        assertFalse(BridgeFinder.isBridge(url));
        ApduClient client = ApduClient.getInstance();
        client.setServerBaseUrl(url);
        assertFalse(client.selectCampusApplet().isSuccess());
        client.sendApdu((byte) 0x80, (byte) 0x10, (byte) 0, (byte) 0, "123456".getBytes());
        assertFalse(client.postJsonWithResult("/api/cards", "{}").isOk());
        assertEquals(-1, client.fetchBridgeApiVersion());
        assertEquals("nothing reached the impostor", 0, received.size());
        assertFalse(BridgeTrust.isBridgeCertificate(impostor.getCertificate("k").getEncoded()));
        assertFalse(BridgeTrust.isBridgeCertificate(null));
    }

    @Test
    public void anAppBuiltWithoutACertificateTrustsNoServer() throws Exception {
        KeyStore bridge = newKey("bridge");
        BridgeTrust.current = null;

        assertFalse(BridgeFinder.isBridge(serve(bridge)));
        assertFalse(BridgeTrust.isBridgeCertificate(bridge.getCertificate("k").getEncoded()));
        assertEquals(0, received.size());
    }

    @Test
    public void theBuildPutsTheCertificateInTheApp() {
        assertNotNull(bundled);
    }

    private static void trust(KeyStore bridge) throws Exception {
        String pem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder().encodeToString(bridge.getCertificate("k").getEncoded())
                + "\n-----END CERTIFICATE-----\n";
        BridgeTrust.current = new BridgeTrust(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
    }

    private KeyStore newKey(String name) throws Exception {
        File file = new File(folder.newFolder(), "k.p12");
        Process keytool = new ProcessBuilder(System.getProperty("java.home") + "/bin/keytool", "-genkeypair",
                "-alias", "k", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=" + name, "-storetype", "PKCS12",
                "-keystore", file.getPath(), "-storepass", "test-only").redirectErrorStream(true).start();
        byte[] output = new byte[8192];
        int length = Math.max(0, keytool.getInputStream().read(output));
        assertEquals(new String(output, 0, length), 0, keytool.waitFor());
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(file)) {
            store.load(in, "test-only".toCharArray());
        }
        return store;
    }

    private String serve(KeyStore key) throws Exception {
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(key, "test-only".toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        ServerSocket server = context.getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        servers.add(server);
        String json = "{\"applets\":[\"SmartCampusApplet\"]}";
        Thread t = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket s = server.accept()) {
                    BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                    String line = in.readLine();
                    if (line == null) continue;
                    received.add(line);
                    int length = 0;
                    for (line = in.readLine(); line != null && !line.isEmpty(); line = in.readLine()) {
                        if (line.toLowerCase().startsWith("content-length:")) length = Integer.parseInt(line.substring(15).trim());
                    }
                    for (int i = 0; i < length; i++) in.read();
                    s.getOutputStream().write(("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + json.length()
                            + "\r\n\r\n" + json).getBytes(StandardCharsets.UTF_8));
                } catch (IOException ignored) {
                }
            }
        });
        t.setDaemon(true);
        t.start();
        return "https://127.0.0.1:" + server.getLocalPort();
    }
}
