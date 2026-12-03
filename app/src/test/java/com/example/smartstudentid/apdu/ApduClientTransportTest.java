package com.example.smartstudentid.apdu;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** A command that may have reached the card must not be sent again or answered by the offline simulator. */
public class ApduClientTransportTest {

    private final List<String> requests = new CopyOnWriteArrayList<>();
    private final ApduClient client = ApduClient.getInstance();
    private ServerSocket server;
    private volatile String dropRequestsContaining;

    @Before
    public void startBridge() throws Exception {
        server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(this::serve);
        t.setDaemon(true);
        t.start();
        client.setServerBaseUrl("http://127.0.0.1:" + server.getLocalPort());
    }

    @After
    public void stopBridge() throws Exception {
        server.close();
    }

    @Test
    public void lostWalletDebitIsSentOnceAndNotReportedAsCardAnswer() {
        assertTrue(client.selectWalletApplet().isSuccess());
        dropRequestsContaining = "80410000";

        CardResponse resp = client.sendApdu((byte) 0x80, (byte) 0x41, (byte) 0, (byte) 0, new byte[8]);

        assertFalse(resp.isSuccess());
        assertEquals("0000", resp.getSwHex());
        assertEquals(1, requestsContaining("80410000"));
    }

    @Test
    public void commandAfterALostSessionSelectsTheAppletAgain() {
        assertTrue(client.selectWalletApplet().isSuccess());
        dropRequestsContaining = "80410000";
        client.sendApdu((byte) 0x80, (byte) 0x41, (byte) 0, (byte) 0, new byte[8]);
        dropRequestsContaining = null;
        requests.clear();

        client.sendApdu((byte) 0x80, (byte) 0x30, (byte) 0, (byte) 0, null);

        assertEquals(2, requests.size());
        assertTrue(requests.get(0).contains("00A40400"));
        assertTrue(requests.get(1).contains("80300000"));
    }

    @Test
    public void lostTopUpIsSentOnceAndTellsTheCashierToCheck() {
        dropRequestsContaining = "\"amount\":50000";

        ApduClient.HttpJsonResult res = client.postJsonWithResult("/api/cards/topup", "{\"amount\":50000}");

        assertFalse(res.isOk());
        assertEquals(1, requestsContaining("\"amount\":50000"));
        assertEquals("fallback was used", false, "fallback".equals(res.extractMessage("fallback")));
    }

    private long requestsContaining(String text) {
        return requests.stream().filter(r -> r.contains(text)).count();
    }

    private void serve() {
        while (!server.isClosed()) {
            try (Socket s = server.accept()) {
                BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                int length = 0;
                for (String line = in.readLine(); line != null && !line.isEmpty(); line = in.readLine()) {
                    if (line.toLowerCase().startsWith("content-length:")) {
                        length = Integer.parseInt(line.substring(15).trim());
                    }
                }
                char[] body = new char[length];
                int read = 0;
                while (read < length) read += in.read(body, read, length - read);
                String text = new String(body);
                requests.add(text);
                String drop = dropRequestsContaining;
                if (drop != null && text.contains(drop)) continue;
                String json = "{\"data\":\"\",\"sw\":\"9000\"}";
                s.getOutputStream().write(("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + json.length()
                        + "\r\n\r\n" + json).getBytes(StandardCharsets.UTF_8));
            } catch (IOException ignored) {
            }
        }
    }
}
