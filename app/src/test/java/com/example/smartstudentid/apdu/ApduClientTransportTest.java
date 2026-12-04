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

    /** Runs on the offline card itself: a SELECT through the client could reach a real bridge on this PC. */
    @Test
    public void offlineCardAcceptsOnlySixDigitPins() {
        for (byte[] aid : new byte[][]{ApduCommands.APPLET_AID, ApduCommands.WALLET_APPLET_AID}) {
            ApduClient.LocalFallbackCardEngine card = new ApduClient.LocalFallbackCardEngine();
            assertTrue(offline(card, 0x00, 0xA4, 0x04, aid).endsWith("9000"));
            assertEquals("6700", offlinePin(card, 0x10, "1234"));
            assertEquals("6700", offlinePin(card, 0x10, "12345678"));
            assertEquals("63C2", offlinePin(card, 0x10, "000000"));
            assertEquals("9000", offlinePin(card, 0x10, "123456"));
            assertEquals("6700", offlinePin(card, 0x11, "\006123456\00512345"));
            assertEquals("6700", offlinePin(card, 0x11, "\006123456\0071234567"));
            assertEquals("9000", offlinePin(card, 0x11, "\006123456\006654321"));
            assertEquals("9000", offlinePin(card, 0x10, "654321"));
        }
    }

    private static String offlinePin(ApduClient.LocalFallbackCardEngine card, int ins, String data) {
        return offline(card, 0x80, ins, 0x00, data.getBytes(StandardCharsets.UTF_8));
    }

    private static String offline(ApduClient.LocalFallbackCardEngine card, int cla, int ins, int p1, byte[] data) {
        byte[] frame = new byte[5 + data.length];
        frame[0] = (byte) cla;
        frame[1] = (byte) ins;
        frame[2] = (byte) p1;
        frame[4] = (byte) data.length;
        System.arraycopy(data, 0, frame, 5, data.length);
        return ApduCommands.bytesToHexCompact(card.processApdu(frame));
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
