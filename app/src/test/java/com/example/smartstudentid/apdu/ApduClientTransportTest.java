package com.example.smartstudentid.apdu;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.example.smartstudentid.security.RsaCardVerifier;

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
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;

/** Only a card answers a command: a lost one is not sent again, and an empty or missing reader is reported. */
public class ApduClientTransportTest {

    private final List<String> requests = new CopyOnWriteArrayList<>();
    private final ApduClient client = ApduClient.getInstance();
    private ServerSocket server;
    private final String[] knownBridges = ApduClient.candidateBaseUrls;
    private final Supplier<String> realSearch = ApduClient.bridgeSearch;
    private volatile String dropRequestsContaining;
    private volatile boolean readerEmpty;
    private volatile String statusJson = "{}";
    /** A part of the command, then the card's answer to it. Other commands get 9000 without data. */
    private final Map<String, String> cardAnswers = new ConcurrentHashMap<>();

    @Before
    public void startBridge() throws Exception {
        ApduClient.candidateBaseUrls = new String[0]; // a real bridge may be running on this PC
        ApduClient.bridgeSearch = () -> null;
        server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(this::serve);
        t.setDaemon(true);
        t.start();
        client.setServerBaseUrl("http://127.0.0.1:" + server.getLocalPort());
    }

    @After
    public void stopBridge() throws Exception {
        server.close();
        ApduClient.candidateBaseUrls = knownBridges;
        ApduClient.bridgeSearch = realSearch;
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

    @Test
    public void withoutABridgeNoCommandIsAnswered() throws Exception {
        server.close();

        CardResponse select = client.selectCampusApplet();
        CardResponse pin = client.sendApdu((byte) 0x80, (byte) 0x10, (byte) 0, (byte) 0, "123456".getBytes());

        for (CardResponse resp : new CardResponse[]{select, pin}) {
            assertFalse(resp.isSuccess());
            assertEquals(0, resp.getData().length);
            assertEquals(CardResponse.NO_READER_MESSAGE, resp.connectionError());
            assertFalse("the command did not run", resp.isResultUnknown());
        }
    }

    @Test
    public void bridgeAtANewAddressIsFoundByEveryKindOfRequest() throws Exception {
        String bridge = client.getServerBaseUrl();
        ServerSocket closed = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        String oldAddress = "http://127.0.0.1:" + closed.getLocalPort();
        closed.close();
        ApduClient.bridgeSearch = () -> bridge;

        client.setServerBaseUrl(oldAddress);
        assertTrue(client.selectCampusApplet().isSuccess());
        assertEquals(bridge, client.getServerBaseUrl());

        client.setServerBaseUrl(oldAddress);
        assertTrue(client.postJsonWithResult("/api/cards", "{}").isOk());
        assertEquals(bridge, client.getServerBaseUrl());

        client.setServerBaseUrl(oldAddress);
        assertEquals(1, client.fetchBridgeApiVersion());
        assertEquals(bridge, client.getServerBaseUrl());

        client.setServerBaseUrl(oldAddress);
        client.precheckAttendance("CT070301", 1, "OTP", "", "123456");
        assertEquals(bridge, client.getServerBaseUrl());

        client.setServerBaseUrl(oldAddress);
        client.authenticateAdmin("admin", "secret");
        assertEquals(bridge, client.getServerBaseUrl());
    }

    @Test
    public void lostCheckInIsNotSentAgainToTheSamePcAtAnotherAddress() {
        statusJson = "{\"applets\":[\"SmartCampusApplet\"]}";
        String sameBridge = client.getServerBaseUrl().replace("127.0.0.1", "localhost");
        ApduClient.bridgeSearch = () -> sameBridge;
        dropRequestsContaining = "CT070301";

        client.submitVerifiedAttendanceCheckIn("CT070301", 1, "OTP", "", "123456", 1, 1, "");

        long sent = requestsContaining("CT070301");
        dropRequestsContaining = null;
        assertFalse(sameBridge.equals(client.getServerBaseUrl()));
        assertEquals(1, sent);
    }

    @Test
    public void emptyReaderIsReportedAndThePinIsNotSent() {
        readerEmpty = true;

        assertEquals(CardResponse.NO_CARD_MESSAGE, client.selectCampusApplet().connectionError());
        client.ensureCampusAppletSelected("123456");
        CardResponse pin = client.sendApdu((byte) 0x80, (byte) 0x10, (byte) 0, (byte) 0, "123456".getBytes());

        assertEquals(CardResponse.NO_CARD_MESSAGE, pin.connectionError());
        assertEquals(0, requestsContaining("8010"));
    }

    @Test
    public void cardTakenOutMidwayEndsTheSession() {
        assertTrue(client.selectCampusApplet().isSuccess());
        readerEmpty = true;
        CardResponse resp = client.sendApdu((byte) 0x80, (byte) 0x30, (byte) 0, (byte) 0, null);
        assertEquals(CardResponse.NO_CARD_MESSAGE, resp.connectionError());
        assertNull("a lost avatar is not an empty one", client.downloadAvatarInChunks(false));

        readerEmpty = false;
        requests.clear();
        client.ensureCampusAppletSelected("123456");

        assertEquals(2, requests.size());
        assertTrue(requests.get(0).contains("00A40400"));
        assertTrue(requests.get(1).contains("80100000"));
    }

    @Test
    public void wrongPinIsTheCardsAnswerNotAConnectionError() {
        assertNull(new CardResponse(null, 0x63C2, 1, "", "").connectionError());
        assertEquals("sai PIN", new CardResponse(null, 0x63C2, 1, "", "").failureMessage("sai PIN"));
    }

    @Test
    public void pollNamesOnlyTheStudentWhoseCardIsOnTheReader() throws Exception {
        String info = "CT070301|An|01/01/2003|CT7C|CNTT";
        statusJson = "{\"tapEventId\":5,\"cardPresent\":true,\"activeStudentInfo\":\"" + info + "\"}";
        client.pollBridgeCardTapEvent();
        assertEquals(info, client.getReaderStudentInfo());
        assertNull(client.getReaderProblem());

        statusJson = "{\"tapEventId\":6,\"cardPresent\":true,\"activeStudentInfo\":\"\"}";
        assertTrue(client.pollBridgeCardTapEvent());
        assertEquals("", client.getReaderStudentInfo());
        assertTrue(client.getReaderProblem().contains("chưa được cấp"));

        statusJson = "{\"tapEventId\":6,\"cardPresent\":false,\"activeStudentInfo\":\"\"}";
        assertFalse(client.pollBridgeCardTapEvent());
        assertEquals(CardResponse.NO_CARD_MESSAGE, client.getReaderProblem());

        server.close();
        assertFalse(client.pollBridgeCardTapEvent());
        assertEquals(CardResponse.NO_READER_MESSAGE, client.getReaderProblem());
    }

    @Test
    public void cardLoginWithoutABridgeIsNotVerified() throws Exception {
        server.close();

        RsaCardVerifier.VerificationResult res = new RsaCardVerifier().performChallengeResponse("CT070318");

        assertFalse(res.isVerified());
        assertFalse(res.isServerVerified());
        assertEquals(CardResponse.NO_READER_MESSAGE, res.getMessage());
    }

    @Test
    public void changePinReportsAWrongOldPinAndCanBeRetried() {
        assertTrue(client.selectCampusApplet().isSuccess());
        cardAnswers.put("8010000006" + hex("111111"), "{\"data\":\"\",\"sw\":\"63C2\"}");

        CardResponse wrong = client.changeCampusPin("111111", "654321");

        assertEquals(2, wrong.getRemainingPinTries());
        assertEquals("one wrong PIN costs one try", 1, requestsContaining("80100000"));
        assertEquals(0, requestsContaining("80110000"));

        requests.clear();
        client.ensureCampusAppletSelected("123456");
        assertEquals("other screens unlock the card again", 1, requestsContaining("80100000"));

        requests.clear();
        assertTrue(client.changeCampusPin("123456", "654321").isSuccess());
        assertEquals(3, requests.size());
        assertTrue(requests.get(1).contains("8010000006" + hex("123456")));
        assertTrue(requests.get(2).contains("801100000E06" + hex("123456") + "06" + hex("654321")));
    }

    @Test
    public void changePinOfALockedCardOrWithoutACardSendsNoChange() {
        cardAnswers.put("80100000", "{\"data\":\"\",\"sw\":\"6983\"}");
        assertTrue(client.changeWalletPin("123456", "654321").isCardLocked());

        readerEmpty = true;
        assertEquals(CardResponse.NO_CARD_MESSAGE, client.changeCampusPin("123456", "654321").connectionError());
        assertEquals(0, requestsContaining("80110000"));
    }

    @Test
    public void openingTheAppAgainAndAgainDoesNotLockAWalletWithItsOwnPin() {
        cardAnswers.put("80100000", "{\"data\":\"\",\"sw\":\"63C2\"}");
        int triesLeft = 3;
        for (int start = 0; start < 4; start++) {
            cardAnswers.put(ApduCommands.WALLET_APPLET_AID_HEX, "{\"data\":\"0" + triesLeft + "01\",\"sw\":\"9000\"}");
            client.setTransientWalletPin(null);
            client.setAutoWalletPinSyncBlocked(false);
            client.openWalletWithKnownPin("123456");
            triesLeft = 3 - (int) requestsContaining("80100000");
            assertTrue(client.isAutoWalletPinSyncBlocked());
        }
        assertEquals(2, triesLeft);
    }

    @Test
    public void walletOpensWithTheCampusPinOfANewCardOrTheTypedWalletPin() {
        cardAnswers.put(ApduCommands.WALLET_APPLET_AID_HEX, "{\"data\":\"0301\",\"sw\":\"9000\"}");
        client.setTransientWalletPin(null);
        client.setAutoWalletPinSyncBlocked(false);
        assertTrue(client.openWalletWithKnownPin("123456").isSuccess());
        assertEquals("123456", client.getTransientWalletPin());

        cardAnswers.put(ApduCommands.WALLET_APPLET_AID_HEX, "{\"data\":\"0201\",\"sw\":\"9000\"}");
        client.setTransientWalletPin("222222");
        assertTrue(client.openWalletWithKnownPin("123456").isSuccess());
        assertEquals(1, requestsContaining("8010000006" + hex("222222")));
    }

    private static String hex(String text) {
        return ApduCommands.bytesToHexCompact(text.getBytes(StandardCharsets.UTF_8));
    }

    private String cardAnswer(String request) {
        return cardAnswers.entrySet().stream().filter(e -> request.contains(e.getKey())).map(Map.Entry::getValue)
                .findFirst().orElse("{\"data\":\"\",\"sw\":\"9000\"}");
    }

    private long requestsContaining(String text) {
        return requests.stream().filter(r -> r.contains(text)).count();
    }

    private void serve() {
        while (!server.isClosed()) {
            try (Socket s = server.accept()) {
                BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                int length = 0;
                String requestLine = in.readLine();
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
                boolean noCard = readerEmpty && requestLine.contains("/api/apdu");
                String json = noCard ? "{\"errorCode\":\"NO_CARD\"}"
                        : requestLine.contains("/api/status") ? statusJson : cardAnswer(text);
                s.getOutputStream().write(("HTTP/1.1 " + (noCard ? "409 Conflict" : "200 OK")
                        + "\r\nConnection: close\r\nContent-Length: " + json.length()
                        + "\r\n\r\n" + json).getBytes(StandardCharsets.UTF_8));
            } catch (IOException ignored) {
            }
        }
    }
}
