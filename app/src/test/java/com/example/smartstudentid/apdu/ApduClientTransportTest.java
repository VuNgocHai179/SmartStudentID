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
    private final Supplier<String> realLocalSearch = ApduClient.localBridgeSearch;
    /** Host header under which the bridge sees the phone outside the class network, or null. */
    private volatile String vpnHost;
    private volatile String dropRequestsContaining;
    private volatile boolean readerEmpty;
    private volatile String statusJson = "{}";
    private volatile String verifyJson = "{}";
    /** Authorization header of each request, "" when it had none. */
    private final List<String> authHeaders = new CopyOnWriteArrayList<>();
    /** X-Pin-Session header of each request, "" when it had none; same order as requests. */
    private final List<String> pinSessions = new CopyOnWriteArrayList<>();
    /** A part of the command, then the card's answer to it. Other commands get 9000 without data. */
    private final Map<String, String> cardAnswers = new ConcurrentHashMap<>();
    /** Request line of each request, such as "POST /api/apdu HTTP/1.1". */
    private final List<String> requestLines = new CopyOnWriteArrayList<>();
    private final java.util.concurrent.Executor realLogoutRunner = ApduClient.logoutRunner;

    @Before
    public void startBridge() throws Exception {
        ApduClient.candidateBaseUrls = new String[0]; // a real bridge may be running on this PC
        ApduClient.bridgeSearch = () -> null;
        ApduClient.localBridgeSearch = () -> null;
        ApduClient.logoutRunner = Runnable::run; // the logout request is checked as soon as it is sent
        java.lang.reflect.Field token = ApduClient.class.getDeclaredField("studentToken");
        token.setAccessible(true);
        token.set(client, null); // the client is shared by every test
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
        ApduClient.localBridgeSearch = realLocalSearch;
        ApduClient.logoutRunner = realLogoutRunner;
    }

    @Test
    public void verifiedCardSessionIsSentWithEveryLaterRequest() {
        assertTrue(client.selectCampusApplet().isSuccess());
        assertEquals("", authHeaders.get(authHeaders.size() - 1));

        verifyJson = "{\"verified\":true,\"studentId\":\"CT1\",\"studentToken\":\"tok123\"}";
        assertTrue(client.verifyServerAuthChallenge("c1", "CT1", "00").isOk());
        authHeaders.clear();

        client.sendApdu((byte) 0x80, (byte) 0x30, (byte) 0, (byte) 0, null);
        client.fetchBooksFromServerDb();
        client.postJsonWithResult("/api/cards", "{}");

        assertFalse(authHeaders.isEmpty());
        for (String header : authHeaders) assertEquals("Bearer tok123", header);
    }

    @Test
    public void loggingOutStopsSendingTheStudentSession() {
        verifyJson = "{\"verified\":true,\"studentId\":\"CT1\",\"studentToken\":\"tok123\"}";
        assertTrue(client.verifyServerAuthChallenge("c1", "CT1", "00").isOk());

        client.clearStudentSession();
        authHeaders.clear();
        client.sendApdu((byte) 0x80, (byte) 0x30, (byte) 0, (byte) 0, null);
        client.fetchBooksFromServerDb();

        assertFalse(authHeaders.isEmpty());
        for (String header : authHeaders) assertEquals("", header);
    }

    @Test
    public void loggingOutEndsTheSessionOnTheBridgeAndWipesTheWalletPin() throws Exception {
        verifyJson = "{\"verified\":true,\"studentId\":\"CT1\",\"studentToken\":\"tok123\"}";
        assertTrue(client.verifyServerAuthChallenge("c1", "CT1", "00").isOk());
        client.setTransientWalletPin("246810");
        java.lang.reflect.Field f = ApduClient.class.getDeclaredField("transientWalletPin");
        f.setAccessible(true);
        char[] held = (char[]) f.get(client);
        requestLines.clear();
        authHeaders.clear();

        client.clearStudentSession();

        assertEquals(1, requestLines.size());
        assertTrue(requestLines.get(0), requestLines.get(0).startsWith("POST /api/auth/student-logout"));
        assertEquals("Bearer tok123", authHeaders.get(0));
        assertNull(client.getTransientWalletPin());
        assertEquals("\0\0\0\0\0\0", new String(held));
        // Edge: a second logout has no session left to end and sends nothing
        client.clearStudentSession();
        assertEquals(1, requestLines.size());
    }

    @Test
    public void forgottenPinRequestsCarryTheStudentScopeAndCode() {
        requestLines.clear();
        requests.clear();
        ApduClient.HttpJsonResult start = client.requestPinResetOtp("CT1", true);
        assertTrue(start.isOk());
        assertEquals("r1", start.extractString("resetId"));
        assertEquals("s***@example.com", start.extractString("maskedEmail"));
        assertEquals("", start.extractString("missing"));
        assertTrue(requestLines.get(0).startsWith("POST /api/student/pin-reset/start"));
        assertEquals("{\"studentId\":\"CT1\",\"scope\":\"WALLET\"}", requests.get(0));

        client.confirmPinReset("r1", "123456", "975310");
        assertTrue(requestLines.get(1).startsWith("POST /api/student/pin-reset/confirm"));
        assertEquals("{\"resetId\":\"r1\",\"otp\":\"123456\",\"newPin\":\"975310\"}", requests.get(1));
        // Edge: the campus scope and a quote in the id cannot break the JSON
        client.requestPinResetOtp("CT\"1", false);
        assertEquals("{\"studentId\":\"CT\\\"1\",\"scope\":\"CARD\"}", requests.get(2));
    }

    @Test
    public void emailChangeRequestsCarryThePinTheAddressAndTheCode() {
        requestLines.clear();
        requests.clear();
        client.startEmailChange("CT1", "975310", "moi@gmail.com");
        assertTrue(requestLines.get(0).startsWith("POST /api/student/email/start"));
        assertEquals("{\"studentId\":\"CT1\",\"pin\":\"975310\",\"email\":\"moi@gmail.com\"}", requests.get(0));
        client.confirmEmailChange("c1", "004215");
        assertTrue(requestLines.get(1).startsWith("POST /api/student/email/confirm"));
        assertEquals("{\"changeId\":\"c1\",\"otp\":\"004215\"}", requests.get(1));
        // Edge: a quote in the address cannot break the JSON
        client.startEmailChange("CT1", "975310", "a\"b@gmail.com");
        assertEquals("{\"studentId\":\"CT1\",\"pin\":\"975310\",\"email\":\"a\\\"b@gmail.com\"}", requests.get(2));
    }

    @Test
    public void walletTransactionTheBridgeDidNotStoreIsReported() {
        com.example.smartstudentid.model.WalletTransactionRecord tx = new com.example.smartstudentid.model.WalletTransactionRecord(
                "CT1", "CREDIT", 1000, 0, 1000, "REF-LOST", "Counter", "TopUp", 1L, "AB", true);
        dropRequestsContaining = "REF-LOST";
        assertFalse(client.syncWalletTransactionToServerDb(tx));
        // Edge: a stored transaction is reported as synced
        dropRequestsContaining = null;
        assertTrue(client.syncWalletTransactionToServerDb(tx));
        assertFalse(client.syncWalletTransactionToServerDb(null));
    }

    @Test
    public void theNextCardLoginAfterALogoutSendsOnlyItsOwnSession() {
        verifyJson = "{\"verified\":true,\"studentId\":\"CT1\",\"studentToken\":\"tok123\"}";
        client.verifyServerAuthChallenge("c1", "CT1", "00");
        client.clearStudentSession();
        client.clearStudentSession(); // a second logout is harmless

        verifyJson = "{\"verified\":true,\"studentId\":\"CT2\",\"studentToken\":\"tok456\"}";
        assertTrue(client.verifyServerAuthChallenge("c2", "CT2", "00").isOk());
        authHeaders.clear();
        client.fetchBooksFromServerDb();

        assertEquals("Bearer tok456", authHeaders.get(0));
    }

    @Test
    public void refusedCardGetsNoSession() {
        verifyJson = "{\"verified\":false,\"studentToken\":\"tok999\"}";
        client.verifyServerAuthChallenge("c1", "CT1", "00");
        authHeaders.clear();

        client.fetchBooksFromServerDb();

        assertEquals("", authHeaders.get(0));
        assertNull(ApduClient.studentTokenOf("{\"verified\":true}"));
        assertNull(ApduClient.studentTokenOf("{\"verified\":true,\"studentToken\":\" \"}"));
        assertNull(ApduClient.studentTokenOf("not json"));
        assertEquals("abc", ApduClient.studentTokenOf("{\"verified\":true,\"studentToken\":\"abc\"}"));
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
    public void lostTopUpClaimIsSentOnceAndTellsTheStudentToCheck() {
        dropRequestsContaining = "\"walletPin\":\"123456\"";

        ApduClient.HttpJsonResult res = client.postJsonWithResult("/api/wallet/topup-orders/claim", "{\"walletPin\":\"123456\"}");

        assertFalse(res.isOk());
        assertEquals(1, requestsContaining("\"walletPin\":\"123456\""));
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
        assertEquals(bridge, client.getServerBaseUrl());    }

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
    public void checkInRefusedOverTheVpnIsSentAgainOnTheClassWifi() {
        String vpn = client.getServerBaseUrl();
        String wifi = vpn.replace("127.0.0.1", "localhost");
        vpnHost = vpn.substring("http://".length());
        ApduClient.localBridgeSearch = () -> wifi;

        assertTrue(client.precheckAttendance("CT070301", 1, "OTP_CODE", "", "123456").isOk());
        assertEquals(wifi, client.getServerBaseUrl());
        assertEquals(2, requestsContaining("CT070301"));
        assertTrue(client.submitVerifiedAttendanceCheckIn("CT070301", 1, "OTP_CODE", "", "123456", 1, 1, "").isOk());
        assertEquals("the check-in goes straight to the class Wi-Fi", 3, requestsContaining("CT070301"));
    }

    @Test
    public void checkInFromHomeStaysRefused() {
        String vpn = client.getServerBaseUrl();
        vpnHost = vpn.substring("http://".length());

        assertEquals("NOT_ON_CLASS_NETWORK",
                client.precheckAttendance("CT070301", 1, "OTP_CODE", "", "123456").getErrorCode());
        ApduClient.localBridgeSearch = () -> vpn; // Edge: the same address again must not loop
        assertEquals("NOT_ON_CLASS_NETWORK",
                client.precheckAttendance("CT070301", 1, "OTP_CODE", "", "123456").getErrorCode());
        assertEquals(vpn, client.getServerBaseUrl());
        assertEquals(2, requestsContaining("CT070301"));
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
    public void phoneWaitsForACardTappedOnThePhoneNotOnTheCounter() {
        cardAnswers.put("\"action\":\"START\"", "{\"slot\":\"PHONE\",\"waiting\":true,\"tapEventId\":7}");
        long since = client.startPhoneCardWait("Diem danh INT1");
        assertEquals(7L, since);
        assertTrue(requestLines.stream().anyMatch(l -> l.contains("POST /api/card-wait")));
        assertTrue(requests.stream().anyMatch(r -> r.contains("\"slot\":\"PHONE\"") && r.contains("\"action\":\"START\"")
                && r.contains("\"purpose\":\"Diem danh INT1\"")));

        statusJson = "{\"tapEventId\":7,\"cardPresent\":true,\"cardSlot\":\"PHONE\"}";
        assertFalse("the card from before is not a new tap", client.phoneCardTappedSince(since));
        statusJson = "{\"tapEventId\":8,\"cardPresent\":true,\"cardSlot\":\"COUNTER\"}";
        assertFalse("a card on the library counter is not on the phone", client.phoneCardTappedSince(since));
        statusJson = "{\"tapEventId\":9,\"cardPresent\":true,\"cardSlot\":\"PHONE\"}";
        assertTrue(client.phoneCardTappedSince(since));
        statusJson = "{\"tapEventId\":3,\"cardPresent\":true,\"cardSlot\":\"PHYSICAL\"}";
        assertTrue("a PC/SC card answers the phone at once", client.phoneCardTappedSince(since));

        client.finishPhoneCardWait(true);
        assertTrue(requests.stream().anyMatch(r -> r.contains("\"slot\":\"PHONE\"") && r.contains("\"action\":\"DONE\"")));
        client.finishPhoneCardWait(false);
        assertTrue(requests.stream().anyMatch(r -> r.contains("\"action\":\"CANCEL\"")));
    }

    @Test
    public void noBridgeMeansNoWaitForACard() throws Exception {
        server.close();
        assertEquals(-1L, client.startPhoneCardWait("Vi"));
        assertFalse(client.phoneCardTappedSince(0L));
    }

    /** As when the app starts: it has not yet seen any tap from the bridge. */
    private void forgetLastTap() throws Exception {
        java.lang.reflect.Field f = ApduClient.class.getDeclaredField("lastSeenTapEventId");
        f.setAccessible(true);
        f.set(client, -1L);
    }

    @Test
    public void aCardAlreadyOnThePhoneWhenTheBridgeIsFirstFoundCountsAsATap() throws Exception {
        forgetLastTap();
        // Over a hotspot the app finds the PC a few seconds after start; a card dragged on before that must not be lost
        String info = "CT070301|An|01/01/2003|CT7C|CNTT";
        statusJson = "{\"tapEventId\":5,\"cardPresent\":true,\"cardSlot\":\"PHONE\",\"activeStudentInfo\":\"" + info + "\"}";
        assertTrue(client.pollBridgeCardTapEvent());
        assertFalse("the same tap is not reported twice", client.pollBridgeCardTapEvent());
    }

    @Test
    public void aCardOnTheCounterOrNoCardWhenTheBridgeIsFirstFoundIsNoTap() throws Exception {
        forgetLastTap();
        statusJson = "{\"tapEventId\":5,\"cardPresent\":true,\"cardSlot\":\"COUNTER\",\"activeStudentInfo\":\"CT070301|An|x|y|z\"}";
        assertFalse(client.pollBridgeCardTapEvent());
        forgetLastTap();
        statusJson = "{\"tapEventId\":5,\"cardPresent\":false,\"activeStudentInfo\":\"\"}";
        assertFalse(client.pollBridgeCardTapEvent());
    }

    @Test
    public void loginPollIgnoresACardTappedAtTheCounter() {
        String info = "CT070301|An|01/01/2003|CT7C|CNTT";
        statusJson = "{\"tapEventId\":5,\"cardPresent\":true,\"cardSlot\":\"PHONE\",\"activeStudentInfo\":\"" + info + "\"}";
        client.pollBridgeCardTapEvent();
        statusJson = "{\"tapEventId\":6,\"cardPresent\":true,\"cardSlot\":\"COUNTER\",\"activeStudentInfo\":\"" + info + "\"}";
        assertFalse(client.pollBridgeCardTapEvent());
        assertEquals("", client.getReaderStudentInfo());
        assertEquals(CardResponse.NO_CARD_MESSAGE, client.getReaderProblem());
        statusJson = "{\"tapEventId\":7,\"cardPresent\":true,\"cardSlot\":\"PHONE\",\"activeStudentInfo\":\"" + info + "\"}";
        assertTrue(client.pollBridgeCardTapEvent());
        assertEquals(info, client.getReaderStudentInfo());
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
    public void onlyTheSignCommandCarriesThePinSessionAndASelectEndsIt() {
        cardAnswers.put("80100000", "{\"data\":\"\",\"sw\":\"9000\",\"pinSession\":\"p1\"}");
        byte[] challenge = new byte[16];
        assertTrue(client.selectCampusApplet().isSuccess());
        client.sendApdu((byte) 0x80, (byte) 0x10, (byte) 0, (byte) 0, "123456".getBytes(StandardCharsets.UTF_8));
        client.sendApdu((byte) 0x80, (byte) 0x14, (byte) 0, (byte) 0, challenge);
        client.sendApdu((byte) 0x80, (byte) 0x30, (byte) 0, (byte) 0, null);
        assertEquals(java.util.Arrays.asList("", "", "p1", ""), pinSessions);

        // Edge: a SELECT ends the PIN session on the card, so its code is dropped
        pinSessions.clear();
        client.selectCampusApplet();
        client.sendApdu((byte) 0x80, (byte) 0x14, (byte) 0, (byte) 0, challenge);
        assertEquals(java.util.Arrays.asList("", ""), pinSessions);

        // Edge: so does a wrong PIN typed after a right one
        client.sendApdu((byte) 0x80, (byte) 0x10, (byte) 0, (byte) 0, "123456".getBytes(StandardCharsets.UTF_8));
        cardAnswers.put("80100000", "{\"data\":\"\",\"sw\":\"63C2\"}");
        client.sendApdu((byte) 0x80, (byte) 0x10, (byte) 0, (byte) 0, "000000".getBytes(StandardCharsets.UTF_8));
        pinSessions.clear();
        client.sendApdu((byte) 0x80, (byte) 0x14, (byte) 0, (byte) 0, challenge);
        assertEquals(java.util.Arrays.asList(""), pinSessions);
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

    @Test
    public void createLibraryReturnRequestSendsReturnKindAndBookCodes() {
        verifyJson = "{\"verified\":true,\"studentId\":\"CT1\",\"studentToken\":\"tok123\"}";
        assertTrue(client.verifyServerAuthChallenge("c1", "CT1", "00").isOk());
        requestLines.clear();
        requests.clear();
        authHeaders.clear();

        ApduClient.HttpJsonResult res = client.createLibraryReturnRequest(java.util.Arrays.asList(2817, 2818));

        assertTrue(res.isOk());
        assertEquals(1, requestLines.size());
        assertTrue(requestLines.get(0), requestLines.get(0).startsWith("POST /api/library/requests "));
        assertEquals("Bearer tok123", authHeaders.get(0));
        assertTrue(requests.get(0), requests.get(0).contains("\"kind\":\"RETURN\""));
        assertTrue(requests.get(0), requests.get(0).contains("\"bookCodes\":[2817,2818]"));
    }

    @Test
    public void finishingPhoneCardWaitClearsTheSelectedAppletSoTheNextActionVerifiesPinAgain() {
        client.selectCampusAppletWithPin("123456");
        requests.clear();
        client.ensureCampusAppletSelected("123456");
        assertEquals(0, requestsContaining("00A404000A" + ApduCommands.APPLET_AID_HEX));

        client.finishPhoneCardWait(true);
        requests.clear();
        client.ensureCampusAppletSelected("123456");

        assertEquals(1, requestsContaining("00A404000A" + ApduCommands.APPLET_AID_HEX));
        assertEquals(1, requestsContaining("8010000006" + hex("123456")));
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
                String auth = "";
                String host = "";
                String pinSession = "";
                String requestLine = in.readLine();
                for (String line = in.readLine(); line != null && !line.isEmpty(); line = in.readLine()) {
                    if (line.toLowerCase().startsWith("content-length:")) {
                        length = Integer.parseInt(line.substring(15).trim());
                    } else if (line.toLowerCase().startsWith("authorization:")) {
                        auth = line.substring(14).trim();
                    } else if (line.toLowerCase().startsWith("x-pin-session:")) {
                        pinSession = line.substring(14).trim();
                    } else if (line.toLowerCase().startsWith("host:")) {
                        host = line.substring(5).trim();
                    }
                }
                authHeaders.add(auth);
                requestLines.add(requestLine != null ? requestLine : "");
                char[] body = new char[length];
                int read = 0;
                while (read < length) read += in.read(body, read, length - read);
                String text = new String(body);
                pinSessions.add(pinSession);
                requests.add(text);
                String drop = dropRequestsContaining;
                if (drop != null && text.contains(drop)) continue;
                boolean noCard = readerEmpty && requestLine.contains("/api/apdu");
                String json = noCard ? "{\"errorCode\":\"NO_CARD\"}"
                        : requestLine.contains("/api/attendance/") ? (host.equals(vpnHost)
                                ? "{\"ok\":false,\"errorCode\":\"NOT_ON_CLASS_NETWORK\"}" : "{\"ok\":true}")
                        : requestLine.contains("/api/status") ? statusJson
                        : requestLine.contains("/api/student/pin-reset/start") ? "{\"ok\":true,\"resetId\":\"r1\",\"maskedEmail\":\"s***@example.com\"}"
                        : requestLine.contains("/api/auth/verify-challenge") ? verifyJson : cardAnswer(text);
                s.getOutputStream().write(("HTTP/1.1 " + (noCard ? "409 Conflict" : "200 OK")
                        + "\r\nConnection: close\r\nContent-Length: " + json.length()
                        + "\r\n\r\n" + json).getBytes(StandardCharsets.UTF_8));
            } catch (IOException ignored) {
            }
        }
    }
}
