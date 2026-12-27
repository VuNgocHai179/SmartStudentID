package com.example.smartstudentid.apdu;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.After;
import org.junit.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;

public class BridgeFinderTest {

    private final List<ServerSocket> servers = new ArrayList<>();

    @After
    public void stopServers() throws Exception {
        for (ServerSocket server : servers) server.close();
    }

    @Test
    public void hotspotSubnetIncludesThePc() {
        List<String> hosts = BridgeFinder.hostsAround(new byte[]{10, (byte) 170, (byte) 183, 6}, 24);

        assertEquals(254, hosts.size());
        assertTrue(hosts.contains("10.170.183.224"));
        assertFalse("broadcast", hosts.contains("10.170.183.255"));
    }

    @Test
    public void hotspotWithoutABroadcastAddressIsSearchedButMobileDataIsNot() {
        for (String hotspot : new String[]{"wlan0", "wlan1", "swlan0", "ap0", "ap_br_wlan2", "softap0"}) {
            assertTrue(hotspot, BridgeFinder.isLocalLink(hotspot, false));
        }
        for (String other : new String[]{"rmnet_data0", "ccmni0", "tun0", "v4-rmnet_data0"}) {
            assertFalse(other, BridgeFinder.isLocalLink(other, false));
        }
        assertTrue(BridgeFinder.isLocalLink("unknown0", true));
    }

    @Test
    public void largeSubnetIsLimitedAndSmallOnesAreExact() {
        byte[] ip = {(byte) 192, (byte) 168, 5, 6};
        List<String> large = BridgeFinder.hostsAround(ip, 16);
        assertEquals(254, large.size());
        assertEquals("192.168.5.1", large.get(0));
        assertEquals(Arrays.asList("192.168.5.5", "192.168.5.6"), BridgeFinder.hostsAround(ip, 30));
        assertTrue(BridgeFinder.hostsAround(ip, 32).isEmpty());
    }

    @Test
    public void theFixedAddressIsUsedOnANetworkWithoutTheBridge() throws Exception {
        String other = serve("{\"status\":\"ONLINE\"}");
        String vpn = serve("{\"applets\":[\"SmartCampusApplet\"]}");

        assertEquals("mobile data: nothing to scan", vpn, new BridgeFinder(vpn, Collections::emptySet).find());
        assertEquals("another Wi-Fi", vpn, new BridgeFinder(vpn, () -> Collections.singleton(other)).find());
        // Edge: the fixed address is out of reach (VPN off) or was not set; the bridge on this Wi-Fi is still found
        String stopped = serve("{}");
        servers.get(servers.size() - 1).close();
        assertEquals(vpn, new BridgeFinder(stopped, () -> Collections.singleton(vpn)).find());
        assertEquals(vpn, new BridgeFinder(null, () -> Collections.singleton(vpn)).find());
        assertNull(new BridgeFinder(null, Collections::emptySet).find());
    }

    @Test
    public void theLocalSearchNeverReturnsTheFixedAddress() throws Exception {
        String vpn = serve("{\"applets\":[\"SmartCampusApplet\"]}");
        String wifi = serve("{\"applets\":[\"SmartCampusApplet\"]}");

        assertEquals(wifi, new BridgeFinder(vpn, () -> Collections.singleton(wifi)).findLocal());
        assertNull("at home", new BridgeFinder(vpn, Collections::emptySet).findLocal());
    }

    @Test
    public void theFixedAddressIsReachedOverHttpsOnly() {
        assertEquals("https://100.64.1.2:8443", BridgeFinder.remoteBaseUrl("100.64.1.2"));
        assertNull(BridgeFinder.remoteBaseUrl(""));
    }

    @Test
    public void anotherDeviceOnThePortIsNotTakenForTheBridge() throws Exception {
        String other = serve("{\"status\":\"ONLINE\"}");
        String bridge = serve("{\"applets\":[\"SmartCampusApplet\",\"BankWalletApplet\"]}");

        assertEquals(bridge, BridgeFinder.firstBridge(new LinkedHashSet<>(Arrays.asList(other, bridge))));
        assertNull(BridgeFinder.firstBridge(Collections.singleton(other)));
        assertNull(BridgeFinder.firstBridge(Collections.emptySet()));
    }

    private String serve(String json) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        servers.add(server);
        Thread t = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket s = server.accept()) {
                    BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                    for (String line = in.readLine(); line != null && !line.isEmpty(); line = in.readLine()) ;
                    s.getOutputStream().write(("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + json.length()
                            + "\r\n\r\n" + json).getBytes(StandardCharsets.UTF_8));
                } catch (IOException ignored) {
                }
            }
        });
        t.setDaemon(true);
        t.start();
        return "http://127.0.0.1:" + server.getLocalPort();
    }
}
