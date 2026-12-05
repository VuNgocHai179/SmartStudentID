package com.example.smartstudentid.apdu;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Finds the PC Bridge Server on the networks this phone is on, whether it joined a Wi-Fi or is the hotspot itself.
 * The PC's address is given out by whoever runs the network, so it cannot be known in advance.
 */
final class BridgeFinder {

    private static final int PORT = 8080;
    private static final int CONNECT_TIMEOUT_MS = 800;
    private static final int READ_TIMEOUT_MS = 2000;
    private static final int THREADS = 128;
    /** Screens poll the server, so without a pause a stopped server would mean scanning all the time. */
    private static final long PAUSE_NS = 5_000_000_000L;

    private boolean searched;
    private long searchedAtNs;
    private String lastFound;

    /** Returns the base URL of a bridge, or null. Callers that arrive during a search share its result. */
    synchronized String find() {
        if (!searched || System.nanoTime() - searchedAtNs > PAUSE_NS) {
            lastFound = firstBridge(localBaseUrls());
            searchedAtNs = System.nanoTime();
            searched = true;
        }
        return lastFound;
    }

    private static Set<String> localBaseUrls() {
        Set<String> urls = new LinkedHashSet<>();
        try {
            for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!nic.isUp() || nic.isLoopback()) continue;
                for (InterfaceAddress address : nic.getInterfaceAddresses()) {
                    if (!(address.getAddress() instanceof Inet4Address) || !address.getAddress().isSiteLocalAddress()
                            || !isLocalLink(nic.getName(), address.getBroadcast() != null)) continue;
                    for (String host : hostsAround(address.getAddress().getAddress(), address.getNetworkPrefixLength())) {
                        urls.add("http://" + host + ":" + PORT);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return urls;
    }

    /**
     * Mobile data and VPN links have no broadcast address, so the carrier's network is not scanned. Android may leave
     * it out for a hotspot too, so Wi-Fi, hotspot, USB and Bluetooth tethering links are also known by name.
     */
    static boolean isLocalLink(String name, boolean hasBroadcast) {
        return hasBroadcast || name.matches("(wlan|swlan|ap|softap|wifi|rndis|usb|eth|bt-pan|ncm).*");
    }

    /** The host addresses of the subnet; of one larger than /24, only the 254 around the given address. */
    static List<String> hostsAround(byte[] ipv4, int prefixLength) {
        int ip = (ipv4[0] & 0xFF) << 24 | (ipv4[1] & 0xFF) << 16 | (ipv4[2] & 0xFF) << 8 | (ipv4[3] & 0xFF);
        int size = 1 << (32 - Math.min(32, Math.max(24, prefixLength)));
        int network = ip & -size;
        List<String> hosts = new ArrayList<>();
        for (int i = 1; i < size - 1; i++) {
            int host = network + i;
            hosts.add((host >>> 24) + "." + (host >> 16 & 0xFF) + "." + (host >> 8 & 0xFF) + "." + (host & 0xFF));
        }
        return hosts;
    }

    static String firstBridge(Set<String> baseUrls) {
        if (baseUrls.isEmpty()) return null;
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(THREADS, baseUrls.size()));
        try {
            CompletionService<String> checks = new ExecutorCompletionService<>(pool);
            for (String url : baseUrls) {
                checks.submit(() -> isBridge(url) ? url : null);
            }
            for (int i = 0; i < baseUrls.size(); i++) {
                String found = checks.take().get();
                if (found != null) return found;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception ignored) {
        } finally {
            pool.shutdownNow();
        }
        return null;
    }

    /** Other devices may use port 8080 too, and PINs are sent to the bridge, so it must name the campus applet. */
    static boolean isBridge(String baseUrl) {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(baseUrl + "/api/status").openConnection(Proxy.NO_PROXY);
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setInstanceFollowRedirects(false);
            if (conn.getResponseCode() != 200) return false;
            try (InputStream is = conn.getInputStream()) {
                return new String(StreamUtils.readFully(is), StandardCharsets.UTF_8).contains("\"SmartCampusApplet\"");
            }
        } catch (Exception e) {
            return false;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }
}
