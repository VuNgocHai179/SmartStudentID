package com.example.smartstudentid.apdu;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Arrays;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * Opens connections to the PC Bridge Server and to nothing that poses as it: only the certificate that was put in the
 * app when it was built is accepted. The bridge's address changes with the network, so the certificate stands for the
 * bridge and the host name does not count.
 */
public final class BridgeTrust {

    /** Written by the bridgeCertificate task in app/build.gradle.kts. */
    private static final String CERTIFICATE = "/bridge-cert.pem";

    // Not final so that tests can use a bridge of their own. Null when the app was built without a certificate.
    static volatile BridgeTrust current = bundled();

    private final byte[] certificate;
    // One instance for all connections: open ones are only reused with the same factory and verifier
    private final SSLSocketFactory socketFactory;
    private final HostnameVerifier verifier;

    BridgeTrust(InputStream pem) throws IOException, GeneralSecurityException {
        Certificate cert = CertificateFactory.getInstance("X.509").generateCertificate(pem);
        certificate = cert.getEncoded();
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);
        store.setCertificateEntry("bridge", cert);
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);
        socketFactory = context.getSocketFactory();
        verifier = (host, session) -> {
            try {
                return Arrays.equals(certificate, session.getPeerCertificates()[0].getEncoded());
            } catch (Exception e) {
                return false;
            }
        };
    }

    private static BridgeTrust bundled() {
        try (InputStream in = BridgeTrust.class.getResourceAsStream(CERTIFICATE)) {
            return in == null ? null : new BridgeTrust(in);
        } catch (IOException | GeneralSecurityException e) {
            return null;
        }
    }

    static HttpURLConnection open(String url) throws IOException {
        return secure((HttpURLConnection) new URL(url).openConnection());
    }

    static HttpURLConnection open(String url, Proxy proxy) throws IOException {
        return secure((HttpURLConnection) new URL(url).openConnection(proxy));
    }

    /** Plain HTTP is refused by network_security_config.xml, not here. */
    private static HttpURLConnection secure(HttpURLConnection conn) throws IOException {
        if (conn instanceof HttpsURLConnection) {
            BridgeTrust trust = current;
            if (trust == null) throw new SSLException("The app was built without the bridge's certificate");
            ((HttpsURLConnection) conn).setSSLSocketFactory(trust.socketFactory);
            ((HttpsURLConnection) conn).setHostnameVerifier(trust.verifier);
        }
        return conn;
    }

    /** Whether this certificate, in DER form, is the bridge's. */
    public static boolean isBridgeCertificate(byte[] der) {
        BridgeTrust trust = current;
        return trust != null && der != null && Arrays.equals(trust.certificate, der);
    }
}
