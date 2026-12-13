import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.Reader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;
import java.util.Locale;
import java.util.Properties;
import java.util.UUID;

/**
 * Minimal SMTP client for the forgotten-PIN code: STARTTLS on port 587 (or TLS from the start on 465),
 * AUTH LOGIN, one plain-text UTF-8 message. Settings come from bridge-server/data/mail.properties, which
 * is not committed: the Gmail sender needs a Google App Password there, never the account password.
 */
final class MailSender {
    static final File CONFIG_FILE = new File("bridge-server/data/mail.properties");
    private static final int TIMEOUT_MS = 15_000;

    /** The mail settings are missing or blank; the message was not sent. */
    static final class NotConfiguredException extends IOException {
        NotConfiguredException(String message) {
            super(message);
        }
    }

    private MailSender() {
    }

    /** Writes a template with blank values once, so the admin knows what to fill in. */
    static void writeTemplateIfMissing() {
        if (CONFIG_FILE.exists()) return;
        try {
            File dir = CONFIG_FILE.getParentFile();
            if (dir != null && !dir.isDirectory() && !dir.mkdirs()) return;
            String template = "# Mail server for the forgotten-PIN code (do not commit this file).\n"
                    + "# Gmail: turn on 2-Step Verification, create an App Password at\n"
                    + "# https://myaccount.google.com/apppasswords and paste it below (16 letters, spaces allowed).\n"
                    + "smtp.host=smtp.gmail.com\n"
                    + "smtp.port=587\n"
                    + "smtp.username=\n"
                    + "smtp.password=\n"
                    + "# Shown as the sender; empty uses smtp.username\n"
                    + "smtp.from=\n"
                    + "smtp.fromName=Smart Student ID\n";
            Files.write(CONFIG_FILE.toPath(), template.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
        }
    }

    static Properties loadConfig() throws IOException {
        Properties props = new Properties();
        if (!CONFIG_FILE.isFile()) return props;
        try (Reader in = new InputStreamReader(Files.newInputStream(CONFIG_FILE.toPath()), StandardCharsets.UTF_8)) {
            props.load(in);
        }
        return props;
    }

    /** Sends one message with the settings in mail.properties. */
    static void sendConfigured(String to, String subject, String body) throws IOException {
        Properties p = loadConfig();
        String host = p.getProperty("smtp.host", "").trim();
        String user = p.getProperty("smtp.username", "").trim();
        // Google shows App Passwords in groups of four letters; the spaces are not part of it
        String pass = p.getProperty("smtp.password", "").replace(" ", "").trim();
        if (host.isEmpty() || user.isEmpty() || pass.isEmpty()) {
            throw new NotConfiguredException("Chưa cấu hình máy chủ gửi email (bridge-server/data/mail.properties).");
        }
        int port;
        try {
            port = Integer.parseInt(p.getProperty("smtp.port", "587").trim());
        } catch (NumberFormatException e) {
            throw new NotConfiguredException("smtp.port trong mail.properties không hợp lệ.");
        }
        String from = p.getProperty("smtp.from", "").trim();
        if (from.isEmpty()) from = user;
        String fromName = p.getProperty("smtp.fromName", "Smart Student ID").trim();
        send(host, port, user, pass, from, fromName, to, subject, body);
    }

    static void send(String host, int port, String user, String pass, String from, String fromName,
                     String to, String subject, String body) throws IOException {
        if (!isPlainAddress(from) || !isPlainAddress(to)) throw new IOException("Địa chỉ email không hợp lệ.");
        Socket plain = new Socket();
        plain.connect(new InetSocketAddress(host, port), TIMEOUT_MS);
        plain.setSoTimeout(TIMEOUT_MS);
        SSLSocketFactory tls = (SSLSocketFactory) SSLSocketFactory.getDefault();
        Socket socket = plain;
        try {
            if (port == 465) {
                socket = startTls(tls, plain, host);
            }
            Session s = new Session(socket);
            s.expect(220);
            s.command("EHLO smartstudent.local", 250);
            if (port != 465) {
                s.command("STARTTLS", 220);
                socket = startTls(tls, plain, host);
                s = new Session(socket);
                s.command("EHLO smartstudent.local", 250);
            }
            s.command("AUTH LOGIN", 334);
            s.command(b64(user), 334);
            s.commandSecret(b64(pass), 235);
            s.command("MAIL FROM:<" + from + ">", 250);
            s.command("RCPT TO:<" + to + ">", 250, 251);
            s.command("DATA", 354);
            s.writeRaw(message(from, fromName, to, subject, body));
            s.command(".", 250);
            s.command("QUIT", 221);
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
            try {
                plain.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static Socket startTls(SSLSocketFactory tls, Socket plain, String host) throws IOException {
        SSLSocket ssl = (SSLSocket) tls.createSocket(plain, host, plain.getPort(), true);
        javax.net.ssl.SSLParameters params = ssl.getSSLParameters();
        // Checks that the certificate belongs to the mail server, not only that it is signed
        params.setEndpointIdentificationAlgorithm("HTTPS");
        ssl.setSSLParameters(params);
        ssl.setSoTimeout(TIMEOUT_MS);
        ssl.startHandshake();
        return ssl;
    }

    /** RFC 5322 message: UTF-8 headers in encoded-words, base64 body, CRLF line ends, dot-stuffing not needed. */
    static String message(String from, String fromName, String to, String subject, String body) {
        String date = new SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss Z", Locale.US).format(new Date());
        StringBuilder sb = new StringBuilder();
        sb.append("Date: ").append(date).append("\r\n");
        sb.append("From: ").append(encodedWord(fromName)).append(" <").append(from).append(">\r\n");
        sb.append("To: <").append(to).append(">\r\n");
        sb.append("Subject: ").append(encodedWord(subject)).append("\r\n");
        sb.append("Message-ID: <").append(UUID.randomUUID()).append("@smartstudent.local>\r\n");
        sb.append("MIME-Version: 1.0\r\n");
        sb.append("Content-Type: text/plain; charset=UTF-8\r\n");
        sb.append("Content-Transfer-Encoding: base64\r\n\r\n");
        String encoded = Base64.getMimeEncoder(76, "\r\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(body.replace("\r\n", "\n").replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8));
        sb.append(encoded).append("\r\n");
        return sb.toString();
    }

    private static String encodedWord(String text) {
        return "=?UTF-8?B?" + b64(text) + "?=";
    }

    private static String b64(String text) {
        return Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    /** An address with no characters that could break the SMTP command or add a header. */
    static boolean isPlainAddress(String address) {
        return address != null && address.matches("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\\.[A-Za-z]{2,24}");
    }

    private static final class Session {
        private final BufferedReader in;
        private final OutputStream out;

        Session(Socket socket) throws IOException {
            in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            out = socket.getOutputStream();
        }

        void command(String line, int... ok) throws IOException {
            writeRaw(line + "\r\n");
            expect(ok);
        }

        /** Like command, but a refusal does not echo what was sent. */
        void commandSecret(String line, int ok) throws IOException {
            writeRaw(line + "\r\n");
            try {
                expect(ok);
            } catch (IOException e) {
                throw new IOException("Máy chủ email từ chối đăng nhập. Kiểm tra smtp.username và App Password.");
            }
        }

        void writeRaw(String text) throws IOException {
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.flush();
        }

        void expect(int... ok) throws IOException {
            String line;
            String last = "";
            do {
                line = in.readLine();
                if (line == null) throw new IOException("Máy chủ email đóng kết nối.");
                last = line;
            } while (line.length() > 3 && line.charAt(3) == '-');
            int code;
            try {
                code = Integer.parseInt(last.substring(0, 3));
            } catch (RuntimeException e) {
                throw new IOException("Máy chủ email trả lời không hợp lệ.");
            }
            for (int c : ok) {
                if (c == code) return;
            }
            throw new IOException("Máy chủ email trả lời " + last);
        }
    }
}
