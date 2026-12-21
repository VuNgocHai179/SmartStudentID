import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

/** The pages of `bridge-server/web`, which must be on the classpath. They are read on each request, so an edit shows on refresh. */
final class WebPages {

    private WebPages() {
    }

    /** The staff web console, with its style and scripts put into the one page. */
    static String console() {
        String page = read("console.html");
        for (String part : new String[]{"console.css", "admin-cards.js", "layout.js", "console.js"}) {
            page = page.replace("{{" + part + "}}", read(part));
        }
        return page;
    }

    /** The virtual card wallet, for this PC only. */
    static String cardWallet() {
        return read("card-wallet.html");
    }

    private static String read(String name) {
        try (InputStream in = WebPages.class.getResourceAsStream("/" + name)) {
            if (in == null) {
                throw new IllegalStateException(name + " not found: add bridge-server/web to the classpath");
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).replace("\r\n", "\n");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
