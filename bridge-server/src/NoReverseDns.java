import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.net.spi.InetAddressResolverProvider;
import java.util.stream.Stream;

/**
 * Keeps the bridge from asking DNS for the name of whoever connects. The JDK's HttpsServer does that for each new
 * connection before the TLS handshake, and on a network whose DNS does not answer it takes 5 seconds, longer than the
 * app waits. Nothing here uses those names; looking up an address by name works as before.
 *
 * Java finds this class through web/META-INF/services/java.net.spi.InetAddressResolverProvider.
 */
public final class NoReverseDns extends InetAddressResolverProvider {

    @Override
    public InetAddressResolver get(Configuration configuration) {
        InetAddressResolver builtin = configuration.builtinResolver();
        return new InetAddressResolver() {
            @Override
            public Stream<InetAddress> lookupByName(String host, LookupPolicy policy) throws UnknownHostException {
                return builtin.lookupByName(host, policy);
            }

            /** Without a name, Java uses the address itself. */
            @Override
            public String lookupByAddress(byte[] address) throws UnknownHostException {
                throw new UnknownHostException("reverse lookup is off");
            }
        };
    }

    @Override
    public String name() {
        return "no-reverse-dns";
    }
}
