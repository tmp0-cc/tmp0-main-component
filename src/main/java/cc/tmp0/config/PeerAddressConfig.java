package cc.tmp0.config;

import cc.tmp0.util.IpUtils;
import jakarta.servlet.ServletException;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;
import org.springframework.boot.tomcat.ConfigurableTomcatWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Configuration;

import java.io.IOException;

/**
 * Keeps hold of the address a connection really comes from.
 *
 * <p>With {@code server.forward-headers-strategy: native} Tomcat replaces the remote address
 * of a request by what {@code X-Forwarded-For} says, whenever the connection comes from a
 * private or loopback address, and removes the header. For a reverse proxy on the same
 * machine that is exactly right. It also means that {@code getRemoteAddr()} is something a
 * neighbour on the private network can write: a request from 10.0.0.7 that carries
 * {@code X-Forwarded-For: 127.0.0.1} arrives looking like one from this machine itself.
 *
 * <p>Decisions about who may see something, as opposed to who is counted, therefore need the
 * address of the connection as it was. Tomcat knows it; this valve passes it on under
 * {@link IpUtils#PEER_ADDRESS_ATTRIBUTE}.
 */
@Configuration
public class PeerAddressConfig implements WebServerFactoryCustomizer<ConfigurableTomcatWebServerFactory> {

    @Override
    public void customize(ConfigurableTomcatWebServerFactory factory) {
        factory.addEngineValves(new PeerAddressValve());
    }

    static final class PeerAddressValve extends ValveBase {

        PeerAddressValve() {
            super(true); // event streams are asynchronous requests and pass through here too
        }

        @Override
        public void invoke(Request request, Response response) throws IOException, ServletException {
            request.setAttribute(IpUtils.PEER_ADDRESS_ATTRIBUTE, request.getPeerAddr());
            getNext().invoke(request, response);
        }
    }
}
