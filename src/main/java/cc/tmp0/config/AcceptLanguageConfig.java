package cc.tmp0.config;

import jakarta.servlet.ServletException;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;
import org.springframework.boot.tomcat.ConfigurableTomcatWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Configuration;

import java.io.IOException;

/**
 * Keeps a long {@code Accept-Language} header from failing the request.
 *
 * <p>Tomcat reads at most ten languages from that header (the connector's
 * {@code maxLocaleCount}) and throws an {@link IllegalArgumentException} for the eleventh.
 * It does so wherever the locale is first asked for, which is Spring's
 * {@code RequestContextFilter} on every request: the client got a 500 and the log a stack
 * trace, for a header that a browser with many languages configured sends in good faith and
 * that anyone can send on purpose.
 *
 * <p>Nothing here depends on the language of a visitor, so the surplus is simply dropped.
 * Tomcat marks the header as parsed before it starts and keeps the languages it had read
 * when it gave up. Asking once here, and ignoring the complaint, therefore leaves the
 * request with its first ten languages, and every later {@code getLocale()} answers from
 * those without parsing again.
 */
@Configuration
public class AcceptLanguageConfig implements WebServerFactoryCustomizer<ConfigurableTomcatWebServerFactory> {

    @Override
    public void customize(ConfigurableTomcatWebServerFactory factory) {
        factory.addEngineValves(new AcceptLanguageValve());
    }

    /** Has the header parsed now, so that it cannot fail later; the languages over the limit are dropped. */
    static void settleLocales(Request request) {
        try {
            request.getLocale();
        } catch (IllegalArgumentException e) {
            // More languages than Tomcat accepts; the ones read so far are kept
        }
    }

    static final class AcceptLanguageValve extends ValveBase {

        AcceptLanguageValve() {
            super(true); // event streams are asynchronous requests and pass through here too
        }

        @Override
        public void invoke(Request request, Response response) throws IOException, ServletException {
            settleLocales(request);
            getNext().invoke(request, response);
        }
    }
}
