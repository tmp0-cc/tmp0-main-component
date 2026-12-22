package cc.tmp0.config;

import cc.tmp0.util.IpUtils;
import cc.tmp0.util.IpUtils.ProxyTrust;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

import java.util.List;

/**
 * Hands the proxy settings from the configuration to {@link IpUtils}, which is called from
 * static contexts all over the request path, and says at startup what they amount to.
 */
@Configuration
@Slf4j
public class ProxyTrustConfig {

    @Value("${app.proxy.trust-headers:false}")
    private boolean trustHeaders;

    @Value("${app.proxy.client-ip-header:}")
    private String clientIpHeader;

    @Value("${app.proxy.trusted-proxies:}")
    private String trustedProxies;

    @PostConstruct
    void apply() {
        List<String> ranges;
        try {
            ranges = ProxyTrust.parseRanges(trustedProxies);
        } catch (RuntimeException e) {
            throw new IllegalStateException(
                    "TRUSTED_PROXIES must be a comma-separated list of addresses or CIDR ranges, got: " + trustedProxies, e);
        }
        ProxyTrust trust = new ProxyTrust(trustHeaders, clientIpHeader, ranges);
        IpUtils.configure(trust);

        if (!trust.trustHeaders()) {
            log.info("Client addresses: taken from the connection only (TRUST_PROXY_HEADERS is off)");
        } else {
            log.info("Client addresses: {} from local proxies, Cloudflare{}",
                    trust.clientIpHeader() != null ? "header " + trust.clientIpHeader() + " is believed"
                            : "CF-Connecting-IP, X-Forwarded-For and X-Real-IP are believed",
                    ranges.isEmpty() ? "" : " and " + ranges);
            if (trust.clientIpHeader() == null) {
                log.info("Client addresses: set CLIENT_IP_HEADER to the one header your proxy writes "
                        + "(CF-Connecting-IP behind Cloudflare) so that no other header is read at all");
            }
        }
    }
}
