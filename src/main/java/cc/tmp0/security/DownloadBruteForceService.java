package cc.tmp0.security;

import org.springframework.stereotype.Service;

import java.time.Duration;

/**
 * Brute force protection for download link guessing attempts.
 * Blocks IPs after 15 failures for 30 minutes to prevent file ID enumeration.
 */
@Service
public class DownloadBruteForceService extends IpBruteForceProtection {

    public DownloadBruteForceService() {
        super(15, Duration.ofMinutes(30), "tmp0-download-bf-", "Download link guess");
    }
}
