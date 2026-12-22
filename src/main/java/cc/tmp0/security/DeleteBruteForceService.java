package cc.tmp0.security;

import org.springframework.stereotype.Service;

import java.time.Duration;

/**
 * Brute force protection for delete token attempts.
 * Blocks IPs after 10 failures for 1 hour to prevent delete token brute forcing.
 */
@Service
public class DeleteBruteForceService extends IpBruteForceProtection {

    public DeleteBruteForceService() {
        super(10, Duration.ofHours(1), "tmp0-delete-bf-", "Delete");
    }
}
