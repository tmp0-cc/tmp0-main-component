package cc.tmp0.config;

import cc.tmp0.config.RequestBodyLimitFilter.BodyTooLargeException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/**
 * Gives a body that {@link RequestBodyLimitFilter} cut off while it was being read the same
 * answer as one that announced its size: 413.
 *
 * <p>A body sent without a length (chunked transfer) can only be measured as it arrives, so
 * the limit strikes inside whatever is reading it, usually a message converter, and Spring
 * reports a converter's failure as "400 Bad Request". The exception is matched here wherever it
 * sits in the cause chain; every other unreadable body keeps its 400.
 */
@RestControllerAdvice
public class BodyTooLargeAdvice {

    @ExceptionHandler(BodyTooLargeException.class)
    public ResponseEntity<Map<String, Object>> bodyTooLarge() {
        return ResponseEntity.status(HttpStatus.CONTENT_TOO_LARGE)
                .body(Map.of("success", false, "status", 413, "error", "Request body too large"));
    }
}
