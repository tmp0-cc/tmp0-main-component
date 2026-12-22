package cc.tmp0.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Refuses request bodies that are larger than their route can possibly need, before anything
 * reads them.
 *
 * <p>Without this the only limit was the 2 GB multipart limit, and it applied everywhere:
 * <ul>
 *   <li>A JSON or text body has no container limit at all. {@code @RequestBody String} and
 *       {@code @RequestBody Map} read whatever arrives into the heap, so one request with a
 *       large enough body to /api/snippet/create ended in an OutOfMemoryError. The rate limit
 *       did not help: it is checked in the controller, after the body has been read.</li>
 *   <li>Every route that takes a request parameter also accepts multipart, and the container
 *       spools a multipart body to disk before the controller runs. A 2 GB body sent to a
 *       route that expects a password was written to the temp directory in full.</li>
 * </ul>
 *
 * <p>A declared length over the limit is answered with 413 without reading the body; the
 * container then drops the connection instead of swallowing the rest. A body of unknown
 * length (chunked transfer) is cut off at the limit while it is read; {@link BodyTooLargeAdvice}
 * turns that into a 413 as well.
 *
 * <p>Two things this depends on. It has to run before anything that reads a body, and filters
 * do: Spring Security's login filter asks for request parameters, which makes the container
 * take in a multipart body. And it must not go by the method: the container parses a multipart
 * body for a GET just the same, as soon as a handler asks for a parameter.
 */
@Component
@Order(RequestBodyLimitFilter.ORDER)
public class RequestBodyLimitFilter extends OncePerRequestFilter {

    /** Right after the security headers, so that the refusal carries them, and ahead of every other filter. */
    public static final int ORDER = cc.tmp0.security.SecurityHeadersFilter.ORDER + 10;

    /** Room for the multipart boundaries and the form fields that accompany a file. */
    private static final long MULTIPART_OVERHEAD_BYTES = 1024 * 1024;

    private static final String UPLOAD = "/api/upload";
    private static final String UPLOAD_API = "/api/v2/upload";
    private static final String UPLOAD_API_CHUNK = "/api/v2/upload/chunk";
    private static final String UPLOAD_CHUNK = "/api/upload/chunk";

    private final long maxFileSizeBytes;
    private final long chunkSizeBytes;
    private final long apiChunkSizeBytes;
    private final long maxBodyBytes;

    public RequestBodyLimitFilter(
            StorageConfig storageConfig,
            // Pastes are the largest ordinary body: 500 000 characters, which JSON escaping
            // can stretch to several bytes each
            @Value("${app.limits.max-body-bytes:4194304}") long maxBodyBytes) {
        this.maxFileSizeBytes = storageConfig.getMaxFileSizeBytes();
        this.chunkSizeBytes = storageConfig.getChunked().getChunkSizeBytes();
        this.apiChunkSizeBytes = storageConfig.getChunked().getApiChunkSizeBytes();
        this.maxBodyBytes = maxBodyBytes;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        long declared = request.getContentLengthLong();
        boolean multipart = isMultipart(request);
        String path = request.getRequestURI();
        Limit limit = limitFor(path == null ? "" : path, multipart);

        if (declared > limit.bytes()) {
            refuse(request, response, HttpStatus.CONTENT_TOO_LARGE, "Request body too large");
            return;
        }
        if (declared >= 0) {
            chain.doFilter(request, response); // known and within the limit
            return;
        }

        // Unknown length, which for most requests simply means there is no body. The container
        // parses multipart itself, past any wrapper, so only an upload (which the multipart
        // limits bound) may send it without a length.
        if (multipart) {
            if (!limit.upload() || !"POST".equals(request.getMethod())) {
                refuse(request, response, HttpStatus.LENGTH_REQUIRED, "Content-Length required");
                return;
            }
            chain.doFilter(request, response);
            return;
        }
        chain.doFilter(new LimitedRequest(request, limit.bytes()), response);
    }

    /** @param upload true for the routes that take a file; false for everything else */
    private record Limit(long bytes, boolean upload) {}

    private Limit limitFor(String path, boolean multipart) {
        if (multipart) {
            if (path.equals(UPLOAD_CHUNK)) {
                return new Limit(chunkSizeBytes + MULTIPART_OVERHEAD_BYTES, true);
            }
            // The API takes one chunk, or a file of up to a chunk, per request: Cloudflare refuses more
            if (path.equals(UPLOAD_API) || path.equals(UPLOAD_API_CHUNK)) {
                return new Limit(apiChunkSizeBytes + MULTIPART_OVERHEAD_BYTES, true);
            }
            if (path.equals(UPLOAD)) {
                return new Limit(maxFileSizeBytes + MULTIPART_OVERHEAD_BYTES, true);
            }
        }
        return new Limit(maxBodyBytes, false);
    }

    private static boolean isMultipart(HttpServletRequest request) {
        String contentType = request.getContentType();
        return contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith("multipart/");
    }

    private static void refuse(HttpServletRequest request, HttpServletResponse response, HttpStatus status,
                               String message) throws IOException {
        response.setStatus(status.value());
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        String path = request.getRequestURI();
        if (path != null && path.startsWith("/api/")) {
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"success\":false,\"status\":" + status.value()
                    + ",\"error\":\"" + message + "\"}");
        } else {
            response.setContentType(MediaType.TEXT_PLAIN_VALUE);
            response.getWriter().write(message);
        }
    }

    /** Thrown while reading a body of unknown length once it passes the limit. */
    public static final class BodyTooLargeException extends IOException {
        public BodyTooLargeException(long limit) {
            super("Request body exceeds " + limit + " bytes");
        }
    }

    private static final class LimitedRequest extends HttpServletRequestWrapper {
        private final long limit;
        private ServletInputStream stream;
        private BufferedReader reader;

        LimitedRequest(HttpServletRequest request, long limit) {
            super(request);
            this.limit = limit;
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            if (reader != null) {
                throw new IllegalStateException("getReader() has already been called for this request");
            }
            if (stream == null) {
                stream = new LimitedStream(super.getInputStream(), limit);
            }
            return stream;
        }

        @Override
        public BufferedReader getReader() throws IOException {
            if (reader == null) {
                if (stream != null) {
                    throw new IllegalStateException("getInputStream() has already been called for this request");
                }
                String encoding = getCharacterEncoding();
                Charset charset = encoding != null ? Charset.forName(encoding) : StandardCharsets.ISO_8859_1;
                stream = new LimitedStream(super.getInputStream(), limit);
                reader = new BufferedReader(new InputStreamReader(stream, charset));
            }
            return reader;
        }
    }

    private static final class LimitedStream extends ServletInputStream {
        private final ServletInputStream delegate;
        private final long limit;
        private long read;

        LimitedStream(ServletInputStream delegate, long limit) {
            this.delegate = delegate;
            this.limit = limit;
        }

        private void count(long bytes) throws IOException {
            if (bytes > 0) {
                read += bytes;
                if (read > limit) {
                    throw new BodyTooLargeException(limit);
                }
            }
        }

        @Override
        public int read() throws IOException {
            int value = delegate.read();
            if (value >= 0) {
                count(1);
            }
            return value;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            int count = delegate.read(buffer, offset, length);
            count(count);
            return count;
        }

        @Override
        public boolean isFinished() {
            return delegate.isFinished();
        }

        @Override
        public boolean isReady() {
            return delegate.isReady();
        }

        @Override
        public void setReadListener(ReadListener listener) {
            delegate.setReadListener(listener);
        }

        @Override
        public int available() throws IOException {
            return delegate.available();
        }

        @Override
        public void close() throws IOException {
            delegate.close();
        }
    }
}
