package cc.tmp0.util;

import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * The content of a stored file on its way into a response: a stream that is read exactly once.
 *
 * <p>Deliberately not a Spring {@code Resource}. Spring does things with a resource that a
 * one-way stream of a counted download cannot afford:
 * <ul>
 *   <li>For a request with a {@code Range} header it asks an {@code InputStreamResource} for
 *       its length, which reads the stream to its end, answers 416 and then fails on the empty
 *       stream. By then the download had been counted: a client that tried to resume got
 *       nothing, a burn-after-reading file was gone, and up to 2 GB had been decrypted for it.</li>
 *   <li>For a conditional request it may decide on 304 after the handler has returned, and
 *       then never touches the body. A stream that was already open stayed open, and with it
 *       the lease that keeps the stored file from being deleted.</li>
 * </ul>
 * A body of this type is simply written, in full, by {@code StreamedFileConfig}'s converter.
 * Ranges are not offered; a request for one gets the whole file, which HTTP allows.
 *
 * <p>Whatever happens to the response, the stream is closed: by the writer, or at the latest
 * when the request ends (see {@link #endWithRequest}).
 */
public final class StreamedFile implements AutoCloseable {

    private final InputStream stream;
    private boolean taken;
    private boolean closed;

    private StreamedFile(InputStream stream) {
        this.stream = stream;
    }

    /** A stream that is open already, and holds what it holds until it is written or closed. */
    public static StreamedFile of(InputStream open) {
        return new StreamedFile(open);
    }

    /** The stream, for the one reader it has. Closing it is the reader's business. */
    public synchronized InputStream open() throws IOException {
        if (taken || closed) {
            throw new IOException("This content has already been read");
        }
        taken = true;
        return stream;
    }

    public void writeTo(OutputStream out) throws IOException {
        try (InputStream in = open()) {
            in.transferTo(out);
        }
    }

    /** Releases the stream if it is open. Safe to call at any time and any number of times. */
    @Override
    public synchronized void close() {
        closed = true;
        if (stream != null) {
            try {
                stream.close();
            } catch (IOException ignored) {
                // nothing left to do with a stream that will not close
            }
        }
    }

    /**
     * Ties the stream to the request that is being answered: when that ends, the stream is
     * closed if nobody has done so. This is the net under every path on which a response is
     * finished without its body being written.
     */
    public StreamedFile endWithRequest() {
        RequestAttributes request = RequestContextHolder.getRequestAttributes();
        if (request != null) {
            request.registerDestructionCallback("cc.tmp0.streamedFile." + System.identityHashCode(this),
                    this::close, RequestAttributes.SCOPE_REQUEST);
        }
        return this;
    }
}
