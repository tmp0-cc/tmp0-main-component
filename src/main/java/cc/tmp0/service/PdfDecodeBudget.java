package cc.tmp0.service;

import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.filter.DecodeOptions;
import org.apache.pdfbox.filter.DecodeResult;
import org.apache.pdfbox.filter.Filter;
import org.apache.pdfbox.filter.FilterFactory;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.util.Map;
import java.util.concurrent.Callable;

/**
 * Caps how much data PDFBox may unpack while it reads one document.
 *
 * <p>A PDF keeps its object table and most of its objects in compressed streams, and PDFBox
 * unpacks those into memory in full, without any limit, before it looks at them. Deflate
 * packs a thousand to one: a 10 MB upload can ask for 10 GB of heap. That ends in an
 * OutOfMemoryError, which is not confined to the request that caused it; Tomcat's acceptor
 * thread, for one, does not survive it, and then the server answers nobody.
 *
 * <p>PDFBox has no setting for this, so the limit is put where the unpacking happens: every
 * decoding filter in PDFBox's registry is wrapped in one that counts what it writes, against
 * a budget that belongs to the thread parsing the document. Outside {@link #within} nothing
 * is limited.
 *
 * <p>The registry is a private field. If a later PDFBox arranges it differently,
 * {@link #install} returns false and PDF stripping stays off rather than unguarded;
 * {@code PdfDecodeBudgetTest} notices on the day the library is updated.
 */
final class PdfDecodeBudget {

    private PdfDecodeBudget() {}

    /** What is left of the budget for the document this thread is reading; null means unlimited. */
    private static final ThreadLocal<long[]> REMAINING = new ThreadLocal<>();

    private static Boolean installed;

    /** Thrown inside PDFBox when a document unpacks to more than it was allowed. */
    static final class BudgetExceededException extends IOException {
        BudgetExceededException() {
            super("The PDF unpacks to more data than is accepted");
        }
    }

    /**
     * Wraps PDFBox's decoding filters, once.
     *
     * @return false if PDFBox's internals are not what this was written for
     */
    static synchronized boolean install() {
        if (installed == null) {
            installed = wrapFilters();
        }
        return installed;
    }

    private static boolean wrapFilters() {
        try {
            Field field = FilterFactory.class.getDeclaredField("filters");
            field.setAccessible(true);
            if (!(field.get(FilterFactory.INSTANCE) instanceof Map<?, ?> registry) || registry.isEmpty()) {
                return false;
            }
            @SuppressWarnings("unchecked")
            Map<COSName, Filter> filters = (Map<COSName, Filter>) registry;
            for (Map.Entry<COSName, Filter> entry : filters.entrySet()) {
                if (entry.getValue() == null) {
                    return false;
                }
                if (!(entry.getValue() instanceof BudgetedFilter)) {
                    entry.setValue(new BudgetedFilter(entry.getValue()));
                }
            }
            // The one every compressed object table goes through has to be among them
            return FilterFactory.INSTANCE.getFilter(COSName.FLATE_DECODE) instanceof BudgetedFilter;
        } catch (ReflectiveOperationException | RuntimeException | IOException e) {
            return false;
        }
    }

    /**
     * Runs {@code work} with at most {@code maxBytes} of unpacked data for this thread.
     *
     * @throws BudgetExceededException if the budget ran out, whether or not {@code work}
     *         noticed. PDFBox reads leniently: a stream it could not unpack is treated as
     *         missing and the rest of the document is read anyway. What comes back then is
     *         a document with holes in it, which must not be mistaken for the document.
     */
    static <T> T within(long maxBytes, Callable<T> work) throws Exception {
        long[] remaining = {maxBytes};
        REMAINING.set(remaining);
        try {
            T result = work.call();
            if (remaining[0] < 0) {
                throw new BudgetExceededException();
            }
            return result;
        } finally {
            REMAINING.remove();
        }
    }

    private static final class BudgetedFilter extends Filter {
        private final Filter delegate;

        BudgetedFilter(Filter delegate) {
            this.delegate = delegate;
        }

        @Override
        public DecodeResult decode(InputStream encoded, OutputStream decoded, COSDictionary parameters, int index)
                throws IOException {
            return delegate.decode(encoded, counting(decoded), parameters, index);
        }

        @Override
        public DecodeResult decode(InputStream encoded, OutputStream decoded, COSDictionary parameters, int index,
                                   DecodeOptions options) throws IOException {
            return delegate.decode(encoded, counting(decoded), parameters, index, options);
        }

        @Override
        protected void encode(InputStream input, OutputStream encoded, COSDictionary parameters) throws IOException {
            delegate.encode(input, encoded, parameters, 0);
        }

        private static OutputStream counting(OutputStream out) {
            long[] remaining = REMAINING.get();
            return remaining == null ? out : new CountingStream(out, remaining);
        }
    }

    private static final class CountingStream extends FilterOutputStream {
        private final long[] remaining;

        CountingStream(OutputStream out, long[] remaining) {
            super(out);
            this.remaining = remaining;
        }

        private void take(long bytes) throws IOException {
            remaining[0] -= bytes;
            if (remaining[0] < 0) {
                throw new BudgetExceededException();
            }
        }

        @Override
        public void write(int b) throws IOException {
            take(1);
            out.write(b);
        }

        @Override
        public void write(byte[] buffer, int offset, int length) throws IOException {
            take(length);
            out.write(buffer, offset, length);
        }
    }
}
