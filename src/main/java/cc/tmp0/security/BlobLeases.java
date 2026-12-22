package cc.tmp0.security;

import org.springframework.stereotype.Component;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Keeps a stored file in the bucket for as long as somebody is reading it.
 *
 * <p>A download is decrypted while it is sent, straight from the stored file, and a large one
 * to a slow client takes minutes. Meanwhile the file may be due for deletion: it reached its
 * download limit with this very download, it expired, or it was burn-after-reading. Deleting
 * it at that moment could cut the download off. So every reader holds a lease, and a deletion
 * requested in the meantime is carried out when the last lease is returned.
 */
@Component
public class BlobLeases {

    private static final class State {
        int readers;
        Consumer<String> pendingDeletion;
    }

    /** By stored file name. */
    private final ConcurrentHashMap<String, State> states = new ConcurrentHashMap<>();

    /** Registers a reader. Close the lease when done, whatever happened in between. */
    public Lease read(String blob) {
        states.compute(blob, (name, state) -> {
            State current = state != null ? state : new State();
            current.readers++;
            return current;
        });
        return new Lease(blob);
    }

    /**
     * Runs {@code deletion} now if nobody is reading the blob, otherwise once the last reader
     * has finished. While it waits, a second request for the same blob replaces the first, so
     * the deletion runs once; with no reader each request runs at once, and the later one
     * finds the file gone.
     */
    public void whenUnread(String blob, Consumer<String> deletion) {
        boolean[] runNow = {false};
        states.compute(blob, (name, state) -> {
            if (state == null) {
                runNow[0] = true;
                return null;
            }
            state.pendingDeletion = deletion;
            return state;
        });
        if (runNow[0]) {
            deletion.accept(blob);
        }
    }

    /** How many blobs are being read right now. */
    public int activeBlobs() {
        return states.size();
    }

    public final class Lease implements AutoCloseable {
        private final String key;
        private final AtomicBoolean closed = new AtomicBoolean();

        private Lease(String key) {
            this.key = key;
        }

        /** Returns the lease; closing it again does nothing. */
        @Override
        public void close() {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            AtomicReference<Consumer<String>> deletion = new AtomicReference<>();
            states.compute(key, (name, state) -> {
                if (state == null) {
                    return null;
                }
                if (--state.readers > 0) {
                    return state;
                }
                deletion.set(state.pendingDeletion);
                return null;
            });
            if (deletion.get() != null) {
                deletion.get().accept(key);
            }
        }
    }
}
