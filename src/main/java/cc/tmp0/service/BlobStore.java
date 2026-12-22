package cc.tmp0.service;

import cc.tmp0.config.StorageConfig;
import cc.tmp0.security.BlobLeases;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.core.checksums.RequestChecksumCalculation;
import software.amazon.awssdk.core.checksums.ResponseChecksumValidation;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.http.apache5.Apache5HttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.MultipartUpload;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * The encrypted uploads, kept in S3 or an S3-compatible store under one prefix.
 *
 * <p>Deleting is all there is to deleting: an object store offers no way to overwrite what it
 * keeps, which is one reason every stored file is encrypted. A file that is still being read
 * (a download in progress) is deleted when its last reader is done, see {@link BlobLeases}.
 */
@Service
@Slf4j
public class BlobStore {

    /** A download holds its connection for as long as the client takes; Apache's default of 50 made the 51st wait. */
    private static final int MAX_CONNECTIONS = 1000;
    /** An expiry sweep that finds a thousand files must not send a thousand requests at once. */
    private static final int MAX_CONCURRENT_DELETIONS = 16;
    /** Stored names are made by FileStorageService ({id}_{millis}.enc); nothing else may become a key. */
    private static final Pattern STORED_NAME = Pattern.compile("[A-Za-z0-9_]+\\.enc");
    /** Multipart part size: above S3's 5 MiB minimum, and 128 parts for 2 GB of its 10,000 maximum. */
    static final long PART_SIZE = 16L * 1024 * 1024;
    /** Parts of one upload being sent at once. */
    private static final int PARTS_IN_FLIGHT = 4;

    private final S3Client s3;
    private final String bucket;
    private final String prefix;
    private final BlobLeases leases;
    private final Semaphore slots = new Semaphore(MAX_CONCURRENT_DELETIONS);
    private final ExecutorService executor = Executors.newThreadPerTaskExecutor(
            Thread.ofVirtual().name("tmp0-delete-", 0).factory());
    private final ExecutorService transfers = Executors.newThreadPerTaskExecutor(
            Thread.ofVirtual().name("tmp0-upload-part-", 0).factory());

    public BlobStore(StorageConfig storageConfig, BlobLeases leases) {
        StorageConfig.S3 config = storageConfig.getS3();
        if (isBlank(config.getBucket())) {
            throw new IllegalStateException("S3_BUCKET is not set. Uploads are stored in S3 or an S3-compatible store: "
                    + "set S3_BUCKET, S3_ENDPOINT (empty for AWS), S3_REGION, S3_ACCESS_KEY and S3_SECRET_KEY.");
        }
        // Everything below the prefix is deleted at every start: without one that is the whole
        // bucket, and without the slash "tmp0" would take "tmp0-backup/" along
        if (isBlank(config.getPrefix())) {
            throw new IllegalStateException("S3_PREFIX is empty. Everything below it is deleted at every start, "
                    + "so it must name this server's own folder, e.g. uploads/");
        }
        this.bucket = config.getBucket();
        this.prefix = config.getPrefix().endsWith("/") ? config.getPrefix() : config.getPrefix() + "/";
        this.leases = leases;

        var builder = S3Client.builder()
                .region(Region.of(config.getRegion()))
                .forcePathStyle(config.isPathStyle())
                // Checksums only where the API demands them: the SDK's newer default is refused
                // by several S3-compatible stores
                .requestChecksumCalculation(RequestChecksumCalculation.WHEN_REQUIRED)
                .responseChecksumValidation(ResponseChecksumValidation.WHEN_REQUIRED)
                .httpClientBuilder(Apache5HttpClient.builder().maxConnections(MAX_CONNECTIONS));
        if (!isBlank(config.getEndpoint())) {
            builder.endpointOverride(URI.create(config.getEndpoint()));
        }
        if (!isBlank(config.getAccessKey())) {
            builder.credentialsProvider(StaticCredentialsProvider.create(
                    AwsBasicCredentials.create(config.getAccessKey(), config.getSecretKey())));
        }
        this.s3 = builder.build();
        log.info("Uploads are stored in s3://{}/{}", bucket, prefix);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    /** The bucket and prefix, for the admin console. */
    public String location() {
        return "s3://" + bucket + "/" + prefix;
    }

    /**
     * Starts storing a file that is written to {@code staging} through {@link Upload#output()}.
     * Nothing is visible in the bucket before {@link Upload#complete()}; closing the upload
     * without completing it discards it, and either way removes the staging file.
     */
    public Upload upload(String name, Path staging) throws IOException {
        return new Upload(key(name), staging);
    }

    /**
     * A file on its way into the bucket. Once more than {@link #PART_SIZE} has been written,
     * each full part is sent while the rest is still being written, a few at a time: the
     * upload overlaps the encryption instead of following it, and parallel parts fill a link
     * that one stream cannot. A part is read back from the staging file by its byte range,
     * never held in memory, so the client library can also send it again on an error.
     *
     * <p>Not thread-safe: one thread writes, then completes or closes.
     */
    public final class Upload implements AutoCloseable {
        private final String key;
        private final Path staging;
        private final OutputStream file;
        private final OutputStream output;
        private final Semaphore inFlight = new Semaphore(PARTS_IN_FLIGHT);
        private final List<Future<CompletedPart>> parts = new ArrayList<>();
        private String uploadId;
        private long written;
        private long submitted;
        private boolean completed;
        /** Set when the upload is given up, so parts still waiting for their turn are not sent. */
        private volatile boolean abandoned;

        private Upload(String key, Path staging) throws IOException {
            this.key = key;
            this.staging = staging;
            this.file = Files.newOutputStream(staging);
            this.output = new OutputStream() {
                @Override
                public void write(int b) throws IOException {
                    write(new byte[] {(byte) b}, 0, 1);
                }

                @Override
                public void write(byte[] b, int off, int len) throws IOException {
                    file.write(b, off, len);
                    written += len;
                    // Strictly more than a part beyond what was sent: every part but the last is
                    // exactly PART_SIZE (R2 insists), and the last one is never empty
                    while (written - submitted > PART_SIZE) {
                        sendPart(PART_SIZE);
                    }
                }
            };
        }

        /** Where the file is written. Unbuffered writes reach the staging file at once, so a part can be read back. */
        public OutputStream output() {
            return output;
        }

        private void sendPart(long length) {
            if (uploadId == null) {
                uploadId = s3.createMultipartUpload(b -> b.bucket(bucket).key(key)).uploadId();
            }
            String id = uploadId;
            int number = parts.size() + 1;
            long offset = submitted;
            parts.add(transfers.submit(() -> {
                inFlight.acquire();
                // Every attempt opens the range anew; closed here, not left to the client library.
                // An open handle would keep the deleted staging file on a Linux disk until GC.
                List<InputStream> opened = Collections.synchronizedList(new ArrayList<>());
                try {
                    if (abandoned) {
                        return null; // refused meanwhile: the rest of the file is not sent at all
                    }
                    String etag = s3.uploadPart(b -> b.bucket(bucket).key(key).uploadId(id).partNumber(number),
                            RequestBody.fromContentProvider(() -> {
                                InputStream in = range(staging, offset, length);
                                opened.add(in);
                                return in;
                            }, length, "application/octet-stream")).eTag();
                    return CompletedPart.builder().partNumber(number).eTag(etag).build();
                } finally {
                    inFlight.release();
                    synchronized (opened) {
                        for (InputStream in : opened) {
                            try {
                                in.close();
                            } catch (IOException ignored) {
                                // closing a read-only file channel has nothing left to lose
                            }
                        }
                    }
                }
            }));
            submitted += length;
        }

        /** Makes the file visible in the bucket, complete. */
        public void complete() throws IOException {
            file.close();
            if (uploadId == null) {
                s3.putObject(b -> b.bucket(bucket).key(key), RequestBody.fromFile(staging));
            } else {
                sendPart(written - submitted);
                List<CompletedPart> done = new ArrayList<>();
                for (Future<CompletedPart> part : parts) {
                    try {
                        done.add(part.get());
                    } catch (ExecutionException e) {
                        throw new IOException("A part of the upload failed", e.getCause());
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new IOException("Interrupted while uploading", e);
                    }
                }
                s3.completeMultipartUpload(b -> b.bucket(bucket).key(key).uploadId(uploadId)
                        .multipartUpload(m -> m.parts(done)));
            }
            completed = true;
        }

        /** Discards the upload unless it was completed, and removes the staging file. */
        @Override
        public void close() {
            try {
                file.close();
            } catch (IOException ignored) {
                // the staging file is deleted below either way
            }
            if (!completed && uploadId != null) {
                abandoned = true;
                // Parts still on their way could land after the abort and keep it from taking
                // effect; with abandoned set, only the few already being sent are waited for
                for (Future<CompletedPart> part : parts) {
                    try {
                        part.get();
                    } catch (Exception ignored) {
                        // a failed part is exactly what is being discarded
                    }
                }
                try {
                    s3.abortMultipartUpload(b -> b.bucket(bucket).key(key).uploadId(uploadId));
                } catch (RuntimeException e) {
                    // The startup wipe aborts what is left over
                    log.warn("Could not abort an unfinished upload: {}", e.getMessage());
                }
            }
            try {
                Files.deleteIfExists(staging);
            } catch (IOException e) {
                log.warn("Could not delete staged upload {}: {}", staging.getFileName(), e.getMessage());
            }
        }
    }

    /** {@code length} bytes of {@code file} from {@code offset} on. */
    private static InputStream range(Path file, long offset, long length) {
        try {
            FileChannel channel = FileChannel.open(file).position(offset);
            return new FilterInputStream(Channels.newInputStream(channel)) {
                private long left = length;

                @Override
                public int read() throws IOException {
                    if (left <= 0) {
                        return -1;
                    }
                    int b = super.read();
                    if (b >= 0) {
                        left--;
                    }
                    return b;
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    if (left <= 0) {
                        return -1;
                    }
                    int n = super.read(b, off, (int) Math.min(len, left));
                    if (n > 0) {
                        left -= n;
                    }
                    return n;
                }
            };
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Opens a stored file for reading. Until the stream is closed it holds a lease, so a
     * deletion requested meanwhile waits for it.
     *
     * @throws NoSuchFileException if the bucket has no such file
     */
    public InputStream open(String name) throws NoSuchFileException {
        String key = key(name);
        BlobLeases.Lease lease = leases.read(name);
        ResponseInputStream<GetObjectResponse> response;
        try {
            response = s3.getObject(b -> b.bucket(bucket).key(key));
        } catch (RuntimeException e) {
            lease.close();
            if (e instanceof S3Exception s3Error && s3Error.statusCode() == 404) {
                throw new NoSuchFileException(name);
            }
            throw e;
        }
        return new FilterInputStream(response) {
            private boolean closed;

            @Override
            public void close() throws IOException {
                if (closed) {
                    return;
                }
                closed = true;
                try {
                    // Closed before its end, the connection would read the rest of the body so
                    // it can be reused: a cancelled 2 GB download fetched in full. Dropped instead.
                    if (response.read() >= 0) {
                        response.abort();
                    }
                } catch (IOException e) {
                    response.abort();
                } finally {
                    try {
                        response.close();
                    } finally {
                        lease.close();
                    }
                }
            }
        };
    }

    /**
     * Deletes a stored file in the background: after its last reader has finished, and with
     * only a few deletions running at a time. Returns immediately; a missing file is no error.
     */
    public void deleteAsync(String name) {
        String key = key(name);
        leases.whenUnread(name, unread -> executor.execute(() -> {
            if (delete(key)) {
                log.info("File deleted: {}", name);
            }
        }));
    }

    /** Every stored file below the prefix, by name, with the time it was written. Foreign objects are left out. */
    public Map<String, Instant> list() {
        Map<String, Instant> files = new HashMap<>();
        for (S3Object object : objects()) {
            String name = object.key().substring(prefix.length());
            if (STORED_NAME.matcher(name).matches()) {
                files.put(name, object.lastModified());
            }
        }
        return files;
    }

    private Iterable<S3Object> objects() {
        return s3.listObjectsV2Paginator(b -> b.bucket(bucket).prefix(prefix)).contents();
    }

    /**
     * Deletes everything below the prefix and waits until that is done. Fails if the bucket
     * cannot be listed, which at startup is the moment to find out about wrong settings.
     *
     * @return how many files were deleted
     */
    public int deleteAll() {
        AtomicInteger deleted = new AtomicInteger();
        try (ExecutorService deletions = Executors.newVirtualThreadPerTaskExecutor()) {
            // Whatever lies below the prefix goes, as everything in the upload directory used to
            for (S3Object object : objects()) {
                deletions.execute(() -> {
                    if (delete(object.key())) {
                        deleted.incrementAndGet();
                    }
                });
            }
        }
        abortUnfinished(Instant.MAX);
        return deleted.get();
    }

    /**
     * Aborts multipart uploads below the prefix that were started before {@code before}: left
     * over when an abort failed or the server stopped mid-upload. They are no objects, so no
     * listing of files sees them, yet the provider keeps (and bills) their parts.
     */
    public void abortUnfinished(Instant before) {
        try {
            for (MultipartUpload pending : s3.listMultipartUploadsPaginator(b -> b.bucket(bucket).prefix(prefix)).uploads()) {
                if (pending.initiated() == null || pending.initiated().isBefore(before)) {
                    s3.abortMultipartUpload(b -> b.bucket(bucket).key(pending.key()).uploadId(pending.uploadId()));
                }
            }
        } catch (RuntimeException e) {
            log.warn("Could not abort unfinished uploads below {}: {}", prefix, e.getMessage());
        }
    }

    private boolean delete(String key) {
        slots.acquireUninterruptibly();
        try {
            s3.deleteObject(b -> b.bucket(bucket).key(key));
            return true;
        } catch (RuntimeException e) {
            // A file whose row is gone is tried again by the hourly orphan sweep
            log.error("Deleting {} failed: {}", key, e.getMessage());
            return false;
        } finally {
            slots.release();
        }
    }

    /** Defence in depth, as the path check of the upload directory was: a stored name never leaves the prefix. */
    private String key(String name) {
        if (name == null || !STORED_NAME.matcher(name).matches()) {
            log.error("Invalid stored file name: {}", name);
            throw new SecurityException("Invalid stored file name");
        }
        return prefix + name;
    }

    @PreDestroy
    void shutdown() {
        // Uploads still running fail and abort themselves, which the next start would do as well
        transfers.shutdownNow();
        executor.shutdown();
        try {
            // Give queued deletions a moment; what is left is wiped at the next start anyway
            if (!executor.awaitTermination(10, TimeUnit.SECONDS)) {
                executor.shutdownNow();
            }
        } catch (InterruptedException e) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
        s3.close();
    }
}
