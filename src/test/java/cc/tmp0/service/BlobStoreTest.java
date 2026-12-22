package cc.tmp0.service;

import cc.tmp0.config.StorageConfig;
import cc.tmp0.security.BlobLeases;
import cc.tmp0.security.FileEncryptionService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Against a real S3-compatible server (RustFS; MinIO no longer publishes images). Needs Docker. */
@Testcontainers
class BlobStoreTest {

    private static final String BUCKET = "tmp0-test";
    private static final String ACCESS_KEY = "tmp0test";
    private static final String SECRET_KEY = "tmp0testsecret";

    @Container
    static final GenericContainer<?> S3_SERVER = new GenericContainer<>("rustfs/rustfs:1.0.7")
            .withEnv("RUSTFS_ACCESS_KEY", ACCESS_KEY)
            .withEnv("RUSTFS_SECRET_KEY", SECRET_KEY)
            .withExposedPorts(9000)
            .waitingFor(Wait.forHttp("/health").forPort(9000));

    private static S3Client admin;

    private final FileEncryptionService encryption = new FileEncryptionService(null);
    private String prefix;
    private BlobStore store;

    private static String endpoint() {
        return "http://" + S3_SERVER.getHost() + ":" + S3_SERVER.getMappedPort(9000);
    }

    @BeforeAll
    static void createBucket() {
        admin = S3Client.builder()
                .endpointOverride(URI.create(endpoint()))
                .region(Region.US_EAST_1)
                .forcePathStyle(true)
                .credentialsProvider(StaticCredentialsProvider.create(AwsBasicCredentials.create(ACCESS_KEY, SECRET_KEY)))
                .build();
        admin.createBucket(b -> b.bucket(BUCKET));
    }

    @AfterAll
    static void closeAdmin() {
        admin.close();
    }

    @BeforeEach
    void newStore() {
        // A prefix per test, so no test sees another one's files
        prefix = "t-" + UUID.randomUUID() + "/";
        StorageConfig config = new StorageConfig();
        config.getS3().setEndpoint(endpoint());
        config.getS3().setBucket(BUCKET);
        config.getS3().setPrefix(prefix);
        config.getS3().setAccessKey(ACCESS_KEY);
        config.getS3().setSecretKey(SECRET_KEY);
        config.getS3().setPathStyle(true);
        store = new BlobStore(config, new BlobLeases());
    }

    private byte[] putEncrypted(String name, int size, Path dir) throws Exception {
        byte[] plain = new byte[size];
        new Random(size).nextBytes(plain);
        try (BlobStore.Upload upload = store.upload(name, dir.resolve(name))) {
            encryption.encryptFile(new ByteArrayInputStream(plain), upload.output());
            upload.complete();
        }
        return plain;
    }

    private static int pendingUploads(String prefix) {
        return admin.listMultipartUploads(b -> b.bucket(BUCKET).prefix(prefix)).uploads().size();
    }

    @Test
    void aLargeFileGoesUpInPartsAndComesBackWhole(@TempDir Path dir) throws Exception {
        // 40 MiB: two full parts and a short last one
        byte[] plain = putEncrypted("large_1.enc", (int) (2.5 * BlobStore.PART_SIZE), dir);

        try (InputStream in = encryption.decrypt(store.open("large_1.enc"))) {
            assertArrayEquals(plain, in.readAllBytes());
        }
        assertEquals(0, pendingUploads(prefix));
        assertFalse(Files.exists(dir.resolve("large_1.enc")), "the staging file is removed");
    }

    @Test
    void anUploadThatIsNotCompletedLeavesNothingBehind(@TempDir Path dir) throws Exception {
        byte[] plain = new byte[(int) (2.5 * BlobStore.PART_SIZE)];
        try (BlobStore.Upload upload = store.upload("refused_1.enc", dir.resolve("refused_1.enc"))) {
            encryption.encryptFile(new ByteArrayInputStream(plain), upload.output());
            // refused by a content check: never completed
        }
        assertTrue(store.list().isEmpty());
        assertEquals(0, pendingUploads(prefix), "parts already sent are aborted");
        assertFalse(Files.exists(dir.resolve("refused_1.enc")));
    }

    @Test
    void theStartupWipeAbortsUnfinishedUploads() {
        admin.createMultipartUpload(b -> b.bucket(BUCKET).key(prefix + "crashed_1.enc"));
        assertEquals(1, pendingUploads(prefix));

        // The hourly sweep leaves an upload alone that may still be running
        store.abortUnfinished(java.time.Instant.now().minusSeconds(3600));
        assertEquals(1, pendingUploads(prefix));

        store.deleteAll();
        assertEquals(0, pendingUploads(prefix));
    }

    private void awaitGone(String name) throws InterruptedException {
        for (int i = 0; i < 100 && store.list().containsKey(name); i++) {
            Thread.sleep(50);
        }
        assertFalse(store.list().containsKey(name), name + " should have been deleted");
    }

    @Test
    void storesAndReadsBackThroughTheCipher(@TempDir Path dir) throws Exception {
        byte[] plain = putEncrypted("abc_1.enc", 300_000, dir);

        try (InputStream in = encryption.decrypt(store.open("abc_1.enc"))) {
            assertArrayEquals(plain, in.readAllBytes());
        }
        assertTrue(store.list().containsKey("abc_1.enc"));
        assertNotNull(store.list().get("abc_1.enc"));
    }

    @Test
    void aMissingFileIsNoSuchFile() {
        assertThrows(NoSuchFileException.class, () -> store.open("missing_1.enc"));
    }

    @Test
    void namesThatAreNotStoredNamesNeverBecomeKeys() {
        assertThrows(SecurityException.class, () -> store.open("../other_1.enc"));
        assertThrows(SecurityException.class, () -> store.open("a/b_1.enc"));
        assertThrows(SecurityException.class, () -> store.deleteAsync("x.txt"));
    }

    @Test
    void deletionWaitsForTheLastReader(@TempDir Path dir) throws Exception {
        putEncrypted("read_1.enc", 200_000, dir);
        InputStream reading = store.open("read_1.enc");
        reading.read();

        store.deleteAsync("read_1.enc");
        Thread.sleep(300);
        assertTrue(store.list().containsKey("read_1.enc"), "deleted while still being read");

        reading.close();
        awaitGone("read_1.enc");
    }

    @Test
    void closingEarlyLeavesTheStoreUsable(@TempDir Path dir) throws Exception {
        byte[] plain = putEncrypted("big_1.enc", 8 * 1024 * 1024, dir);

        // Cancelled downloads: the connection is dropped rather than read to the end
        for (int i = 0; i < 5; i++) {
            try (InputStream in = encryption.decrypt(store.open("big_1.enc"))) {
                assertEquals(1024, in.readNBytes(1024).length);
            }
        }
        try (InputStream in = encryption.decrypt(store.open("big_1.enc"))) {
            assertArrayEquals(plain, in.readAllBytes());
        }
    }

    @Test
    void theStartupWipeTakesEverythingBelowThePrefixAndNothingElse(@TempDir Path dir) throws Exception {
        putEncrypted("one_1.enc", 10, dir);
        putEncrypted("two_2.enc", 10, dir);
        admin.putObject(b -> b.bucket(BUCKET).key(prefix + "foreign/thing.txt"), RequestBody.fromString("x"));
        String outside = "keep-" + UUID.randomUUID();
        admin.putObject(b -> b.bucket(BUCKET).key(outside), RequestBody.fromString("x"));

        assertEquals(2, store.list().size(), "foreign objects are not stored files");
        assertEquals(3, store.deleteAll());

        assertTrue(admin.listObjectsV2(b -> b.bucket(BUCKET).prefix(prefix)).contents().isEmpty());
        assertEquals(1, admin.listObjectsV2(b -> b.bucket(BUCKET).prefix(outside)).contents().size());
    }

    @Test
    void aPrefixWithoutSlashIsAFolderAndSparesItsNamesakes(@TempDir Path dir) throws Exception {
        String bare = "p" + UUID.randomUUID().toString().substring(0, 8);
        StorageConfig config = new StorageConfig();
        config.getS3().setEndpoint(endpoint());
        config.getS3().setBucket(BUCKET);
        config.getS3().setPrefix(bare);
        config.getS3().setAccessKey(ACCESS_KEY);
        config.getS3().setSecretKey(SECRET_KEY);
        config.getS3().setPathStyle(true);
        store = new BlobStore(config, new BlobLeases());
        putEncrypted("mine_1.enc", 10, dir);
        admin.putObject(b -> b.bucket(BUCKET).key(bare + "-backup/x"), RequestBody.fromString("x"));

        assertEquals(1, admin.listObjectsV2(b -> b.bucket(BUCKET).prefix(bare + "/")).contents().size());
        assertEquals(1, store.deleteAll());
        assertEquals(1, admin.listObjectsV2(b -> b.bucket(BUCKET).prefix(bare + "-backup/")).contents().size());
    }

    @Test
    void refusesToStartWithoutABucketOrPrefix() {
        StorageConfig config = new StorageConfig();
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> new BlobStore(config, new BlobLeases()));
        assertTrue(e.getMessage().contains("S3_BUCKET"));

        config.getS3().setBucket(BUCKET);
        config.getS3().setPrefix(" ");
        e = assertThrows(IllegalStateException.class, () -> new BlobStore(config, new BlobLeases()));
        assertTrue(e.getMessage().contains("S3_PREFIX"));
    }
}
