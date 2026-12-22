package cc.tmp0.service;

import cc.tmp0.config.StorageConfig;
import cc.tmp0.security.RateLimiterService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockMultipartFile;

import java.io.InputStream;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Random;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** The upload API's chunks are larger than the web page's, and each session keeps its own size. */
class ChunkUploadServiceTest {

    private static final int WEB_CHUNK = 100;
    private static final int API_CHUNK = 1000;
    private static final String CLIENT = "203.0.113.7";

    @TempDir
    Path chunks;

    private ChunkUploadService service;

    @BeforeEach
    void start() {
        StorageConfig config = new StorageConfig();
        config.setChunksDir(chunks.toString());
        config.setMaxFileSizeBytes(10_000);
        config.getChunked().setChunkSizeBytes(WEB_CHUNK);
        config.getChunked().setApiChunkSizeBytes(API_CHUNK);
        RateLimiterService rateLimiter = mock(RateLimiterService.class);
        when(rateLimiter.hashIp(anyString())).thenAnswer(call -> "hash-" + call.getArgument(0));
        service = new ChunkUploadService(config, mock(FileStorageService.class), rateLimiter);
        service.init();
    }

    @Test
    void anApiUploadArrivesWholeInChunksOfTheApiSize() throws Exception {
        byte[] file = new byte[2500];
        new Random(7).nextBytes(file);

        String id = service.initApiUpload("backup.tar", file.length, CLIENT);
        assertThat(service.getProgress(id, CLIENT).totalChunks()).isEqualTo(3);

        // Out of order, as the API allows
        assertThat(service.uploadChunk(id, 2, chunk(file, 2000, 2500), CLIENT)).isTrue();
        assertThat(service.uploadChunk(id, 0, chunk(file, 0, 1000), CLIENT)).isTrue();
        assertThatThrownBy(() -> service.completeUpload(id, CLIENT))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class)
                .hasMessageContaining("2/3");
        assertThat(service.uploadChunk(id, 1, chunk(file, 1000, 2000), CLIENT)).isTrue();

        try (var completed = service.completeUpload(id, CLIENT);
             InputStream in = completed.asMultipartFile("application/octet-stream").getInputStream()) {
            assertThat(completed.fileName()).isEqualTo("backup.tar");
            assertThat(in.readAllBytes()).isEqualTo(file);
        }
    }

    @Test
    void everyChunkButTheLastHasExactlyTheChunkSize() {
        byte[] file = new byte[1500];
        String id = service.initApiUpload("a.bin", file.length, CLIENT);

        assertThatThrownBy(() -> service.uploadChunk(id, 0, chunk(file, 0, 999), CLIENT))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class)
                .hasMessageContaining("1000 bytes");
        assertThatThrownBy(() -> service.uploadChunk(id, 1, chunk(file, 0, 1000), CLIENT))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class)
                .hasMessageContaining("500 bytes");
        assertThatThrownBy(() -> service.uploadChunk(id, 2, chunk(file, 0, 1), CLIENT))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class);
    }

    @Test
    void theWebPageKeepsItsOwnChunkSize() throws Exception {
        String web = service.initUpload("page.bin", 250, 3, CLIENT);
        String api = service.initApiUpload("api.bin", 250, CLIENT);

        assertThat(service.uploadChunk(web, 0, chunk(new byte[250], 0, WEB_CHUNK), CLIENT)).isTrue();
        assertThat(service.getProgress(api, CLIENT).totalChunks()).isEqualTo(1);
        assertThat(service.uploadChunk(api, 0, chunk(new byte[250], 0, 250), CLIENT)).isTrue();
        // The web page still has to announce its chunks to match its own size
        assertThatThrownBy(() -> service.initUpload("page.bin", 250, 1, CLIENT))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class);
    }

    @Test
    void refusesFilesOverTheLimitBeforeAnythingIsSent() {
        assertThatThrownBy(() -> service.initApiUpload("big.bin", 10_001, CLIENT))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class)
                .hasMessageContaining("maximum size");
        assertThatThrownBy(() -> service.initApiUpload("huge.bin", Long.MAX_VALUE, CLIENT))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class)
                .hasMessageContaining("maximum size");
        assertThatThrownBy(() -> service.initApiUpload("empty.bin", 0, CLIENT))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class);
    }

    @Test
    void acceptsEveryFileTypeButNoPathAsAName() {
        assertThatThrownBy(() -> service.initApiUpload("../a.bin", 10, CLIENT))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class)
                .hasMessage("Invalid filename characters");
        // Refused uploads hold no session: three of these are allowed at a time, and all three still fit
        assertThat(service.initApiUpload("system.iso", 10, CLIENT)).isNotNull();
        assertThat(service.initUpload("setup.EXE.e2e", 10, 1, CLIENT)).isNotNull();
        assertThat(service.initApiUpload("invoice.pdf.exe", 10, CLIENT)).isNotNull();
    }

    @Test
    void anUploadBelongsToTheAddressThatStartedIt() {
        String id = service.initApiUpload("a.bin", 10, CLIENT);
        assertThat(service.getProgress(id, "198.51.100.1")).isNull();
        assertThatThrownBy(() -> service.uploadChunk(id, 0, chunk(new byte[10], 0, 10), "198.51.100.1"))
                .isInstanceOf(ChunkUploadService.UploadRefusedException.class);
    }

    private static MockMultipartFile chunk(byte[] file, int from, int to) {
        return new MockMultipartFile("chunk", "chunk", "application/octet-stream", Arrays.copyOfRange(file, from, to));
    }
}
