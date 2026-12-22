package cc.tmp0.security;

import cc.tmp0.security.UploadPatternService.UploadPattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;
import tools.jackson.databind.json.JsonMapper;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;

class UploadPatternServiceTest {

    private static final UploadPattern MALWARE = UploadPatternService.FIRST_PATTERN;
    private static final String SAFARI = MALWARE.userAgent();

    /** A ZIP local file header up to its flags, with bit 0 (encrypted) set or not. */
    private static byte[] localHeader(boolean encrypted) {
        return new byte[] {'P', 'K', 3, 4, 20, 0, (byte) (encrypted ? 1 : 0), 0, 0, 0};
    }

    @Test
    void recognisesEncryptedZips() {
        assertTrue(UploadPatternService.isEncryptedZip(localHeader(true)));
        assertFalse(UploadPatternService.isEncryptedZip(localHeader(false)));
        assertFalse(UploadPatternService.isEncryptedZip("not a zip at all".getBytes()));
        assertFalse(UploadPatternService.isEncryptedZip(new byte[0]));

        // An unencrypted folder entry ahead of the encrypted file
        byte[] folder = localHeader(false);
        byte[] file = localHeader(true);
        byte[] both = new byte[folder.length + 4 + file.length];
        System.arraycopy(folder, 0, both, 0, folder.length);
        System.arraycopy("dir/".getBytes(), 0, both, folder.length, 4);
        System.arraycopy(file, 0, both, folder.length + 4, file.length);
        assertTrue(UploadPatternService.isEncryptedZip(both));
    }

    @Test
    void matchesOnlyWhenEveryCriterionDoes() {
        Supplier<byte[]> encrypted = () -> localHeader(true);
        assertTrue(MALWARE.matches("archive.zip", SAFARI, 1, "1d", encrypted));
        assertTrue(MALWARE.matches("Archive.ZIP", SAFARI, 1, "24h", encrypted));

        assertFalse(MALWARE.matches("photos.zip", SAFARI, 1, "1d", encrypted));
        assertFalse(MALWARE.matches("archive.zip", SAFARI.replace("17.0", "17.1"), 1, "1d", encrypted));
        assertFalse(MALWARE.matches("archive.zip", null, 1, "1d", encrypted));
        assertFalse(MALWARE.matches("archive.zip", SAFARI, null, "1d", encrypted));
        assertFalse(MALWARE.matches("archive.zip", SAFARI, 2, "1d", encrypted));
        assertFalse(MALWARE.matches("archive.zip", SAFARI, 1, "7d", encrypted));
        assertFalse(MALWARE.matches("archive.zip", SAFARI, 1, "1d", () -> localHeader(false)));
    }

    @Test
    void emptyCriteriaMatchAnythingAndContentIsReadOnlyWhenAsked() {
        UploadPattern byName = new UploadPattern("x", "by name", "archive.zip", null, null, null, false, "t", null);
        assertTrue(byName.matches("archive.zip", null, null, null, () -> {
            throw new AssertionError("content read although no criterion needs it");
        }));
    }

    @Test
    void firstStartWritesTheFirstPatternAndADeletedOneStaysDeleted(@TempDir Path dataDir) throws Exception {
        UploadPatternService service = newService(dataDir);
        assertEquals(1, service.list().size());
        assertTrue(Files.exists(dataDir.resolve("upload-patterns.json")));

        assertTrue(service.remove(MALWARE.id(), "test"));
        UploadPattern added = service.add(" Bot ", "x.bin", "", 3, "1w", false, "test");
        assertEquals("Bot", added.name());
        assertNull(added.userAgent());
        assertEquals("7d", added.expires());

        UploadPattern reloaded = newService(dataDir).list().getFirst().pattern();
        assertEquals(added, reloaded);
        assertEquals(1, newService(dataDir).list().size());
    }

    @Test
    void refusesPatternsThatWouldBlockEverythingOrMakeNoSense(@TempDir Path dataDir) {
        UploadPatternService service = newService(dataDir);
        assertThrows(IllegalArgumentException.class, () -> service.add("all", " ", null, null, "", false, "t"));
        assertThrows(IllegalArgumentException.class, () -> service.add(" ", "a.zip", null, null, null, false, "t"));
        assertThrows(IllegalArgumentException.class, () -> service.add("n", null, null, 0, null, false, "t"));
        assertThrows(IllegalArgumentException.class, () -> service.add("n", null, null, null, "2y", false, "t"));
        assertEquals(1, service.list().size());
    }

    private static UploadPatternService newService(Path dataDir) {
        UploadPatternService service = new UploadPatternService(JsonMapper.builder().build());
        ReflectionTestUtils.setField(service, "uploadDir", dataDir.resolve("uploads").toString());
        service.init();
        return service;
    }
}
