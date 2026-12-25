package cc.tmp0.console;

import cc.tmp0.entity.Snippet;
import cc.tmp0.entity.UploadedFile;
import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.repository.UploadedFileRepository;
import cc.tmp0.service.TransparencyLogService;
import org.jline.utils.AttributedString;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;

import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** An 80-column terminal leaves commands 78 columns; no table row may be wider, whatever the names and flags. */
class ConsoleTablesTest {

    private static final int ROOM = 78;
    private static final String LONG = "a-very-long-name-".repeat(8) + ".tar.gz";
    private static final LocalDateTime NOW = LocalDateTime.now();

    @BeforeEach
    void eightyColumns() {
        ShellFormatter.setWidthSupplier(() -> ROOM);
    }

    @AfterEach
    void defaultWidth() {
        ShellFormatter.setWidthSupplier(() -> 120);
    }

    @Test
    void filesFitAndKeepEveryFlag() {
        UploadedFile worst = file("abcdefghijkl", LONG);
        worst.setClientEncrypted(true);
        worst.setBurnAfterReading(true);
        worst.setScanStatus("INFECTED");
        worst.setExecutable(true);
        worst.setMimeTypeMismatch(true);
        worst.setDownloadCount(9999);
        UploadedFileRepository files = mock(UploadedFileRepository.class);
        when(files.findAll(any(Pageable.class))).thenReturn(new PageImpl<>(
                List.of(worst, file("bbbbbbbbbbbb", "short.txt"), file("cccccccccccc", "写真".repeat(30)))));

        List<String> lines = rows(new FilesCommand(files, null, null).filesList(20));
        assertThat(line(lines, "abcdefghijkl")).endsWith("... E2EE BURN VIRUS EXE MIME!");
        assertThat(line(lines, "bbbbbbbbbbbb")).endsWith("  short.txt").contains(" 23h ");
        String header = line(lines, "Filename");
        assertThat(line(lines, "bbbbbbbbbbbb").indexOf("short.txt")).isEqualTo(header.indexOf("Filename"));
    }

    @Test
    void infectedFilesFit() {
        UploadedFile file = file("abcdefghijkl", LONG);
        file.setScanResult("Win.Test.".repeat(9));
        UploadedFileRepository files = mock(UploadedFileRepository.class);
        when(files.findByScanStatus("INFECTED")).thenReturn(List.of(file));

        SecurityCommand command = mock(SecurityCommand.class, org.mockito.Mockito.CALLS_REAL_METHODS);
        org.springframework.test.util.ReflectionTestUtils.setField(command, "fileRepository", files);
        assertThat(line(rows(command.infectedList()), "abcdefghijkl")).contains("Win.Test.");
    }

    @Test
    void snippetsFit() {
        Snippet snippet = Snippet.builder().snippetId("abcdefghijkl").title(LONG).language("a-language-nobody-knows")
                .lineCount(99_999).viewCount(99_999).uploadedAt(NOW).expiresAt(NOW.minusDays(1))
                .clientEncrypted(true).burnAfterReading(true).build();
        SnippetRepository snippets = mock(SnippetRepository.class);
        when(snippets.findAll(any(Pageable.class))).thenReturn(new PageImpl<>(List.of(snippet)));

        assertThat(line(rows(new SnippetsCommand(snippets, null).snippetsList(20)), "abcdefghijkl"))
                .contains(" expired ").endsWith("... E2EE BURN");
    }

    @Test
    void logEntriesFitAndLineUp() {
        TransparencyLogService log = mock(TransparencyLogService.class);
        when(log.getPublicLog(anyInt())).thenReturn(List.of(
                new TransparencyLogService.PublicLogEntry("1", "DOWNLOAD", 0, "a".repeat(64), "", true, 1_073_741_823L),
                new TransparencyLogService.PublicLogEntry("2", "UPLOAD", 0, "b".repeat(64), "", false, 5)));

        List<String> lines = rows(new LogCommand(log).recent(20));
        int hashes = line(lines, "Content Hash").indexOf("Content Hash");
        assertThat(line(lines, "DOWNLOAD").indexOf("aaaa")).isEqualTo(hashes);
        assertThat(line(lines, "UPLOAD").indexOf("bbbb")).isEqualTo(hashes);
    }

    private static UploadedFile file(String id, String name) {
        return UploadedFile.builder().fileId(id).originalFileName(name).fileSize(1_073_741_823L).downloadCount(0)
                .uploadedAt(NOW).expiresAt(NOW.plusHours(24)).scannedAt(NOW).build();
    }

    private static List<String> rows(String output) {
        List<AttributedString> lines = output.lines().map(AttributedString::fromAnsi).toList();
        assertThat(lines).allSatisfy(l -> assertThat(l.columnLength()).as(l.toString()).isLessThanOrEqualTo(ROOM));
        return lines.stream().map(AttributedString::toString).toList();
    }

    private static String line(List<String> lines, String part) {
        return lines.stream().filter(l -> l.contains(part)).findFirst().orElseThrow();
    }
}
