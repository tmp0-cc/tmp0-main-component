package cc.tmp0.console;

import cc.tmp0.entity.UploadedFile;
import cc.tmp0.repository.UploadedFileRepository;
import cc.tmp0.security.HashBlocklistService;
import cc.tmp0.service.FileStorageService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Component;

import java.time.format.DateTimeFormatter;
import java.util.List;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class FilesCommand {

    private final UploadedFileRepository fileRepository;
    private final FileStorageService fileStorageService;
    private final HashBlocklistService hashBlocklistService;

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    @Command(name = {"files", "list"}, group = "Files", description = "List uploaded files")
    public String filesList(@Option(longName = "limit", shortName = 'n', defaultValue = "20", description = "Max files to show (max 100)") int limit) {
        var page = fileRepository.findAll(PageRequest.of(0, Math.min(limit, 100), Sort.by(Sort.Direction.DESC, "uploadedAt")));
        List<UploadedFile> files = page.getContent();

        if (files.isEmpty()) {
            return info("No files found.");
        }

        var sb = new StringBuilder();
        sb.append(header("Uploaded Files"));
        sb.append(tableHeader("%-14s %-30s %10s %6s %-16s %-16s %s",
                "ID", "Filename", "Size", "DL", "Uploaded", "Expires", "Flags"));

        for (UploadedFile f : files) {
            String flags = buildFileFlags(f);
            String id = cyan(f.getFileId());
            String name = truncate(f.getOriginalFileName(), 30);
            String size = formatBytes(f.getFileSize());
            String dl = f.getDownloadCount() > 0 ? yellow(String.valueOf(f.getDownloadCount())) : dim("0");

            sb.append(String.format("%-24s %-30s %10s %16s %-16s %-16s %s%n",
                    id, name, size, dl,
                    f.getUploadedAt().format(FMT),
                    dim(f.getExpiresAt().format(FMT)),
                    flags));
        }

        sb.append(tableFooter(String.format("Showing %d of %,d total files", files.size(), page.getTotalElements())));
        return sb.toString();
    }

    @Command(name = {"files", "delete"}, group = "Files", description = "Delete a file by ID")
    public String filesDelete(@Option(longName = "id", completionProvider = "fileIdCompletion", shortName = 'i', required = true, description = "File ID to delete") String fileId) {
        var file = fileRepository.findByFileId(fileId);
        if (file.isEmpty()) {
            return error("File not found: " + fileId);
        }

        boolean deleted = fileStorageService.deleteFile(fileId);
        if (deleted) {
            return success("Deleted " + cyan(fileId) + " (" + file.get().getOriginalFileName() + ")");
        }
        return error("Failed to delete file: " + fileId);
    }

    @Command(name = {"files", "info"}, group = "Files", description = "Show detailed info for a file")
    public String filesInfo(@Option(longName = "id", completionProvider = "fileIdCompletion", shortName = 'i', required = true, description = "File ID") String fileId) {
        var optFile = fileRepository.findByFileId(fileId);
        if (optFile.isEmpty()) {
            return error("File not found: " + fileId);
        }

        UploadedFile f = optFile.get();
        var sb = new StringBuilder();
        sb.append(header("File: " + f.getFileId()));
        sb.append(keyValue("Filename:", f.getOriginalFileName(), 14));
        sb.append(keyValue("Content-Type:", f.getContentType(), 14));
        sb.append(keyValue("Size:", formatBytes(f.getFileSize()), 14));

        String dlText = String.valueOf(f.getDownloadCount());
        if (f.getMaxDownloads() != null) dlText += " / " + f.getMaxDownloads();
        sb.append(keyValue("Downloads:", dlText, 14));
        sb.append(keyValue("Views:", String.valueOf(f.getViewCount()), 14));
        sb.append(keyValue("Uploaded:", f.getUploadedAt().format(FMT), 14));
        sb.append(keyValue("Expires:", f.getExpiresAt().format(FMT), 14));
        sb.append(keyValue("Expired:", f.isExpired() ? red("YES") : green("no"), 14));

        sb.append("\n");
        sb.append(subheader("Security"));
        String enc = f.isClientEncrypted() ? green("E2EE") : (f.isPasswordProtected() ? yellow("Server-side") : dim("none"));
        sb.append(keyValue("Encryption:", enc, 14));
        sb.append(keyValue("Burn:", f.isBurnAfterReading() ? yellow("YES") : dim("no"), 14));

        String scanStatus = f.getScanStatus() != null ? f.getScanStatus() : "N/A";
        sb.append(keyValue("Scan:", colorizeStatus(scanStatus), 14));
        if ("INFECTED".equals(f.getScanStatus())) {
            sb.append(keyValue("Virus:", red(f.getScanResult()), 14));
        }

        sb.append(keyValue("Signed:", f.isSigned() ? green("YES") + dim(" (verified: " + f.isSignatureVerified() + ")") : dim("no"), 14));
        sb.append(keyValue("Risk:", colorizeRisk(f.getRiskLevel()), 14));

        if (f.getFileHash() != null) {
            sb.append("\n");
            sb.append(keyValue("SHA-256:", dim(f.getFileHash()), 14));
        }
        if (f.getOriginalHash() != null && !f.getOriginalHash().equals(f.getFileHash())) {
            sb.append(keyValue("Original SHA:", dim(f.getOriginalHash()), 14));
        }
        hashBlocklistService.find(f.getOriginalHash())
                .or(() -> hashBlocklistService.find(f.getFileHash()))
                .ifPresent(entry -> sb.append(keyValue("Blocked:", red(entry.describe()), 14)));

        return sb.toString();
    }

    private String buildFileFlags(UploadedFile f) {
        var flags = new StringBuilder();
        if (f.isClientEncrypted()) flags.append(colorizeFlag("E2EE")).append(" ");
        else if (f.isPasswordProtected()) flags.append(colorizeFlag("PW")).append(" ");
        if (f.isBurnAfterReading()) flags.append(colorizeFlag("BURN")).append(" ");
        if ("INFECTED".equals(f.getScanStatus())) flags.append(colorizeFlag("VIRUS")).append(" ");
        if (f.isExpired()) flags.append(colorizeFlag("EXPIRED")).append(" ");
        if (f.isExecutable()) flags.append(colorizeFlag("EXE")).append(" ");
        if (f.hasMimeTypeMismatch()) flags.append(colorizeFlag("MIME!")).append(" ");
        return flags.toString().trim();
    }

    private String colorizeRisk(String risk) {
        if (risk == null) return green("low");
        return switch (risk.toLowerCase()) {
            case "high" -> red(risk);
            case "medium" -> yellow(risk);
            default -> green(risk);
        };
    }
}
