package cc.tmp0.service;

import cc.tmp0.util.ImageMetadataStripper;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Locale;
import java.util.Set;

/**
 * Removes metadata from uploads before they are stored, so that nobody shares their GPS
 * position, camera, name or editing history without meaning to.
 *
 * <ul>
 *   <li><b>JPEG, PNG, WebP</b>: everything that is not needed to show the picture, see
 *       {@link ImageMetadataStripper}. Recognised by the content of the file, whatever name
 *       or type the client gave it.</li>
 *   <li><b>PDF</b>: the document information (author, title, producer, dates) and the XMP
 *       packet.</li>
 * </ul>
 * Other formats are stored as they come: GIF, BMP, TIFF, HEIC/AVIF, camera raw files, office
 * documents, audio, video and archives.
 */
@Service
@Slf4j
public class MetadataStrippingService {

    /** How many leading bytes of an upload {@link #appliesTo} needs to see. */
    public static final int HEAD_BYTES = 16;

    /** Stripping holds the whole file in memory, so larger files are stored unchanged. */
    private static final long MAX_STRIP_SIZE_BYTES = 25 * 1024 * 1024;

    /** PDFBox parses the whole document; beyond this size that takes too long and too much memory. */
    private static final long MAX_PDF_STRIP_SIZE_BYTES = 10 * 1024 * 1024;

    private static final byte[] PDF_MAGIC = "%PDF-".getBytes(StandardCharsets.US_ASCII);
    private static final Set<String> PDF_TYPES = Set.of("application/pdf", "application/x-pdf");

    @Value("${storage.metadata-stripping.enabled:true}")
    private boolean enabled;

    @Value("${storage.metadata-stripping.strip-images:true}")
    private boolean stripImages;

    @Value("${storage.metadata-stripping.strip-pdfs:true}")
    private boolean stripPdfs;

    /**
     * How much a PDF may unpack to while it is read, all its compressed streams together.
     * Generous for a document of 10 MB, and small against the heap; see {@link PdfDecodeBudget}.
     */
    long pdfDecodeBudgetBytes = Math.max(4 * 1024 * 1024,
            Math.min(64L * 1024 * 1024, Runtime.getRuntime().maxMemory() / 32));

    /** False if PDFBox could not be fitted with that limit; PDFs are then stored as they come. */
    private final boolean pdfDecodingBounded = PdfDecodeBudget.install();

    @PostConstruct
    void report() {
        if (enabled && stripPdfs && !pdfDecodingBounded) {
            log.error("PDF metadata is NOT being stripped: this version of PDFBox could not be given a limit "
                    + "on how much it unpacks, and without one a single upload can exhaust the heap");
        }
    }

    /**
     * Whether {@link #stripMetadata} would rewrite this upload. The storage path asks first,
     * because stripping needs the whole file in memory and nothing else does: an upload this
     * says no to is streamed to disk instead.
     *
     * @param head the first {@link #HEAD_BYTES} bytes of the upload (fewer if it is shorter)
     */
    public boolean appliesTo(byte[] head, String contentType, String fileName, long size) {
        if (!enabled || size > MAX_STRIP_SIZE_BYTES) {
            return false;
        }
        if (stripImages && ImageMetadataStripper.formatOf(head) != null) {
            return true;
        }
        return stripPdfs && pdfDecodingBounded && size <= MAX_PDF_STRIP_SIZE_BYTES
                && isPdf(head, contentType, fileName);
    }

    /**
     * Strip metadata from a file.
     *
     * @return the stripped bytes, or {@code fileBytes} itself (the same instance) if nothing was
     *         removed: stripping is off, the format is not handled, there was no metadata, or
     *         the file could not be parsed
     */
    public byte[] stripMetadata(byte[] fileBytes, String contentType, String fileName) {
        if (!enabled || fileBytes.length > MAX_STRIP_SIZE_BYTES) {
            return fileBytes;
        }
        try {
            if (stripImages && ImageMetadataStripper.formatOf(fileBytes) != null) {
                byte[] stripped = ImageMetadataStripper.strip(fileBytes);
                if (stripped != fileBytes) {
                    log.debug("Stripped image metadata ({} bytes -> {} bytes)", fileBytes.length, stripped.length);
                }
                return stripped;
            }
            if (stripPdfs && pdfDecodingBounded && fileBytes.length <= MAX_PDF_STRIP_SIZE_BYTES
                    && isPdf(fileBytes, contentType, fileName)) {
                return PdfDecodeBudget.within(pdfDecodeBudgetBytes, () -> stripPdfMetadata(fileBytes));
            }
        } catch (Exception | StackOverflowError | OutOfMemoryError e) {
            // A file that cannot be parsed is stored as it came; an upload is not refused for
            // it. The two errors are what a document built to hurt its parser ends in: nested
            // a million levels deep, or larger in memory than the limit above foresees.
            log.warn("Failed to strip metadata from file (type: {}): {}", contentType, e.toString());
        }
        return fileBytes;
    }

    /**
     * Strip metadata from PDF documents.
     * Removes author, title, subject, keywords, creator, producer, and dates.
     */
    private byte[] stripPdfMetadata(byte[] pdfBytes) throws Exception {
        try (PDDocument document = Loader.loadPDF(pdfBytes)) {
            // Clear document information (metadata)
            PDDocumentInformation info = new PDDocumentInformation();
            // Set empty/null values for all metadata fields
            info.setAuthor(null);
            info.setTitle(null);
            info.setSubject(null);
            info.setKeywords(null);
            info.setCreator(null);
            info.setProducer("tmp0.cc");  // Generic producer, no personal info
            info.setCreationDate((Calendar) null);
            info.setModificationDate((Calendar) null);

            document.setDocumentInformation(info);

            // Remove XMP metadata if present
            if (document.getDocumentCatalog().getMetadata() != null) {
                document.getDocumentCatalog().setMetadata(null);
            }

            ByteArrayOutputStream output = new ByteArrayOutputStream(pdfBytes.length);
            document.save(output);

            log.debug("Stripped metadata from PDF ({} bytes -> {} bytes)",
                    pdfBytes.length, output.size());

            return output.toByteArray();
        }
    }

    /** By content first; the declared type and the extension count too, for PDFs with bytes before their header. */
    private static boolean isPdf(byte[] head, String contentType, String fileName) {
        if (head.length >= PDF_MAGIC.length
                && Arrays.equals(head, 0, PDF_MAGIC.length, PDF_MAGIC, 0, PDF_MAGIC.length)) {
            return true;
        }
        if (contentType != null) {
            String type = contentType.toLowerCase(Locale.ROOT);
            int parameters = type.indexOf(';');
            if (PDF_TYPES.contains((parameters >= 0 ? type.substring(0, parameters) : type).strip())) {
                return true;
            }
        }
        return fileName != null && fileName.toLowerCase(Locale.ROOT).endsWith(".pdf");
    }

    public boolean isEnabled() {
        return enabled;
    }
}
