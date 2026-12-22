package cc.tmp0.util;

import org.springframework.http.HttpHeaders;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

/**
 * The response headers of a file download.
 *
 * <p>The bytes are whatever a stranger uploaded, and they are served from this site's own
 * origin. Three things keep them inert there:
 * <ul>
 *   <li>They are always an attachment, so a browser saves them instead of showing them.</li>
 *   <li>The content type the uploader declared is passed on only if a browser cannot run it.
 *       A file declared as HTML, SVG, XML, script or a style sheet goes out as
 *       application/octet-stream: "attachment" does not stop a page from loading such a URL
 *       with a script or link tag, and the site's own content security policy allows scripts
 *       from its own origin.</li>
 *   <li>A sandboxing content security policy, for anything that displays the response after all.</li>
 * </ul>
 */
public final class DownloadHeaders {

    private DownloadHeaders() {
    }

    /** Applied on top of the site-wide policy; a browser enforces both. */
    private static final String INERT_CSP = "default-src 'none'; sandbox";

    /** Fragments of content types that a browser executes, renders as a document or applies as styles. */
    private static final List<String> ACTIVE_TYPE_FRAGMENTS = List.of(
            "html", "xml", "svg", "script", "css", "flash", "x-component", "multipart/", "message/");

    /**
     * Headers for sending a stored file as a download.
     *
     * @param fileName            the name the uploader gave the file
     * @param declaredContentType the content type the uploader declared
     * @param size                the length of the body, or 0 if it is not known
     */
    public static ResponseEntity.BodyBuilder attachment(String fileName, String declaredContentType, long size) {
        ResponseEntity.BodyBuilder response = ResponseEntity.ok()
                .contentType(inertContentType(declaredContentType))
                .header(HttpHeaders.CONTENT_DISPOSITION, contentDisposition(fileName))
                .header("X-Content-Type-Options", "nosniff")
                .header("Content-Security-Policy", INERT_CSP)
                // One recipient's file: nothing on the way may keep a copy
                .header(HttpHeaders.CACHE_CONTROL, "no-store");
        if (size > 0) {
            // Lets clients show progress and notice a download that was cut short
            response.header(HttpHeaders.CONTENT_LENGTH, String.valueOf(size));
        }
        return response;
    }

    /**
     * The declared content type if a browser treats it as passive data, otherwise
     * application/octet-stream. Parameters other than a known charset are dropped.
     */
    public static MediaType inertContentType(String declared) {
        if (declared == null || declared.isBlank() || declared.length() > 255) {
            return MediaType.APPLICATION_OCTET_STREAM;
        }
        MediaType parsed;
        try {
            parsed = MediaType.parseMediaType(declared);
        } catch (InvalidMediaTypeException e) {
            return MediaType.APPLICATION_OCTET_STREAM;
        }
        if (parsed.isWildcardType() || parsed.isWildcardSubtype()) {
            return MediaType.APPLICATION_OCTET_STREAM;
        }
        String type = (parsed.getType() + "/" + parsed.getSubtype()).toLowerCase(Locale.ROOT);
        for (String fragment : ACTIVE_TYPE_FRAGMENTS) {
            if (type.contains(fragment)) {
                return MediaType.APPLICATION_OCTET_STREAM;
            }
        }
        Charset charset;
        try {
            charset = parsed.getCharset();
        } catch (IllegalArgumentException unknownCharset) {
            charset = null;
        }
        return charset != null
                ? new MediaType(parsed.getType(), parsed.getSubtype(), charset)
                : new MediaType(parsed.getType(), parsed.getSubtype());
    }

    /**
     * "attachment" with the file name in both forms: a plain ASCII one every client reads, and
     * the exact name as UTF-8 (RFC 5987) for names with other characters. Headers are Latin-1
     * on the wire, so writing such a name directly turned it into question marks.
     */
    public static String contentDisposition(String fileName) {
        String name = InputSanitizer.sanitizeFileName(fileName);
        StringBuilder ascii = new StringBuilder(name.length());
        boolean exact = true;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c >= 0x20 && c < 0x7F && c != '"' && c != '\\') {
                ascii.append(c);
            } else {
                ascii.append('_');
                exact = false;
            }
        }
        String header = "attachment; filename=\"" + ascii + "\"";
        return exact ? header : header + "; filename*=UTF-8''" + rfc5987(name);
    }

    private static String rfc5987(String value) {
        StringBuilder encoded = new StringBuilder(value.length() * 3);
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            char c = (char) (b & 0xFF);
            boolean attrChar = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || "!#$&+-.^_`|~".indexOf(c) >= 0;
            if (attrChar) {
                encoded.append(c);
            } else {
                encoded.append('%').append(Character.toUpperCase(Character.forDigit((b >> 4) & 0xF, 16)))
                        .append(Character.toUpperCase(Character.forDigit(b & 0xF, 16)));
            }
        }
        return encoded.toString();
    }
}
