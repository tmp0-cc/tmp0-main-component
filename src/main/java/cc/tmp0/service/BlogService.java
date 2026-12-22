package cc.tmp0.service;

import cc.tmp0.dto.BlogPost;
import cc.tmp0.dto.BlogPostInput;
import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.commonmark.Extension;
import org.commonmark.ext.gfm.tables.TablesExtension;
import org.commonmark.node.AbstractVisitor;
import org.commonmark.node.Heading;
import org.commonmark.node.Node;
import org.commonmark.node.Paragraph;
import org.commonmark.parser.Parser;
import org.commonmark.renderer.html.DefaultUrlSanitizer;
import org.commonmark.renderer.html.HtmlRenderer;
import org.commonmark.renderer.text.TextContentRenderer;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.text.Normalizer;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Blog posts, stored as one Markdown file per post in {@code app.blog.dir}.
 *
 * <p>A file is {@code <slug>.md} and starts with a small header:
 * <pre>
 * ---
 * title: A calmer tmp0
 * date: 2026-11-04
 * tag: Design
 * summary: One or two sentences for the list and the feed.
 * draft: true
 * ---
 *
 * The body, in Markdown.
 * </pre>
 * Only {@code title} is required. Files are the single source of truth, so a post can be
 * written in the team editor or dropped into the directory by hand; the directory is
 * re-read when a file in it changes, checked at most every {@value #RECHECK_SECONDS} seconds.
 *
 * <p>The rendered HTML is safe to insert unescaped: raw HTML in the Markdown is shown as
 * text, and link targets other than relative paths, http, https and mailto are dropped.
 */
@Service
@Slf4j
public class BlogService {

    public static final int MAX_TITLE = 140;
    public static final int MAX_SLUG = 80;
    public static final int MAX_TAG = 30;
    public static final int MAX_SUMMARY = 300;
    public static final int MAX_BODY = 100_000;

    private static final Pattern SLUG = Pattern.compile("[a-z0-9]+(?:-[a-z0-9]+)*");
    private static final String FENCE = "---";
    private static final String EXTENSION = ".md";
    private static final int WORDS_PER_MINUTE = 200;
    private static final int DERIVED_SUMMARY_LENGTH = 220;
    private static final long RECHECK_SECONDS = 2;
    private static final ZoneId ZONE = ZoneId.of("Europe/Berlin");

    private static final Comparator<BlogPost> NEWEST_FIRST =
            Comparator.comparing(BlogPost::date).reversed().thenComparing(BlogPost::slug);

    @Getter
    private final Path directory;
    private final Parser parser;
    private final HtmlRenderer htmlRenderer;
    private final TextContentRenderer textRenderer;

    private final Object lock = new Object();
    private volatile Snapshot snapshot = Snapshot.STALE;
    private volatile long checkedAtNanos;

    private record Snapshot(String fingerprint, Map<String, BlogPost> bySlug, List<BlogPost> newestFirst) {
        static final Snapshot STALE = new Snapshot("\u0000stale", Map.of(), List.of());
    }

    /** Thrown by {@link #save} with every problem found, worded for the person filling in the form. */
    public static class BlogValidationException extends RuntimeException {
        @Getter
        private final List<String> errors;

        public BlogValidationException(List<String> errors) {
            super(String.join(" ", errors));
            this.errors = List.copyOf(errors);
        }
    }

    public BlogService(@Value("${app.blog.dir:./data/blog}") String directory) {
        this.directory = Path.of(directory).toAbsolutePath().normalize();
        List<Extension> extensions = List.of(TablesExtension.create());
        this.parser = Parser.builder().extensions(extensions).build();
        this.htmlRenderer = HtmlRenderer.builder()
                .extensions(extensions)
                .escapeHtml(true)
                .sanitizeUrls(true)
                .urlSanitizer(new DefaultUrlSanitizer(List.of("http", "https", "mailto")))
                .build();
        this.textRenderer = TextContentRenderer.builder().extensions(extensions).build();
    }

    @PostConstruct
    void logLocation() {
        log.info("Blog: posts are read from {}", directory);
    }

    // ==================== Reading ====================

    /** Posts visible to everyone, newest first. */
    public List<BlogPost> published() {
        return current().newestFirst().stream().filter(post -> !post.draft()).toList();
    }

    /** Every post including drafts, newest first. For the team. */
    public List<BlogPost> all() {
        return current().newestFirst();
    }

    /** Any post, drafts included; the caller decides who may see a draft. */
    public Optional<BlogPost> find(String slug) {
        if (!isValidSlug(slug)) {
            return Optional.empty();
        }
        return Optional.ofNullable(current().bySlug().get(slug));
    }

    /** Tags in use, for suggestions in the editor. */
    public List<String> tags() {
        return current().newestFirst().stream()
                .map(BlogPost::tag)
                .filter(tag -> !tag.isEmpty())
                .distinct()
                .sorted(String.CASE_INSENSITIVE_ORDER)
                .toList();
    }

    public static boolean isValidSlug(String slug) {
        return slug != null && slug.length() <= MAX_SLUG && SLUG.matcher(slug).matches();
    }

    /** "Größe & Tempo: 2 GB!" becomes "grosse-tempo-2-gb". */
    public static String slugify(String title) {
        if (title == null) {
            return "";
        }
        String ascii = Normalizer.normalize(title.replace("ß", "ss"), Normalizer.Form.NFD)
                .replaceAll("\\p{M}", "")
                .toLowerCase(Locale.ROOT);
        String slug = ascii.replaceAll("[^a-z0-9]+", "-").replaceAll("(^-+|-+$)", "");
        if (slug.length() > MAX_SLUG) {
            slug = slug.substring(0, MAX_SLUG);
            int lastHyphen = slug.lastIndexOf('-');
            if (lastHyphen > MAX_SLUG / 2) {
                slug = slug.substring(0, lastHyphen);
            }
            slug = slug.replaceAll("-+$", "");
        }
        return slug;
    }

    private Snapshot current() {
        Snapshot cached = snapshot;
        long now = System.nanoTime();
        if (cached != Snapshot.STALE && now - checkedAtNanos < TimeUnit.SECONDS.toNanos(RECHECK_SECONDS)) {
            return cached;
        }
        synchronized (lock) {
            String fingerprint = fingerprint();
            if (!snapshot.fingerprint().equals(fingerprint)) {
                snapshot = load(fingerprint);
            }
            checkedAtNanos = System.nanoTime();
            return snapshot;
        }
    }

    /** Name, size and modification time of every post file: changes whenever a post does. */
    private String fingerprint() {
        if (!Files.isDirectory(directory)) {
            return "";
        }
        try (Stream<Path> files = Files.list(directory)) {
            StringBuilder fingerprint = new StringBuilder();
            for (Path file : files.filter(BlogService::isPostFile).sorted().toList()) {
                BasicFileAttributes attributes = Files.readAttributes(file, BasicFileAttributes.class);
                fingerprint.append(file.getFileName()).append(':')
                        .append(attributes.size()).append(':')
                        .append(attributes.lastModifiedTime().toMillis()).append('|');
            }
            return fingerprint.toString();
        } catch (IOException e) {
            log.warn("Blog: cannot list {}: {}", directory, e.getMessage());
            return snapshot.fingerprint();
        }
    }

    private Snapshot load(String fingerprint) {
        Map<String, BlogPost> bySlug = new HashMap<>();
        if (Files.isDirectory(directory)) {
            try (Stream<Path> files = Files.list(directory)) {
                for (Path file : files.filter(BlogService::isPostFile).toList()) {
                    try {
                        BlogPost post = read(file);
                        bySlug.put(post.slug(), post);
                    } catch (IOException | IllegalArgumentException e) {
                        log.warn("Blog: skipping {}: {}", file.getFileName(), e.getMessage());
                    }
                }
            } catch (IOException e) {
                log.warn("Blog: cannot read {}: {}", directory, e.getMessage());
            }
        }
        List<BlogPost> newestFirst = bySlug.values().stream().sorted(NEWEST_FIRST).toList();
        return new Snapshot(fingerprint, Map.copyOf(bySlug), newestFirst);
    }

    private static boolean isPostFile(Path file) {
        String name = file.getFileName().toString();
        return name.endsWith(EXTENSION)
                && isValidSlug(name.substring(0, name.length() - EXTENSION.length()))
                && Files.isRegularFile(file);
    }

    private BlogPost read(Path file) throws IOException {
        String name = file.getFileName().toString();
        String slug = name.substring(0, name.length() - EXTENSION.length());
        LocalDate fileDate = LocalDate.ofInstant(Files.getLastModifiedTime(file).toInstant(), ZONE);
        return parse(slug, Files.readString(file, StandardCharsets.UTF_8), fileDate);
    }

    /** Reads the header and renders the body. A missing or broken date falls back to {@code fallbackDate}. */
    BlogPost parse(String slug, String text, LocalDate fallbackDate) {
        String content = text.replace("\r\n", "\n").replace('\r', '\n');
        if (content.startsWith("﻿")) {
            content = content.substring(1);
        }

        Map<String, String> header = new HashMap<>();
        String body = content;
        String[] lines = content.split("\n", -1);
        if (lines.length > 0 && lines[0].strip().equals(FENCE)) {
            int end = -1;
            for (int i = 1; i < lines.length; i++) {
                if (lines[i].strip().equals(FENCE)) {
                    end = i;
                    break;
                }
                int colon = lines[i].indexOf(':');
                if (colon > 0) {
                    header.put(lines[i].substring(0, colon).strip().toLowerCase(Locale.ROOT),
                            lines[i].substring(colon + 1).strip());
                }
            }
            if (end < 0) {
                throw new IllegalArgumentException("the header has no closing ---");
            }
            body = String.join("\n", List.of(lines).subList(end + 1, lines.length));
        }

        String title = header.getOrDefault("title", "");
        if (title.isEmpty()) {
            throw new IllegalArgumentException("no title in the header");
        }
        LocalDate date = fallbackDate;
        if (header.containsKey("date")) {
            try {
                date = LocalDate.parse(header.get("date"));
            } catch (DateTimeParseException e) {
                log.warn("Blog: {} has an unreadable date '{}', using the file date", slug, header.get("date"));
            }
        }
        String draft = header.getOrDefault("draft", "false");

        body = body.strip();
        Node document = parser.parse(body);
        document.accept(new AbstractVisitor() {
            // The page already has the title as its only h1
            @Override
            public void visit(Heading heading) {
                if (heading.getLevel() == 1) {
                    heading.setLevel(2);
                }
                visitChildren(heading);
            }
        });

        String summary = header.getOrDefault("summary", "");
        if (summary.isEmpty()) {
            summary = firstParagraph(document);
        }
        String plainText = textRenderer.render(document);
        int words = plainText.isBlank() ? 0 : plainText.strip().split("\\s+").length;

        return new BlogPost(slug, title, date, header.getOrDefault("tag", ""), summary,
                draft.equalsIgnoreCase("true") || draft.equalsIgnoreCase("yes"),
                body, htmlRenderer.render(document),
                Math.max(1, (words + WORDS_PER_MINUTE - 1) / WORDS_PER_MINUTE));
    }

    private String firstParagraph(Node document) {
        for (Node node = document.getFirstChild(); node != null; node = node.getNext()) {
            if (node instanceof Paragraph) {
                String text = textRenderer.render(node).replaceAll("\\s+", " ").strip();
                if (text.length() <= DERIVED_SUMMARY_LENGTH) {
                    return text;
                }
                String cut = text.substring(0, DERIVED_SUMMARY_LENGTH);
                int lastSpace = cut.lastIndexOf(' ');
                return (lastSpace > DERIVED_SUMMARY_LENGTH / 2 ? cut.substring(0, lastSpace) : cut) + "…";
            }
        }
        return "";
    }

    // ==================== Writing ====================

    /**
     * Creates a post, or replaces {@code originalSlug} when editing. Changing the slug of an
     * existing post renames its file, so its old address stops working.
     *
     * @throws BlogValidationException with every problem in the input
     * @throws UncheckedIOException    when the directory cannot be written
     */
    public BlogPost save(BlogPostInput input, String originalSlug) {
        List<String> errors = new ArrayList<>();

        String title = singleLine(input.title());
        if (title.isEmpty()) {
            errors.add("Give the post a title.");
        } else if (title.length() > MAX_TITLE) {
            errors.add("The title is too long, keep it under " + MAX_TITLE + " characters.");
        }

        String slug = singleLine(input.slug()).toLowerCase(Locale.ROOT);
        if (slug.isEmpty()) {
            slug = slugify(title);
        }
        if (!isValidSlug(slug)) {
            errors.add("The URL name may only contain a-z, 0-9 and single hyphens, up to " + MAX_SLUG + " characters.");
        }

        LocalDate date = LocalDate.now(ZONE);
        String rawDate = singleLine(input.date());
        if (!rawDate.isEmpty()) {
            try {
                date = LocalDate.parse(rawDate);
            } catch (DateTimeParseException e) {
                errors.add("The date must look like 2026-11-05.");
            }
        }

        String tag = singleLine(input.tag());
        if (tag.length() > MAX_TAG) {
            errors.add("The tag is too long, keep it under " + MAX_TAG + " characters.");
        }

        String summary = singleLine(input.summary());
        if (summary.length() > MAX_SUMMARY) {
            errors.add("The summary is too long, keep it under " + MAX_SUMMARY + " characters.");
        }

        String body = input.body() == null ? "" : stripControlCharacters(input.body().replace("\r\n", "\n")).strip();
        if (body.isEmpty()) {
            errors.add("The post has no text yet.");
        } else if (body.length() > MAX_BODY) {
            errors.add("The text is too long, keep it under " + MAX_BODY + " characters.");
        }

        if (originalSlug != null && !isValidSlug(originalSlug)) {
            errors.add("The post you are editing has an invalid URL name.");
        }
        if (!errors.isEmpty()) {
            throw new BlogValidationException(errors);
        }

        synchronized (lock) {
            boolean isNewFile = originalSlug == null || !originalSlug.equals(slug);
            Path target = fileFor(slug);
            if (isNewFile && Files.exists(target)) {
                throw new BlogValidationException(List.of(
                        "There is already a post at /blog/" + slug + ". Choose another URL name."));
            }
            try {
                Files.createDirectories(directory);
                writeAtomically(target, serialize(title, date, tag, summary, input.draft(), body));
                if (originalSlug != null && !originalSlug.equals(slug)) {
                    Files.deleteIfExists(fileFor(originalSlug));
                }
            } catch (IOException e) {
                throw new UncheckedIOException("Could not write " + target, e);
            } finally {
                snapshot = Snapshot.STALE;
            }
        }
        String saved = slug;
        log.info("Blog: saved {}{}", saved, input.draft() ? " (draft)" : "");
        return find(saved).orElseThrow(() -> new IllegalStateException("Saved post " + saved + " cannot be read back"));
    }

    /** @return false when there was no such post */
    public boolean delete(String slug) {
        if (!isValidSlug(slug)) {
            return false;
        }
        synchronized (lock) {
            try {
                boolean deleted = Files.deleteIfExists(fileFor(slug));
                if (deleted) {
                    log.info("Blog: deleted {}", slug);
                }
                return deleted;
            } catch (IOException e) {
                throw new UncheckedIOException("Could not delete " + slug, e);
            } finally {
                snapshot = Snapshot.STALE;
            }
        }
    }

    private Path fileFor(String slug) {
        // The slug pattern already rules out separators and dots; this keeps it that way
        Path file = directory.resolve(slug + EXTENSION).normalize();
        if (!directory.equals(file.getParent())) {
            throw new IllegalArgumentException("Slug escapes the blog directory: " + slug);
        }
        return file;
    }

    /** A reader sees the old file or the new one, never half of it. */
    private void writeAtomically(Path target, String content) throws IOException {
        Path temp = Files.createTempFile(directory, ".blog-", ".tmp");
        try {
            Files.writeString(temp, content, StandardCharsets.UTF_8);
            try {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    private static String serialize(String title, LocalDate date, String tag, String summary, boolean draft, String body) {
        StringBuilder file = new StringBuilder(body.length() + 256);
        file.append(FENCE).append('\n');
        file.append("title: ").append(title).append('\n');
        file.append("date: ").append(date).append('\n');
        if (!tag.isEmpty()) {
            file.append("tag: ").append(tag).append('\n');
        }
        if (!summary.isEmpty()) {
            file.append("summary: ").append(summary).append('\n');
        }
        if (draft) {
            file.append("draft: true\n");
        }
        file.append(FENCE).append("\n\n").append(body).append('\n');
        return file.toString();
    }

    /** Header values are one line each, so line breaks inside them become spaces. */
    private static String singleLine(String value) {
        if (value == null) {
            return "";
        }
        return stripControlCharacters(value).replaceAll("\\s+", " ").strip();
    }

    /** Keeps tabs and line breaks; drops the other control characters, which XML (the feed) cannot carry. */
    private static String stripControlCharacters(String value) {
        return value.replaceAll("[\\p{Cntrl}&&[^\\t\\n]]", "");
    }
}
