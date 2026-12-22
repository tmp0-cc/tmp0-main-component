package cc.tmp0.analytics;

import org.springframework.stereotype.Component;

import java.util.Locale;

/**
 * Formatting helpers for the team statistics template, exposed to Thymeleaf as
 * {@code ${@statsFormat.bytes(...)}}.
 *
 * <p>Lives in Java rather than in the template because the alternative is an
 * expression repeated at three dozen call sites, each a chance to format one
 * number differently from the rest of the page.
 */
@Component("statsFormat")
public class StatsFormat {

    private static final String[] UNITS = {"B", "KB", "MB", "GB", "TB", "PB"};

    /** 1536 becomes "1.5 KB". Uses 1024 steps, matching how the storage quota is defined. */
    public String bytes(Number value) {
        if (value == null) {
            return "0 B";
        }
        double size = value.doubleValue();
        if (size < 1024) {
            return String.format(Locale.ROOT, "%.0f B", size);
        }
        int unit = 0;
        while (size >= 1024 && unit < UNITS.length - 1) {
            size /= 1024;
            unit++;
        }
        // One decimal below 10 (9.4 GB), none above (128 GB) — keeps column widths even.
        return size < 10
                ? String.format(Locale.ROOT, "%.1f %s", size, UNITS[unit])
                : String.format(Locale.ROOT, "%.0f %s", size, UNITS[unit]);
    }

    /** 12345 becomes "12,345". */
    public String count(Number value) {
        if (value == null) {
            return "0";
        }
        return String.format(Locale.ROOT, "%,d", value.longValue());
    }

    /** Compact form for tiles where space is tight: 12345 becomes "12.3k". */
    public String compact(Number value) {
        if (value == null) {
            return "0";
        }
        long n = value.longValue();
        if (n < 1000) {
            return Long.toString(n);
        }
        if (n < 1_000_000) {
            return String.format(Locale.ROOT, "%.1fk", n / 1000.0);
        }
        return String.format(Locale.ROOT, "%.1fM", n / 1_000_000.0);
    }

    /** One decimal, for averages: "41.2". */
    public String decimal(Number value) {
        if (value == null) {
            return "0";
        }
        return String.format(Locale.ROOT, "%,.1f", value.doubleValue());
    }

    /** A multiplier: "1.8×". */
    public String ratio(Number value) {
        return decimal(value) + "×";
    }

    /**
     * Signed change for trend badges: "+12%", "−5%", "±0%". Uses a real minus sign so
     * the column of figures lines up.
     */
    public String change(Number value) {
        if (value == null) {
            return "";
        }
        long rounded = Math.round(value.doubleValue());
        if (rounded == 0) {
            return "±0%";
        }
        return (rounded > 0 ? "+" : "−") + String.format(Locale.ROOT, "%,d", Math.abs(rounded)) + "%";
    }

    /** Percentage with one decimal, clamped to [0, 100] for bar widths. */
    public String percent(Number value) {
        if (value == null) {
            return "0.0";
        }
        double p = Math.max(0, Math.min(100, value.doubleValue()));
        return String.format(Locale.ROOT, "%.1f", p);
    }

    /**
     * Bar width as a percentage of the largest value in a list. Returns a plain
     * number so the template can drop it straight into a style attribute.
     */
    public String barWidth(Number value, Number max) {
        if (value == null || max == null || max.doubleValue() <= 0) {
            return "0";
        }
        double ratio = value.doubleValue() / max.doubleValue() * 100.0;
        // Floor at 1% so a non-zero value never renders as an invisible bar.
        return String.format(Locale.ROOT, "%.2f", ratio > 0 ? Math.max(1.0, ratio) : 0.0);
    }
}
