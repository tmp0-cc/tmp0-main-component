package cc.tmp0.util;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Set;
import java.util.zip.CRC32;

/**
 * Takes everything out of a JPEG, PNG or WebP file that is not needed to show the picture.
 *
 * <p>All three formats are containers: a sequence of labelled blocks, some holding the image
 * and others holding things about it (camera, GPS position, timestamps, editing history,
 * comments, a thumbnail of the picture as it was before cropping). The blocks about it are
 * left out, the image blocks are copied byte for byte. Nothing is decoded or re-encoded, so
 * the picture is exactly the one that was uploaded, and a 20 MB photo takes milliseconds.
 *
 * <p>What stays is decided by a list of what a decoder needs (image data, colour profile,
 * transparency, animation), not by a list of known metadata: a block nobody here has heard of
 * is removed. That is the safe direction, since cameras and editors keep inventing new places
 * for the same personal data.
 *
 * <p>Two things deserve a word:
 * <ul>
 *   <li><b>Orientation.</b> A phone held upright stores the picture sideways and notes the
 *       rotation in EXIF. Removing EXIF wholesale turns such photos on their side, which is
 *       what the previous implementation did. Here the rotation, and only the rotation, is
 *       written back as a minimal EXIF block.</li>
 *   <li><b>What follows the image.</b> Bytes after the end of the picture are not shown by
 *       any viewer but travel with the file: the video and sound of a "motion photo", depth
 *       maps, or whatever someone appended. They are cut off.</li>
 * </ul>
 *
 * <p>A file that is not well-formed is returned as it came, never half-rewritten. The same
 * array instance comes back whenever nothing was changed.
 */
public final class ImageMetadataStripper {

    private ImageMetadataStripper() {}

    public enum Format { JPEG, PNG, WEBP }

    /** The format according to the first bytes of the file, or null for anything else. */
    public static Format formatOf(byte[] file) {
        if (file == null) {
            return null;
        }
        if (file.length >= 4 && u8(file, 0) == 0xFF && u8(file, 1) == 0xD8 && u8(file, 2) == 0xFF) {
            return Format.JPEG;
        }
        if (startsWith(file, 0, file.length, PNG_SIGNATURE)) {
            return Format.PNG;
        }
        if (file.length >= 12 && startsWith(file, 0, 4, RIFF) && startsWith(file, 8, 4, WEBP)) {
            return Format.WEBP;
        }
        return null;
    }

    /**
     * @return the file without its metadata, or {@code file} itself if there was nothing to
     *         remove, the format is not one of the three, or the file is damaged
     */
    public static byte[] strip(byte[] file) {
        Format format = formatOf(file);
        if (format == null) {
            return file;
        }
        byte[] stripped = switch (format) {
            case JPEG -> stripJpeg(file);
            case PNG -> stripPng(file);
            case WEBP -> stripWebp(file);
        };
        // A file that had nothing but its orientation left comes out byte for byte the same
        return stripped != file && Arrays.equals(stripped, file) ? file : stripped;
    }

    // ------------------------------------------------------------------------------------
    // JPEG: FF D8, then segments "FF marker, length, payload". After a start-of-scan segment
    // comes compressed image data up to the next marker; FF D9 ends the image.
    // ------------------------------------------------------------------------------------

    private static final int SOI = 0xD8;
    private static final int EOI = 0xD9;
    private static final int SOS = 0xDA;
    private static final int COM = 0xFE;
    private static final int APP0 = 0xE0;
    private static final int APP1 = 0xE1;
    private static final int APP2 = 0xE2;
    private static final int APP14 = 0xEE;
    private static final int APP15 = 0xEF;

    private static final byte[] JFIF = ascii("JFIF\0");
    /** Identifier, version, density and the two bytes giving the size of the thumbnail that may follow. */
    private static final int JFIF_HEADER_BYTES = 14;
    private static final byte[] EXIF = ascii("Exif\0\0");
    private static final byte[] ICC_PROFILE = ascii("ICC_PROFILE\0");
    /** Says how the colour channels are to be read (CMYK, YCCK); without it such files decode wrong. */
    private static final byte[] ADOBE = ascii("Adobe");

    private static byte[] stripJpeg(byte[] in) {
        int n = in.length;
        ByteArrayOutputStream out = new ByteArrayOutputStream(n);
        out.write(in, 0, 2);
        int pos = 2;
        boolean changed = false;
        boolean orientationKept = false;

        while (pos < n) {
            if (u8(in, pos) != 0xFF) {
                return in; // a marker has to stand here; this is not a file we understand
            }
            while (pos < n && u8(in, pos) == 0xFF) {
                pos++; // any number of FF may precede the marker code
            }
            if (pos >= n) {
                return in;
            }
            int marker = u8(in, pos++);

            if (marker == EOI) {
                out.write(0xFF);
                out.write(EOI);
                changed |= pos < n; // whatever follows the image is not the image
                pos = n;
                break;
            }
            if (marker == 0x00 || marker == SOI) {
                return in;
            }
            if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
                out.write(0xFF); // markers that stand alone, without a length
                out.write(marker);
                continue;
            }

            if (pos + 2 > n) {
                return in;
            }
            int length = (u8(in, pos) << 8) | u8(in, pos + 1);
            if (length < 2 || pos + length > n) {
                return in;
            }
            int payload = pos + 2;
            int payloadLength = length - 2;

            if (marker == APP0 && payloadLength > JFIF_HEADER_BYTES && startsWith(in, payload, payloadLength, JFIF)) {
                // The JFIF header may be followed by a thumbnail of its own. Only the header
                // is kept, saying "no thumbnail" in its last two bytes.
                out.write(0xFF);
                out.write(APP0);
                out.write(0);
                out.write(2 + JFIF_HEADER_BYTES);
                out.write(in, payload, JFIF_HEADER_BYTES - 2);
                out.write(0);
                out.write(0);
                changed = true;
                pos += length;
                continue;
            }

            boolean keep = true;
            if (marker == COM) {
                keep = false;
            } else if (marker >= APP0 && marker <= APP15) {
                keep = (marker == APP0 && startsWith(in, payload, payloadLength, JFIF))
                        || (marker == APP2 && startsWith(in, payload, payloadLength, ICC_PROFILE))
                        || (marker == APP14 && startsWith(in, payload, payloadLength, ADOBE));
                if (marker == APP1 && !orientationKept && startsWith(in, payload, payloadLength, EXIF)) {
                    int orientation = orientationOf(in, payload + EXIF.length, payloadLength - EXIF.length);
                    if (orientation > 1) {
                        out.write(0xFF);
                        out.write(APP1);
                        int segmentLength = 2 + EXIF.length + ORIENTATION_TIFF_BYTES;
                        out.write(segmentLength >>> 8);
                        out.write(segmentLength);
                        out.write(EXIF, 0, EXIF.length);
                        writeOrientationTiff(out, orientation);
                        orientationKept = true;
                    }
                }
            }
            if (keep) {
                out.write(0xFF);
                out.write(marker);
                out.write(in, pos, length);
            } else {
                changed = true;
            }
            pos += length;

            if (marker == SOS) {
                int scanEnd = endOfScanData(in, pos);
                out.write(in, pos, scanEnd - pos);
                pos = scanEnd;
            }
        }
        return changed ? out.toByteArray() : in;
    }

    /**
     * Compressed image data runs until the next marker. Inside it an FF byte is always followed
     * by 00 (it was data) or by D0 to D7 (a restart point); anything else after FF is a marker.
     */
    private static int endOfScanData(byte[] in, int pos) {
        int n = in.length;
        while (pos < n) {
            if (in[pos] != (byte) 0xFF) {
                pos++;
                continue;
            }
            if (pos + 1 >= n) {
                return n;
            }
            int next = u8(in, pos + 1);
            if (next == 0x00 || (next >= 0xD0 && next <= 0xD7)) {
                pos += 2;
            } else if (next == 0xFF) {
                pos++;
            } else {
                return pos;
            }
        }
        return n;
    }

    // ------------------------------------------------------------------------------------
    // PNG: an 8-byte signature, then chunks "length, type, data, CRC". A lower-case first
    // letter in the type marks a chunk a decoder may ignore.
    // ------------------------------------------------------------------------------------

    private static final byte[] PNG_SIGNATURE = {(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};

    /** Ignorable chunks that nevertheless change what is shown: colour, transparency, size, animation. */
    private static final Set<String> PNG_KEPT = Set.of(
            "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "cICP", "mDCV", "cLLI", "sBIT", "bKGD", "hIST", "pHYs", "sPLT",
            "sTER", "oFFs", "pCAL", "sCAL", "acTL", "fcTL", "fdAT");

    private static byte[] stripPng(byte[] in) {
        int n = in.length;
        ByteArrayOutputStream out = new ByteArrayOutputStream(n);
        out.write(in, 0, PNG_SIGNATURE.length);
        int pos = PNG_SIGNATURE.length;
        boolean changed = false;
        boolean orientationKept = false;
        boolean first = true;

        while (pos < n) {
            if (pos + 12 > n) {
                return in;
            }
            long dataLength = u32be(in, pos);
            if (dataLength > n - pos - 12) {
                return in;
            }
            int length = (int) dataLength;
            String type = new String(in, pos + 4, 4, StandardCharsets.ISO_8859_1);
            if (first && !type.equals("IHDR")) {
                return in;
            }
            first = false;

            boolean critical = (in[pos + 4] & 0x20) == 0;
            boolean keep = critical || PNG_KEPT.contains(type);
            if (type.equals("eXIf") && !orientationKept) {
                int orientation = orientationOf(in, pos + 8, length);
                if (orientation > 1) {
                    ByteArrayOutputStream chunk = new ByteArrayOutputStream(4 + ORIENTATION_TIFF_BYTES);
                    chunk.write(in, pos + 4, 4);
                    writeOrientationTiff(chunk, orientation);
                    byte[] typeAndData = chunk.toByteArray();
                    CRC32 crc = new CRC32();
                    crc.update(typeAndData);
                    writeU32be(out, ORIENTATION_TIFF_BYTES);
                    out.write(typeAndData, 0, typeAndData.length);
                    writeU32be(out, crc.getValue());
                    orientationKept = true;
                }
            }
            int chunkLength = 12 + length;
            if (keep) {
                out.write(in, pos, chunkLength);
            } else {
                changed = true;
            }
            pos += chunkLength;

            if (type.equals("IEND")) {
                changed |= pos < n;
                break;
            }
        }
        return changed ? out.toByteArray() : in;
    }

    // ------------------------------------------------------------------------------------
    // WebP: "RIFF", size, "WEBP", then chunks "four letters, size, data", padded to even length.
    // ------------------------------------------------------------------------------------

    private static final byte[] RIFF = ascii("RIFF");
    private static final byte[] WEBP = ascii("WEBP");
    private static final Set<String> WEBP_KEPT = Set.of("VP8X", "VP8 ", "VP8L", "ALPH", "ANIM", "ANMF", "ICCP");
    private static final int VP8X_HAS_XMP = 0x04;
    private static final int VP8X_HAS_EXIF = 0x08;

    private static byte[] stripWebp(byte[] in) {
        long riffSize = u32le(in, 4);
        if (riffSize < 4 || riffSize > in.length - 8) {
            return in;
        }
        int limit = (int) (8 + riffSize);
        ByteArrayOutputStream out = new ByteArrayOutputStream(limit);
        out.write(in, 0, 12);
        int pos = 12;
        boolean changed = limit < in.length;
        boolean orientationKept = false;
        int flagsAt = -1;

        while (pos < limit) {
            if (pos + 8 > limit) {
                return in;
            }
            long dataLength = u32le(in, pos + 4);
            if (dataLength > limit - pos - 8) {
                return in;
            }
            int length = (int) dataLength;
            String type = new String(in, pos, 4, StandardCharsets.ISO_8859_1);

            if (type.equals("VP8X") && length >= 10 && flagsAt < 0) {
                flagsAt = out.size() + 8;
            }
            if (type.equals("EXIF") && !orientationKept) {
                // Some writers put the JPEG-style "Exif\0\0" in front of the TIFF data
                int prefix = startsWith(in, pos + 8, length, EXIF) ? EXIF.length : 0;
                int orientation = orientationOf(in, pos + 8 + prefix, length - prefix);
                if (orientation > 1) {
                    out.write(in, pos, 4);
                    writeU32le(out, ORIENTATION_TIFF_BYTES);
                    writeOrientationTiff(out, orientation);
                    orientationKept = true;
                }
            }
            if (WEBP_KEPT.contains(type)) {
                out.write(in, pos, 8 + length);
                if ((length & 1) == 1) {
                    out.write(0);
                }
            } else {
                changed = true;
            }
            // The padding byte of the last chunk is sometimes missing
            pos = Math.min(pos + 8 + length + (length & 1), limit);
        }
        if (!changed) {
            return in;
        }

        byte[] result = out.toByteArray();
        int newRiffSize = result.length - 8;
        result[4] = (byte) newRiffSize;
        result[5] = (byte) (newRiffSize >>> 8);
        result[6] = (byte) (newRiffSize >>> 16);
        result[7] = (byte) (newRiffSize >>> 24);
        if (flagsAt >= 0) {
            int flags = result[flagsAt] & ~(VP8X_HAS_XMP | VP8X_HAS_EXIF);
            result[flagsAt] = (byte) (orientationKept ? flags | VP8X_HAS_EXIF : flags);
        }
        return result;
    }

    // ------------------------------------------------------------------------------------
    // EXIF is a small TIFF file: byte order, 42, the offset of a directory of 12-byte entries.
    // ------------------------------------------------------------------------------------

    private static final int TAG_ORIENTATION = 0x0112;
    private static final int TYPE_SHORT = 3;
    /** Header (8), entry count (2), one entry (12), offset of the next directory (4). */
    private static final int ORIENTATION_TIFF_BYTES = 26;

    /**
     * The orientation recorded in a block of EXIF data: 1 for upright, 2 to 8 for the seven ways
     * a viewer has to turn or mirror the picture, 0 if there is none or the data is not readable.
     */
    static int orientationOf(byte[] data, int offset, int length) {
        if (offset < 0 || length < 14 || offset > data.length - length) {
            return 0;
        }
        boolean littleEndian;
        if (data[offset] == 'I' && data[offset + 1] == 'I') {
            littleEndian = true;
        } else if (data[offset] == 'M' && data[offset + 1] == 'M') {
            littleEndian = false;
        } else {
            return 0;
        }
        if (u16(data, offset + 2, littleEndian) != 42) {
            return 0;
        }
        long directory = u32(data, offset + 4, littleEndian);
        if (directory < 8 || directory > length - 2) {
            return 0;
        }
        int entries = u16(data, offset + (int) directory, littleEndian);
        int entry = offset + (int) directory + 2;
        int end = offset + length;
        for (int i = 0; i < entries && entry + 12 <= end; i++, entry += 12) {
            if (u16(data, entry, littleEndian) == TAG_ORIENTATION) {
                if (u16(data, entry + 2, littleEndian) != TYPE_SHORT || u32(data, entry + 4, littleEndian) != 1) {
                    return 0;
                }
                int orientation = u16(data, entry + 8, littleEndian);
                return orientation >= 1 && orientation <= 8 ? orientation : 0;
            }
        }
        return 0;
    }

    /** EXIF data that says nothing but how the picture is to be turned. */
    private static void writeOrientationTiff(ByteArrayOutputStream out, int orientation) {
        byte[] tiff = {
                'M', 'M', 0, 42, 0, 0, 0, 8,            // big-endian TIFF, directory at offset 8
                0, 1,                                   // one entry
                0x01, 0x12, 0, TYPE_SHORT, 0, 0, 0, 1,  // orientation, one 16-bit value
                0, (byte) orientation, 0, 0,            // the value, left-aligned in its four bytes
                0, 0, 0, 0                              // no further directory
        };
        out.write(tiff, 0, tiff.length);
    }

    // ------------------------------------------------------------------------------------

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static boolean startsWith(byte[] data, int offset, int length, byte[] prefix) {
        return length >= prefix.length && offset >= 0 && offset <= data.length - prefix.length
                && Arrays.equals(data, offset, offset + prefix.length, prefix, 0, prefix.length);
    }

    private static int u8(byte[] data, int at) {
        return data[at] & 0xFF;
    }

    private static int u16(byte[] data, int at, boolean littleEndian) {
        return littleEndian ? u8(data, at) | (u8(data, at + 1) << 8) : (u8(data, at) << 8) | u8(data, at + 1);
    }

    private static long u32(byte[] data, int at, boolean littleEndian) {
        return littleEndian ? u32le(data, at) : u32be(data, at);
    }

    private static long u32be(byte[] data, int at) {
        return ((long) u8(data, at) << 24) | (u8(data, at + 1) << 16) | (u8(data, at + 2) << 8) | u8(data, at + 3);
    }

    private static long u32le(byte[] data, int at) {
        return ((long) u8(data, at + 3) << 24) | (u8(data, at + 2) << 16) | (u8(data, at + 1) << 8) | u8(data, at);
    }

    private static void writeU32be(ByteArrayOutputStream out, long value) {
        out.write((int) (value >>> 24));
        out.write((int) (value >>> 16));
        out.write((int) (value >>> 8));
        out.write((int) value);
    }

    private static void writeU32le(ByteArrayOutputStream out, long value) {
        out.write((int) value);
        out.write((int) (value >>> 8));
        out.write((int) (value >>> 16));
        out.write((int) (value >>> 24));
    }
}
