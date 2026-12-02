package io.github.robc.jroot.wire;

import java.util.zip.CRC32C;

import io.github.robc.jroot.XrdProtocolException;

/**
 * The paged-I/O framing shared by {@code kXR_pgread} and {@code kXR_pgwrite}:
 * data travels as 4 KiB pages, each preceded by its CRC32C as a big-endian
 * u32. The first page of an unaligned transfer is short — it runs from the
 * requested offset to the next page boundary — and the last page holds
 * whatever remains, so only interior pages are guaranteed full-size.
 */
public final class PagedIo {

    /** The CRC and the two lengths in front of a checksum-error trailer. */
    private static final int CSE_PREAMBLE = 8;

    private PagedIo() {}

    private static long crc(byte[] data, int off, int len) {
        CRC32C c = new CRC32C();
        c.update(data, off, len);
        return c.getValue();
    }

    /** Length of the first page of a transfer starting at {@code offset}. */
    public static int firstPageLength(long offset, int total) {
        int first = XrdConst.kXR_pgPageSZ - (int) (offset % XrdConst.kXR_pgPageSZ);
        return Math.min(first, total);
    }

    /** The on-wire size of {@code dataLength} bytes framed as pages. */
    public static int framedLength(long offset, int dataLength) {
        if (dataLength == 0) {
            return 0;
        }
        int first = firstPageLength(offset, dataLength);
        int pages = 1 + (dataLength - first + XrdConst.kXR_pgPageSZ - 1) / XrdConst.kXR_pgPageSZ;
        return dataLength + 4 * pages;
    }

    /** Frame {@code data} written at {@code offset} into checksummed pages. */
    public static byte[] packPages(long offset, byte[] data) {
        WBuf w = new WBuf();
        int pos = 0;
        int pageLen = firstPageLength(offset, data.length);
        while (pos < data.length) {
            w.u32(crc(data, pos, pageLen));
            w.raw(data, pos, pageLen);
            pos += pageLen;
            pageLen = Math.min(XrdConst.kXR_pgPageSZ, data.length - pos);
        }
        return w.bytes();
    }

    /**
     * The pages a {@code kXR_pgwrite} server reported corrupt, read out of
     * the data that trails its {@code kXR_status} response.
     *
     * <p>The server writes what it was sent and then says which pages failed
     * their checksum on the way in, as file offsets: it does not reject the
     * request, so a client that ignores this leaves those pages wrong on
     * disk. The trailer is a 4-byte CRC and two 2-byte lengths, then one
     * big-endian int64 per bad page; an empty trailer means every page
     * arrived intact.
     */
    public static long[] corruptPages(byte[] trailer) {
        if (trailer.length == 0) {
            return new long[0];
        }
        if (trailer.length < CSE_PREAMBLE || (trailer.length - CSE_PREAMBLE) % 8 != 0) {
            throw new XrdProtocolException(
                    "malformed kXR_pgwrite checksum-error trailer of " + trailer.length
                            + " bytes: expected " + CSE_PREAMBLE + " plus eight per page");
        }
        RBuf r = new RBuf(trailer, "kXR_pgwrite checksum errors");
        r.skip(CSE_PREAMBLE);
        long[] pages = new long[(trailer.length - CSE_PREAMBLE) / 8];
        for (int i = 0; i < pages.length; i++) {
            pages[i] = r.i64();
        }
        return pages;
    }

    /**
     * The same framing read off a socket straight into a buffer the caller
     * owns: each page's CRC32C is checked before its bytes are written, so a
     * page that fails never reaches the caller's memory.
     *
     * <p>{@code framedLength} is what the server said the pages come to,
     * CRC32Cs included — {@code kXR_status} carries that number in its own
     * header, which is what makes a sink possible: the reply says how many
     * bytes follow before they arrive.
     *
     * @param destination where the page data goes, starting at {@code at}
     * @return the bytes written, which is the data the pages carried
     */
    public static int unpackInto(java.io.InputStream source, long offset, int framedLength,
            java.nio.ByteBuffer destination, int at) throws java.io.IOException {
        if (framedLength <= 0) {
            return 0;
        }
        byte[] scratch = new byte[XrdConst.kXR_pgPageSZ];
        int remaining = framedLength;
        int written = 0;
        int page = 0;
        int pageLen = XrdConst.kXR_pgPageSZ - (int) (offset % XrdConst.kXR_pgPageSZ);
        while (remaining > 0) {
            if (remaining < 4) {
                throw new XrdProtocolException("a paged reply ended inside a page checksum");
            }
            long expected = readU32(source);
            remaining -= 4;
            int take = Math.min(pageLen, remaining);
            if (take <= 0) {
                throw new XrdProtocolException("a paged reply carried a checksum with no page");
            }
            readFully(source, scratch, take);
            remaining -= take;
            long actual = crc(scratch, 0, take);
            if (actual != expected) {
                throw new XrdProtocolException(String.format(
                        "kXR_pgread page %d checksum mismatch at offset %d: computed %08x, server sent %08x",
                        page, offset + written, actual, expected));
            }
            if (at + written + take > destination.limit()) {
                throw new XrdProtocolException("a paged reply of " + framedLength
                        + " bytes did not fit the buffer waiting for it");
            }
            java.nio.ByteBuffer view = destination.duplicate();
            view.position(at + written);
            view.put(scratch, 0, take);
            written += take;
            pageLen = XrdConst.kXR_pgPageSZ;
            page++;
        }
        return written;
    }

    private static long readU32(java.io.InputStream source) throws java.io.IOException {
        byte[] four = new byte[4];
        readFully(source, four, 4);
        return ((four[0] & 0xFFL) << 24) | ((four[1] & 0xFFL) << 16)
                | ((four[2] & 0xFFL) << 8) | (four[3] & 0xFFL);
    }

    private static void readFully(java.io.InputStream source, byte[] into, int length)
            throws java.io.IOException {
        int read = 0;
        while (read < length) {
            int n = source.read(into, read, length - read);
            if (n < 0) {
                throw new java.io.EOFException("the server closed the connection");
            }
            read += n;
        }
    }

    /**
     * Strip and verify the page framing of a {@code kXR_pgread} reply for a
     * read that started at {@code offset}. A checksum mismatch throws: the
     * protocol's retry machinery (pgread with page correction) is not worth
     * its complexity for a client that can simply re-issue the read.
     */
    public static byte[] unpackPages(long offset, byte[] framed) {
        if (framed.length == 0) {
            return framed;
        }
        RBuf r = new RBuf(framed, "kXR_pgread pages");
        // Every page costs 4 header bytes, so the data cannot exceed this.
        WBuf out = new WBuf();
        int pageLen = XrdConst.kXR_pgPageSZ - (int) (offset % XrdConst.kXR_pgPageSZ);
        int page = 0;
        while (r.remaining() > 0) {
            long expected = r.u32();
            byte[] chunk = r.bytes(Math.min(pageLen, r.remaining()));
            long actual = crc(chunk, 0, chunk.length);
            if (actual != expected) {
                throw new XrdProtocolException(String.format(
                        "kXR_pgread page %d checksum mismatch: computed %08x, server sent %08x",
                        page, actual, expected));
            }
            out.raw(chunk);
            pageLen = XrdConst.kXR_pgPageSZ;
            page++;
        }
        return out.bytes();
    }
}
