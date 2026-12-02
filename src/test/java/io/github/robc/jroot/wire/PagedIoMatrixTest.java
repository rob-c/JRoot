package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * The page framing, at every alignment that matters: a transfer that starts
 * on a page boundary, one that does not, one shorter than a page, and one that
 * runs over several.
 */
class PagedIoMatrixTest {

    private static final int PAGE = XrdConst.kXR_pgPageSZ;

    private static byte[] content(int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = (byte) (i * 29 + 7);
        }
        return out;
    }

    @ParameterizedTest
    @CsvSource({
            "0,0,0",            // nothing to send
            "0,1,5",            // one byte: a checksum and the byte
            "0,4095,4099",      // a page short by one
            "0,4096,4100",      // exactly one page
            "0,4097,4105",      // one page and a byte: two pages
            "100,100,104",      // inside a page: one short page
            "4095,2,10",        // straddling a boundary: two pages
            "1,8191,8199"})     // unaligned and several pages
    void theFramedLengthIsTheDataPlusFourBytesAPage(long offset, int dataLength, int framed) {
        assertEquals(framed, PagedIo.framedLength(offset, dataLength));
    }

    @ParameterizedTest
    @CsvSource({
            // offset, total, first page: the rest of the page the transfer
            // starts in, or all of it when the transfer ends first.
            "0,100,100", "1,100,100", "1,5000,4095", "4095,10,1",
            "4096,10,10", "5000,10,10", "0,8192,4096"})
    void theFirstPageRunsToTheNextBoundary(long offset, int total, int first) {
        assertEquals(first, PagedIo.firstPageLength(offset, total));
    }

    @ParameterizedTest
    @CsvSource({"0,1", "0,4096", "0,4097", "7,4096", "7,9000", "4095,2"})
    void packingAndUnpackingIsTheIdentity(long offset, int length) {
        byte[] data = content(length);
        byte[] framed = PagedIo.packPages(offset, data);

        assertEquals(PagedIo.framedLength(offset, data.length), framed.length);
        assertArrayEquals(data, PagedIo.unpackPages(offset, framed));
    }

    @Test
    void anUnalignedOffsetSumsThePagesFromWhereTheTransferStarts() {
        // The same bytes framed at two offsets are framed differently, because
        // the first page is short at one of them.
        byte[] data = content(PAGE);
        assertTrue(PagedIo.packPages(0, data).length != PagedIo.packPages(1, data).length);
    }

    @Test
    void aPageWhoseChecksumIsWrongIsRefused() {
        byte[] framed = PagedIo.packPages(0, content(PAGE));
        framed[0] ^= 0x01;
        assertThrows(io.github.robc.jroot.XrdProtocolException.class,
                () -> PagedIo.unpackPages(0, framed));
    }

    @Test
    void theSameBytesGoIntoACallerBufferAsComeOutOfAnArray() throws Exception {
        byte[] data = content(3 * PAGE + 11);
        byte[] framed = PagedIo.packPages(5, data);

        ByteBuffer destination = ByteBuffer.allocate(data.length);
        int written = PagedIo.unpackInto(new ByteArrayInputStream(framed), 5, framed.length,
                destination, 0);

        assertEquals(data.length, written);
        assertArrayEquals(data, Arrays.copyOf(destination.array(), written));
    }

    @Test
    void aBufferTooSmallForTheReplyIsRefusedRatherThanOverrun() {
        byte[] framed = PagedIo.packPages(0, content(2 * PAGE));
        ByteBuffer small = ByteBuffer.allocate(PAGE);
        assertThrows(io.github.robc.jroot.XrdProtocolException.class,
                () -> PagedIo.unpackInto(new ByteArrayInputStream(framed), 0, framed.length,
                        small, 0));
    }

    @Test
    void aCorruptPageTrailerListsThePagesTheServerCouldNotTrust() {
        byte[] trailer = new WBuf().u32(0).u16(0).u16(0).i64(4096).i64(8192).bytes();
        assertArrayEquals(new long[] {4096, 8192}, PagedIo.corruptPages(trailer));
    }

    @Test
    void anEmptyTrailerMeansEveryPageArrivedIntact() {
        assertEquals(0, PagedIo.corruptPages(new byte[0]).length);
    }

    @Test
    void aTrailerOfTheWrongLengthIsRefused() {
        assertThrows(io.github.robc.jroot.XrdProtocolException.class,
                () -> PagedIo.corruptPages(new byte[] {1, 2, 3}));
    }
}
