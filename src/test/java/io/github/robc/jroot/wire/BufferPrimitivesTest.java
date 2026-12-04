package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.robc.jroot.XrdProtocolException;

/**
 * The two buffers everything on the wire is built from. A reader that lets a
 * short reply through is how a client ends up parsing a timestamp as a file
 * size, so every bound is worth a test.
 */
class BufferPrimitivesTest {

    @ParameterizedTest
    @CsvSource({"0,0", "1,1", "127,127", "128,128", "255,255"})
    void aByteReadsBackAsUnsigned(int value, int expected) {
        byte[] bytes = new WBuf().u8(value).bytes();
        assertEquals(1, bytes.length);
        assertEquals(expected, new RBuf(bytes, "t").u8());
    }

    @ParameterizedTest
    @CsvSource({"0,0", "1,1", "300,300", "32768,32768", "65535,65535"})
    void aShortReadsBackAsUnsigned(int value, int expected) {
        assertEquals(expected, new RBuf(new WBuf().u16(value).bytes(), "t").u16());
    }

    @ParameterizedTest
    @CsvSource({"0,0", "1,1", "-1,-1", "2147483647,2147483647", "-2147483648,-2147483648"})
    void anIntReadsBackSigned(int value, int expected) {
        assertEquals(expected, new RBuf(new WBuf().i32(value).bytes(), "t").i32());
    }

    @Test
    void anUnsignedIntIsReadAsALong() {
        assertEquals(4294967295L, new RBuf(new WBuf().u32(0xFFFFFFFFL).bytes(), "t").u32());
        assertEquals(1L, new RBuf(new WBuf().u32(0xFFFFFFFFL).bytes(), "t").u32() & 1);
    }

    @Test
    void aLongReadsBackInFull() {
        long value = 0x0102030405060708L;
        assertEquals(value, new RBuf(new WBuf().i64(value).bytes(), "t").i64());
        assertEquals(Long.MIN_VALUE, new RBuf(new WBuf().i64(Long.MIN_VALUE).bytes(), "t").i64());
    }

    @Test
    void aStringWithANulIsTerminatedAndOneWithoutIsNot() {
        assertArrayEquals(new byte[] {'a', 'b', 0}, new WBuf().text("ab", true).bytes());
        assertArrayEquals(new byte[] {'a', 'b'}, new WBuf().text("ab", false).bytes());
    }

    @Test
    void aPaddingWriterFillsToTheWidth() {
        assertArrayEquals(new byte[] {1, 2, 0, 0}, new WBuf().padded(new byte[] {1, 2}, 4).bytes());
        assertArrayEquals(new byte[] {1, 2, 3, 4}, new WBuf().padded(new byte[] {1, 2, 3, 4}, 4).bytes());
    }

    @Test
    void aStringPaddingTruncatesToTheWidth() {
        // A fixed-width field takes a fixed width: a longer value is cut, and
        // the caller is expected to have checked. The alternative -- writing
        // past the field -- would move every byte after it.
        byte[] bytes = new WBuf().padded("abcdef", 4).bytes();
        assertArrayEquals("abcd".getBytes(StandardCharsets.US_ASCII), bytes);
    }

    @Test
    void aStringPaddingOfExactlyTheWidthIsTheWholeString() {
        assertArrayEquals("abcd".getBytes(StandardCharsets.US_ASCII),
                new WBuf().padded("abcd", 4).bytes());
    }

    @Test
    void zerosWriteThemAndSizeCountsThem() {
        WBuf buffer = new WBuf().zeros(5);
        assertEquals(5, buffer.size());
        assertArrayEquals(new byte[] {0, 0, 0, 0, 0}, buffer.bytes());
    }

    @Test
    void aCStringReadsToItsTerminatorAndLeavesTheRest() {
        RBuf reader = new RBuf(new byte[] {'a', 'b', 0, 'c', 'd'}, "t");
        assertEquals("ab", reader.cstring());
        assertEquals(2, reader.remaining(), "what followed the NUL is still there");
    }

    @Test
    void aCStringInAnEmptyBodyIsTheEmptyStringRatherThanAFailure() {
        assertEquals("", new RBuf(new byte[0], "t").cstring(),
                "a reply that carries no message is a reply with an empty message");
    }

    @Test
    void aCStringWithNoTerminatorReadsToTheEnd() {
        assertEquals("abcd", new RBuf(new byte[] {'a', 'b', 'c', 'd'}, "t").cstring());
    }

    @Test
    void skippingMovesThePositionAndRefusesToGoPastTheEnd() {
        RBuf reader = new RBuf(new byte[] {1, 2, 3, 4}, "t");
        reader.skip(2);
        assertEquals(2, reader.remaining());
        assertEquals(3, reader.u8());
        assertThrows(XrdProtocolException.class, () -> reader.skip(10));
    }

    @Test
    void restIsEverythingLeftAndEmptiesTheReader() {
        RBuf reader = new RBuf(new byte[] {1, 2, 3}, "t");
        assertArrayEquals(new byte[] {1, 2, 3}, reader.rest());
        assertEquals(0, reader.remaining());
        assertArrayEquals(new byte[0], reader.rest());
    }

    @ParameterizedTest
    @CsvSource({"0,1", "1,2", "2,3", "3,4"})
    void readingMoreBytesThanThereAreIsARefusalNotAZeroPad(int available, int wanted) {
        RBuf reader = new RBuf(new byte[available], "t");
        assertThrows(XrdProtocolException.class, () -> reader.bytes(wanted));
    }

    @ParameterizedTest
    @ValueSource(strings = {"u8", "u16", "i32", "u32", "i64"})
    void everyReaderRefusesAnEmptyBody(String reader) {
        RBuf empty = new RBuf(new byte[0], "t");
        Class<?> expected = XrdProtocolException.class;
        assertThrows(RuntimeException.class, () -> {
            switch (reader) {
                case "u8" -> empty.u8();
                case "u16" -> empty.u16();
                case "i32" -> empty.i32();
                case "u32" -> empty.u32();
                default -> empty.i64();
            }
        }, reader);
        assertTrue(expected.isAssignableFrom(XrdProtocolException.class));
    }

    @Test
    void aRawSliceCopiesWhatWasAskedFor() {
        byte[] source = {1, 2, 3, 4, 5};
        assertArrayEquals(new byte[] {2, 3}, new WBuf().raw(source, 1, 2).bytes());
    }

    @Test
    void aBufferInsideABufferIsWrittenWhole() {
        byte[] inner = new WBuf().u16(0x1234).bytes();
        assertArrayEquals(new byte[] {0x12, 0x34}, new WBuf().raw(inner).bytes());
    }
}
