package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.github.robc.jroot.wire.Types.FattrResult;

/**
 * {@code kXR_fattr}: a count of what failed, then per-attribute code, name and
 * — when values were asked for — a length-prefixed value. The reply is
 * per-item rather than per-request: one attribute failing does not fail the
 * others, which is what a caller has to be able to see.
 */
class FattrParseTest {

    private static byte[] item(int code, String name, byte[] value) {
        WBuf buffer = new WBuf().u16(code).text(name, true);
        if (value != null) {
            buffer.i32(value.length).raw(value);
        }
        return buffer.bytes();
    }

    @Test
    void aReplyWithValuesCarriesThem() {
        byte[] body = new WBuf().u8(0).u8(2)
                .raw(item(1, "user.checksum", "adler32:1234".getBytes()))
                .raw(item(1, "user.run", "42".getBytes()))
                .bytes();

        FattrResult result = Responses.parseFattr(body, true);

        assertEquals(0, result.errors());
        assertEquals(2, result.items().size());
        assertEquals("user.checksum", result.items().get(0).name());
        assertEquals(1, result.items().get(0).code());
        assertEquals("adler32:1234", new String(result.items().get(0).value()));
    }

    @Test
    void aReplyWithoutValuesCarriesNone() {
        byte[] body = new WBuf().u8(0).u8(1).raw(item(1, "user.run", null)).bytes();
        FattrResult result = Responses.parseFattr(body, false);
        assertEquals(1, result.items().size());
        assertNull(result.items().get(0).value());
    }

    @Test
    void aFailedAttributeKeepsItsCode() {
        byte[] body = new WBuf().u8(1).u8(1).raw(item(0x05, "user.missing", null)).bytes();
        FattrResult result = Responses.parseFattr(body, false);

        assertEquals(1, result.errors(), "the count of failures is the server's, not a guess");
        assertEquals(0x05, result.items().get(0).code());
    }

    @Test
    void anEmptyReplyIsNoItems() {
        assertTrue(Responses.parseFattr(new byte[0], true).items().isEmpty());
        assertTrue(Responses.parseFattr(new byte[1], true).items().isEmpty());
    }

    @Test
    void aReplyThatPromisesMoreItemsThanItCarriesStops() {
        // The count says two; the body holds one. The parser must not read
        // past the end looking for the second.
        byte[] body = new WBuf().u8(0).u8(2).raw(item(1, "user.run", null)).bytes();
        assertEquals(1, Responses.parseFattr(body, false).items().size());
    }

    @Test
    void aValueLengthLongerThanTheBodyIsAnErrorRatherThanAnEmptyAnswer() {
        // A body that lies about its own lengths is a broken reply, not a
        // reply with nothing in it: reading past it would parse the next
        // frame as this one.
        byte[] body = new WBuf().u8(0).u8(1).u16(1).text("user.x", true).i32(1024).raw(new byte[4])
                .bytes();
        org.junit.jupiter.api.Assertions.assertThrows(
                io.github.robc.jroot.XrdProtocolException.class,
                () -> Responses.parseFattr(body, true));
    }
}
