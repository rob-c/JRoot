package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Every opcode on the wire, at the byte the protocol puts it in.
 *
 * <p>{@code WireTest} and {@code ResponsesTest} check the shapes end to end
 * through a server; this pins the frames themselves — the 24-byte header, the
 * sixteen parameter bytes, and the length field that says how many bytes
 * follow. A request that is one byte out is not a request a server can read,
 * and the failure it produces at the far end says nothing about which field
 * moved.
 */
class RequestsWireTest {

    private static final byte[] HANDLE = {1, 2, 3, 4};

    /** One request, named, with the opcode it must carry. */
    record Case(String name, Supplier<XrdRequest> request, int opcode) { }

    static List<Arguments> opcodes() {
        return List.of(
                Arguments.of("protocol", (Supplier<XrdRequest>) () -> new Requests.Protocol(0), XrdConst.kXR_protocol),
                Arguments.of("login", (Supplier<XrdRequest>) () -> new Requests.Login("user", 42, "xrd.appname=t"), XrdConst.kXR_login),
                Arguments.of("auth", (Supplier<XrdRequest>) () -> new Requests.Auth("gsi", new byte[] {9}), XrdConst.kXR_auth),
                Arguments.of("ping", (Supplier<XrdRequest>) Requests.Ping::new, XrdConst.kXR_ping),
                Arguments.of("endsession", (Supplier<XrdRequest>) () -> new Requests.EndSession(new byte[16]), XrdConst.kXR_endsess),
                Arguments.of("bind", (Supplier<XrdRequest>) () -> new Requests.Bind(new byte[16]), XrdConst.kXR_bind),
                Arguments.of("stat", (Supplier<XrdRequest>) () -> new Requests.Stat("/store/f"), XrdConst.kXR_stat),
                Arguments.of("statx", (Supplier<XrdRequest>) () -> new Requests.Statx(List.of("/a", "/b")), XrdConst.kXR_statx),
                Arguments.of("dirlist", (Supplier<XrdRequest>) () -> new Requests.Dirlist("/store", 0), XrdConst.kXR_dirlist),
                Arguments.of("locate", (Supplier<XrdRequest>) () -> new Requests.Locate("/store/f", 0), XrdConst.kXR_locate),
                Arguments.of("query", (Supplier<XrdRequest>) () -> new Requests.Query(XrdConst.kXR_Qcksum, "/store/f"), XrdConst.kXR_query),
                Arguments.of("prepare", (Supplier<XrdRequest>) () -> new Requests.Prepare(List.of("/a"), XrdConst.kXR_stage, 0, 0, 0), XrdConst.kXR_prepare),
                Arguments.of("mkdir", (Supplier<XrdRequest>) () -> new Requests.Mkdir("/store/d", 0755, true), XrdConst.kXR_mkdir),
                Arguments.of("mv", (Supplier<XrdRequest>) () -> new Requests.Mv("/a", "/b"), XrdConst.kXR_mv),
                Arguments.of("chmod", (Supplier<XrdRequest>) () -> new Requests.Chmod("/a", 0640), XrdConst.kXR_chmod),
                Arguments.of("truncate", (Supplier<XrdRequest>) () -> new Requests.Truncate("/a", 10, new byte[0]), XrdConst.kXR_truncate),
                Arguments.of("open", (Supplier<XrdRequest>) () -> new Requests.Open("/store/f", XrdConst.kXR_open_read, 0), XrdConst.kXR_open),
                Arguments.of("close", (Supplier<XrdRequest>) () -> new Requests.Close(HANDLE), XrdConst.kXR_close),
                Arguments.of("read", (Supplier<XrdRequest>) () -> new Requests.Read(HANDLE, 0, 1), XrdConst.kXR_read),
                Arguments.of("write", (Supplier<XrdRequest>) () -> new Requests.Write(HANDLE, 0, new byte[1]), XrdConst.kXR_write),
                Arguments.of("sync", (Supplier<XrdRequest>) () -> new Requests.Sync(HANDLE), XrdConst.kXR_sync),
                Arguments.of("readv", (Supplier<XrdRequest>) () -> new Requests.ReadV(List.of(new Requests.Segment(HANDLE, 0, 1))), XrdConst.kXR_readv),
                Arguments.of("writev", (Supplier<XrdRequest>) () -> new Requests.WriteV(List.of(new Requests.WriteSegment(HANDLE, 0, new byte[1])), false), XrdConst.kXR_writev),
                Arguments.of("pgread", (Supplier<XrdRequest>) () -> new Requests.PgRead(HANDLE, 0, 4096), XrdConst.kXR_pgread),
                Arguments.of("pgwrite", (Supplier<XrdRequest>) () -> new Requests.PgWrite(HANDLE, 0, new byte[4]), XrdConst.kXR_pgwrite),
                Arguments.of("gpfile", (Supplier<XrdRequest>) () -> new Requests.GpFile("/a", 0, 0), XrdConst.kXR_gpfile),
                Arguments.of("clone", (Supplier<XrdRequest>) () -> new Requests.Clone(HANDLE, List.of(new Requests.CloneItem(HANDLE, 0, 1, 0))), XrdConst.kXR_clone),
                Arguments.of("set", (Supplier<XrdRequest>) () -> new Requests.Set("xrd.wantprot=gsi"), XrdConst.kXR_set),
                Arguments.of("sigver", (Supplier<XrdRequest>) () -> new Requests.Sigver(XrdConst.kXR_read, 7, new byte[8], false), XrdConst.kXR_sigver));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("opcodes")
    void theHeaderNamesTheStreamAndTheRequest(String name, Supplier<XrdRequest> request, int opcode) {
        byte[] frame = request.get().encode(9);

        assertEquals(opcode, request.get().opcode(), name + ": the encoder's own opcode");
        assertTrue(frame.length >= 24, name + ": a frame is at least its header");
        assertEquals(9, u16(frame, 0), name + ": stream id");
        assertEquals(opcode, u16(frame, 2), name + ": request id at header offset 2");
        // kXR_writev is the one request whose dlen counts the descriptor
        // block and not the file data that follows it.
        int expected = opcode == XrdConst.kXR_writev ? 16 : frame.length - 24;
        assertEquals(expected, i32(frame, 20), name + ": dlen counts what follows the header");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("opcodes")
    void everyEncodingIsDeterministic(String name, Supplier<XrdRequest> request, int opcode) {
        // Two encodings of one request must agree, or a signature over the
        // first would not cover the second.
        assertArrayEquals(request.get().encode(3), request.get().encode(3), name);
    }

    @Test
    void aReadPutsItsHandleOffsetAndLengthInThatOrder() {
        byte[] frame = new Requests.Read(HANDLE, 0x0102030405060708L, 0x0A0B0C0D).encode(1);

        assertArrayEquals(HANDLE, slice(frame, 4, 4), "fhandle in the first four parameter bytes");
        assertEquals(0x0102030405060708L, i64(frame, 8), "offset, big-endian, at parameter offset 4");
        assertEquals(0x0A0B0C0D, i32(frame, 16), "length at parameter offset 12");
        assertEquals(0, frame.length - 24, "a read carries no payload");
    }

    @Test
    void aReadNamingAPathCarriesThePathIdInItsPayload() {
        byte[] frame = new Requests.Read(HANDLE, 0, 16, 3).encode(1);

        assertEquals(3, frame[24] & 0xFF, "pathid is the first byte of read_args");
        assertEquals(8, frame.length - 24, "read_args is the eight-byte payload");
        assertEquals(0, frame[24 + 1] & 0xFF, "and the rest of it is reserved");
    }

    @Test
    void anOpenCarriesItsOptionsAsTwoSixteenBitFields() {
        byte[] frame = new Requests.Open("/store/f", XrdConst.kXR_open_read | XrdConst.kXR_retstat,
                0x0ABC).encode(1);

        assertEquals(0x0ABC, u16(frame, 4), "mode");
        assertEquals(XrdConst.kXR_open_read | XrdConst.kXR_retstat, u16(frame, 6), "options");
        assertEquals("/store/f", new String(frame, 24, frame.length - 24, StandardCharsets.UTF_8));
    }

    @Test
    void aStatWithAHandleLeavesThePathEmptyAndPutsTheHandleInPlace() {
        byte[] frame = new Requests.Stat("", 0, HANDLE).encode(1);

        assertArrayEquals(HANDLE, slice(frame, 16, 4), "fhandle at parameter offset 12");
        assertEquals(0, frame.length - 24, "no path, no payload");
    }

    @Test
    void aReadvListsItsElementsAsHandleLengthOffset() {
        byte[] frame = new Requests.ReadV(List.of(
                new Requests.Segment(HANDLE, 100, 20),
                new Requests.Segment(HANDLE, 4096, 512))).encode(1);

        assertEquals(32, i32(frame, 20), "sixteen bytes per element");
        assertArrayEquals(HANDLE, slice(frame, 24 + 0, 4));
        assertEquals(20, i32(frame, 24 + 4), "rlen before roffset");
        assertEquals(100, i64(frame, 24 + 8), "roffset");
        assertEquals(512, i32(frame, 24 + 16 + 4));
        assertEquals(4096, i64(frame, 24 + 16 + 8));
    }

    @Test
    void aLocateNamesItsPathAndOptions() {
        byte[] frame = new Requests.Locate("/store/f.root", 0x04).encode(1);

        assertEquals(0x04, u16(frame, 4), "options in the first two parameter bytes");
        assertEquals("/store/f.root", new String(frame, 24, frame.length - 24, StandardCharsets.UTF_8));
    }

    @Test
    void aQueryPutsItsInfotypeBeforeItsArgument() {
        byte[] frame = new Requests.Query(XrdConst.kXR_Qcksum, "/store/f").encode(1);

        assertEquals(XrdConst.kXR_Qcksum, u16(frame, 4), "infotype");
        assertEquals("/store/f", new String(frame, 24, frame.length - 24, StandardCharsets.UTF_8));
    }

    @Test
    void aPrepareJoinsItsPathsWithNewlines() {
        byte[] frame = new Requests.Prepare(List.of("/a", "/b", "/c"), XrdConst.kXR_stage, 1, 0, 0)
                .encode(1);

        assertEquals("/a\n/b\n/c", new String(frame, 24, frame.length - 24, StandardCharsets.UTF_8));
        assertEquals(XrdConst.kXR_stage, frame[4] & 0xFF, "options");
    }

    @Test
    void aTruncateNamesItsHandleAndItsNewLength() {
        byte[] frame = new Requests.Truncate("", 1234, HANDLE).encode(1);

        assertArrayEquals(HANDLE, slice(frame, 4, 4), "fhandle first");
        assertEquals(1234, i64(frame, 8), "size after it");
    }

    @Test
    void aMkdirCarriesItsModeAndTheMakePathFlag() {
        byte[] frame = new Requests.Mkdir("/store/d", 0755, true).encode(1);

        assertTrue((frame[4] & XrdConst.kXR_mkdirpath) != 0, "kXR_mkdirpath in the options byte");
        assertEquals(0755, u16(frame, 18), "mode in the last two parameter bytes");
    }

    @Test
    void aChmodCarriesTheModeItWasGiven() {
        byte[] frame = new Requests.Chmod("/a", 0640).encode(1);
        assertEquals(0640, u16(frame, 18), "mode in the last two parameter bytes");
    }

    @Test
    void aMoveNamesBothPathsInOrder() {
        byte[] frame = new Requests.Mv("/from", "/to").encode(1);

        assertEquals("/from /to", new String(frame, 24, frame.length - 24, StandardCharsets.UTF_8),
                "the two paths are space-separated in one payload");
        assertEquals(5, u16(frame, 18), "and the source's length says where the second one starts");
    }

    @Test
    void aLoginCarriesThePidAndAnEightByteName() {
        byte[] frame = new Requests.Login("abcdefghij", 5150, "").encode(1);

        assertEquals(5150, i32(frame, 4), "pid");
        assertEquals("abcdefgh", new String(frame, 8, 8, StandardCharsets.US_ASCII),
                "a name longer than eight bytes is truncated, not wrapped");
    }

    @Test
    void aProtocolRequestCarriesItsFlagsInTheFirstByte() {
        byte[] frame = new Requests.Protocol(XrdConst.kXR_secreqs | XrdConst.kXR_ableTLS).encode(1);

        assertEquals(XrdConst.kXR_PROTOCOLVERSION, i32(frame, 4), "the version first");
        assertEquals(XrdConst.kXR_secreqs | XrdConst.kXR_ableTLS, frame[8] & 0xFF,
                "then the flags the handshake advertised");
    }

    @Test
    void aSigverNamesTheRequestItCoversAndItsSequenceNumber() {
        byte[] frame = new Requests.Sigver(XrdConst.kXR_read, 0x1122334455667788L,
                new byte[] {5, 5, 5, 5, 5, 5, 5, 5}, true).encode(1);

        assertEquals(XrdConst.kXR_sigver, u16(frame, 2), "the request id is the signature's own");
        assertEquals(XrdConst.kXR_read, u16(frame, 4), "and it names what it signs");
        assertEquals(0x1122334455667788L, i64(frame, 8), "sequence number");
    }

    @Test
    void aCloseNamesOnlyItsHandle() {
        byte[] frame = new Requests.Close(HANDLE).encode(1);
        assertArrayEquals(HANDLE, slice(frame, 4, 4));
        assertEquals(0, frame.length - 24);
    }

    @Test
    void aPagedReadIsAReadWithAPageSizedLength() {
        byte[] frame = new Requests.PgRead(HANDLE, 8192, XrdConst.kXR_pgPageSZ).encode(1);
        assertEquals(8192, i64(frame, 8), "offset");
        assertEquals(XrdConst.kXR_pgPageSZ, i32(frame, 16), "one page");
    }

    // -----------------------------------------------------------------

    private static int u16(byte[] frame, int at) {
        return ((frame[at] & 0xFF) << 8) | (frame[at + 1] & 0xFF);
    }

    private static int i32(byte[] frame, int at) {
        return ((frame[at] & 0xFF) << 24) | ((frame[at + 1] & 0xFF) << 16)
                | ((frame[at + 2] & 0xFF) << 8) | (frame[at + 3] & 0xFF);
    }

    private static long i64(byte[] frame, int at) {
        long value = 0;
        for (int i = at; i < at + 8; i++) {
            value = (value << 8) | (frame[i] & 0xFFL);
        }
        return value;
    }

    private static byte[] slice(byte[] frame, int from, int length) {
        byte[] out = new byte[length];
        System.arraycopy(frame, from, out, 0, length);
        return out;
    }
}
