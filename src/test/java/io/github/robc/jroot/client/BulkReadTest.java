package io.github.robc.jroot.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.github.robc.jroot.Config;
import io.github.robc.jroot.XrdProtocolException;
import io.github.robc.jroot.wire.Types.ReadVSegment;
import io.github.robc.jroot.wire.WBuf;
import io.github.robc.jroot.wire.XrdConst;

/**
 * Reads that land in memory the caller already owns, and reads that come back
 * as a future — the two shapes a cache or a proxy needs and a one-shot copy
 * does not.
 *
 * <p>The byte at offset {@code i} is {@code i}, so a value that lands one
 * place off is visible in the assertion rather than being plausible.
 */
@Timeout(30)
class BulkReadTest {

    private static final byte[] HANDLE = {4, 3, 2, 1};
    private static final int SIZE = 1 << 16;

    private static byte[] content() {
        byte[] out = new byte[SIZE];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (i * 7 + 3);
        }
        return out;
    }

    private static Config config() {
        return Config.defaults().withTls(Config.Tls.DISABLED).withAllowUnix(true);
    }

    /** An open reply carrying the whole stat line, as a real server sends. */
    private static byte[] openReply(int size) {
        return new WBuf().raw(HANDLE)
                .i32(XrdConst.kXR_pgPageSZ).text("adlr", false)
                .raw(MockXrootd.statLine("id", size, 0, 7))
                .bytes();
    }

    private static MockXrootd serving(byte[] content) throws IOException {
        MockXrootd server = new MockXrootd();
        server.on(XrdConst.kXR_open, MockXrootd.answering(
                        request -> MockXrootd.Reply.ok(openReply(content.length))))
                .on(XrdConst.kXR_read, MockXrootd.answering(request -> {
                    int from = (int) Math.min(request.offset(), content.length);
                    int length = Math.max(Math.min(request.length(), content.length - from), 0);
                    return MockXrootd.Reply.ok(Arrays.copyOfRange(content, from, from + length));
                }))
                .on(XrdConst.kXR_readv, MockXrootd.answering(
                        request -> MockXrootd.Reply.ok(readvReply(request, content))));
        return server;
    }

    /** The reply a server makes to a readv: fhandle, rlen, roffset, then the
     *  element's bytes, for each element asked for. */
    private static byte[] readvReply(MockXrootd.Request request, byte[] content) {
        byte[] payload = request.payload();
        WBuf out = new WBuf();
        for (int at = 0; at + 16 <= payload.length; at += 16) {
            long offset = 0;
            for (int i = at + 8; i < at + 16; i++) {
                offset = (offset << 8) | (payload[i] & 0xFF);
            }
            int length = 0;
            for (int i = at + 4; i < at + 8; i++) {
                length = (length << 8) | (payload[i] & 0xFF);
            }
            int from = (int) Math.min(offset, content.length);
            int want = Math.max(Math.min(length, content.length - from), 0);
            out.raw(HANDLE).i32(want).i64(offset)
                    .raw(Arrays.copyOfRange(content, from, from + want));
        }
        return out.bytes();
    }

    @Test
    void readIntoFillsTheBufferAndAdvancesIt() throws IOException {
        byte[] content = content();
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            ByteBuffer buffer = ByteBuffer.allocate(1016);
            buffer.position(16);                        // not at the start, on purpose
            int placed = file.readInto(100, buffer);
            assertEquals(1000, placed);
            assertEquals(16 + 1000, buffer.position(), "a read advances the buffer like a channel does");
            assertArrayEquals(Arrays.copyOfRange(content, 100, 1100),
                    Arrays.copyOfRange(buffer.array(), 16, 16 + 1000));
        }
    }

    @Test
    void readIntoIsShortWhereTheFileEnds() throws IOException {
        byte[] content = content();
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            ByteBuffer buffer = ByteBuffer.allocate(4096);
            int placed = file.readInto(SIZE - 100, buffer);
            assertEquals(100, placed, "a read that runs past the end stops at it");
            assertEquals(100, buffer.position());
            assertArrayEquals(Arrays.copyOfRange(content, SIZE - 100, SIZE),
                    Arrays.copyOfRange(buffer.array(), 0, 100));

            ByteBuffer beyond = ByteBuffer.allocate(64);
            assertEquals(0, file.readInto(SIZE + 10, beyond));
            assertEquals(0, beyond.position());
        }
    }

    @Test
    void readIntoStillLandsTheWholeBodyWhenTheReplyIsSplit() throws IOException {
        byte[] content = content();
        try (MockXrootd server = new MockXrootd()) {
            server.on(XrdConst.kXR_open, MockXrootd.answering(
                            request -> MockXrootd.Reply.ok(openReply(content.length))))
                    .on(XrdConst.kXR_read, request -> {
                        // Two frames for one request: kXR_oksofar then kXR_ok,
                        // which the sink cannot be handed separately.
                        int from = (int) Math.min(request.offset(), content.length);
                        int length = Math.max(Math.min(request.length(), content.length - from), 0);
                        int half = length / 2;
                        return List.of(
                                new MockXrootd.Reply(XrdConst.kXR_oksofar,
                                        Arrays.copyOfRange(content, from, from + half)),
                                MockXrootd.Reply.ok(Arrays.copyOfRange(content, from + half,
                                        from + length)));
                    });
            try (XrdClient client = new XrdClient(config());
                 XrdFile file = client.open(server.url("/data/file"))) {
                ByteBuffer buffer = ByteBuffer.allocate(512);
                int placed = file.readInto(64, buffer);
                assertEquals(512, placed);
                assertArrayEquals(Arrays.copyOfRange(content, 64, 64 + 512), buffer.array());
            }
        }
    }

    @Test
    void readVIntoScattersElementsInOrder() throws IOException {
        byte[] content = content();
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            List<long[]> ranges = List.of(
                    new long[] {0, 100},
                    new long[] {9000, 33},
                    new long[] {SIZE - 8, 8});
            List<ByteBuffer> buffers = new ArrayList<>();
            for (int i = 0; i < ranges.size(); i++) {
                // Room to spare in each, so a misplaced element is visible
                // rather than merely refused.
                buffers.add(ByteBuffer.allocate((int) ranges.get(i)[1] + 16));
            }
            int placed = file.readVInto(ranges, buffers);
            assertEquals(141, placed);
            for (int i = 0; i < ranges.size(); i++) {
                long offset = ranges.get(i)[0];
                int length = (int) ranges.get(i)[1];
                assertEquals(length, buffers.get(i).position(),
                        "buffer " + i + " should hold exactly its element");
                assertArrayEquals(Arrays.copyOfRange(content, (int) offset, (int) offset + length),
                        Arrays.copyOfRange(buffers.get(i).array(), 0, length));
            }
        }
    }

    @Test
    void aReplyNamingAnotherRangeIsRefused() throws IOException {
        byte[] content = content();
        try (MockXrootd server = new MockXrootd()) {
            server.on(XrdConst.kXR_open, MockXrootd.answering(
                            request -> MockXrootd.Reply.ok(openReply(content.length))))
                    .on(XrdConst.kXR_readv, MockXrootd.answering(request ->
                            // The right length, the wrong offset: bytes in the
                            // wrong place is the one thing this must not allow.
                            MockXrootd.Reply.ok(new WBuf().raw(HANDLE).i32(64).i64(12345)
                                    .raw(new byte[64]).bytes())));
            try (XrdClient client = new XrdClient(config());
                 XrdFile file = client.open(server.url("/data/file"))) {
                List<ByteBuffer> buffers = List.of(ByteBuffer.allocate(64));
                assertThrows(XrdProtocolException.class,
                        () -> file.readVInto(List.of(new long[] {0, 64}), buffers));
            }
        }
    }

    @Test
    void readAsyncComesBackWithTheBytes() throws Exception {
        byte[] content = content();
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            byte[] bytes = file.readAsync(500, 250).get(20, TimeUnit.SECONDS);
            assertArrayEquals(Arrays.copyOfRange(content, 500, 750), bytes);
            // The handle is still usable: a future is not a closed stream.
            assertArrayEquals(Arrays.copyOfRange(content, 0, 16), file.read(0, 16));
        }
    }

    @Test
    void readVAsyncComesBackWithEveryElement() throws Exception {
        byte[] content = content();
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            List<long[]> ranges = List.of(new long[] {0, 10}, new long[] {4000, 20});
            List<ReadVSegment> segments = file.readVAsync(ranges).get(20, TimeUnit.SECONDS);
            assertEquals(2, segments.size());
            assertArrayEquals(Arrays.copyOfRange(content, 0, 10), segments.get(0).data());
            assertArrayEquals(Arrays.copyOfRange(content, 4000, 4020), segments.get(1).data());
            assertEquals(4000, segments.get(1).offset());
        }
    }

    @Test
    void anErrorInsideAFutureArrivesAsTheXrdExceptionItWas() throws Exception {
        try (MockXrootd server = new MockXrootd()) {
            server.on(XrdConst.kXR_open, MockXrootd.answering(
                            request -> MockXrootd.Reply.ok(openReply(SIZE))))
                    .on(XrdConst.kXR_read, MockXrootd.answering(request -> new MockXrootd.Reply(
                            XrdConst.kXR_error,
                            new WBuf().i32(XrdConst.kXR_IOError).text("no", true).bytes())));
            try (XrdClient client = new XrdClient(config());
                 XrdFile file = client.open(server.url("/data/file"))) {
                ExecutionException failure = assertThrows(ExecutionException.class,
                        () -> file.readAsync(0, 16).get(20, TimeUnit.SECONDS));
                assertTrue(failure.getCause() instanceof io.github.robc.jroot.XrdException,
                        "got " + failure.getCause());
            }
        }
    }

    @Test
    void readIntoWalksABufferLargerThanOneRequest() throws IOException {
        // A file bigger than one request's worth, so the pieces are forced.
        int size = io.github.robc.jroot.wire.XrdConst.MAX_READ_LENGTH + 4096;
        byte[] content = new byte[size + 1024];
        for (int i = 0; i < content.length; i++) {
            content[i] = (byte) (i * 13 + 5);
        }
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            // One request is capped at MAX_READ_LENGTH, so this buffer takes
            // several: the caller should not have to know that.
            ByteBuffer buffer = ByteBuffer.allocate(size);
            int placed = file.readInto(0, buffer);
            assertEquals(size, placed);
            assertArrayEquals(Arrays.copyOfRange(content, 0, size), buffer.array());
            assertEquals(2, server.requests().stream()
                    .filter(request -> request.opcode() == XrdConst.kXR_read).count(),
                    "the buffer should have been read in pieces it can answer");
        }
    }

    @Test
    void pgReadIntoVerifiesEveryPageOnTheWayIn() throws IOException {
        byte[] content = content();
        try (MockXrootd server = new MockXrootd()) {
            server.on(XrdConst.kXR_open, MockXrootd.answering(
                            request -> MockXrootd.Reply.ok(openReply(content.length))))
                    .on(XrdConst.kXR_pgread, MockXrootd.answering(request -> {
                        int from = (int) Math.min(request.offset(), content.length);
                        int length = Math.max(Math.min(request.length(), content.length - from), 0);
                        return MockXrootd.Reply.status(XrdConst.kXR_pgread,
                                XrdConst.kXR_FinalResult, new byte[0],
                                io.github.robc.jroot.wire.PagedIo.packPages(from,
                                        Arrays.copyOfRange(content, from, from + length)));
                    }));
            try (XrdClient client = new XrdClient(config());
                 XrdFile file = client.open(server.url("/data/file"))) {
                ByteBuffer buffer = ByteBuffer.allocate(9000);
                // An offset that is not on a page boundary, so the first page
                // is short and the framing has to be right.
                int placed = file.pgReadInto(1000, buffer);
                assertEquals(9000, placed);
                assertArrayEquals(Arrays.copyOfRange(content, 1000, 10000), buffer.array());
            }
        }
    }

    @Test
    void pgReadIntoRefusesAPageWhoseChecksumIsWrong() throws IOException {
        byte[] content = content();
        try (MockXrootd server = new MockXrootd()) {
            server.on(XrdConst.kXR_open, MockXrootd.answering(
                            request -> MockXrootd.Reply.ok(openReply(content.length))))
                    .on(XrdConst.kXR_pgread, MockXrootd.answering(request -> {
                        byte[] pages = io.github.robc.jroot.wire.PagedIo.packPages(0,
                                Arrays.copyOfRange(content, 0, 4096));
                        pages[0] ^= 0x01;               // a checksum one bit wrong
                        return MockXrootd.Reply.status(XrdConst.kXR_pgread,
                                XrdConst.kXR_FinalResult, new byte[0], pages);
                    }));
            try (XrdClient client = new XrdClient(config());
                 XrdFile file = client.open(server.url("/data/file"))) {
                ByteBuffer buffer = ByteBuffer.allocate(4096);
                assertThrows(io.github.robc.jroot.XrdProtocolException.class,
                        () -> file.pgReadInto(0, buffer));
                assertEquals(0, buffer.position(), "nothing of a bad page is kept");
            }
        }
    }

    @Test
    void readIntoFeedsTheDigestItWasGiven() throws IOException {
        byte[] content = content();
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            io.github.robc.jroot.transfer.Checksum digest =
                    io.github.robc.jroot.transfer.Checksum.of("adler32");
            ByteBuffer buffer = ByteBuffer.allocate(16384);
            file.readInto(4096, buffer, digest);

            // What the origin says the range comes to, computed independently.
            String expected = io.github.robc.jroot.transfer.Checksum.of("adler32",
                    new java.io.ByteArrayInputStream(
                            Arrays.copyOfRange(content, 4096, 4096 + 16384)));
            assertEquals(expected, digest.value(),
                    "a cache that fills a block and sums it in one pass should not read it twice");
        }
    }

    @Test
    void pgReadIntoFeedsTheDigestToo() throws IOException {
        byte[] content = content();
        try (MockXrootd server = new MockXrootd()) {
            server.on(XrdConst.kXR_open, MockXrootd.answering(
                            request -> MockXrootd.Reply.ok(openReply(content.length))))
                    .on(XrdConst.kXR_pgread, MockXrootd.answering(request -> {
                        int from = (int) Math.min(request.offset(), content.length);
                        int length = Math.max(Math.min(request.length(), content.length - from), 0);
                        return MockXrootd.Reply.status(XrdConst.kXR_pgread,
                                XrdConst.kXR_FinalResult, new byte[0],
                                io.github.robc.jroot.wire.PagedIo.packPages(from,
                                        Arrays.copyOfRange(content, from, from + length)));
                    }));
            try (XrdClient client = new XrdClient(config());
                 XrdFile file = client.open(server.url("/data/file"))) {
                io.github.robc.jroot.transfer.Checksum digest =
                        io.github.robc.jroot.transfer.Checksum.of("crc32c");
                ByteBuffer buffer = ByteBuffer.allocate(8192);
                file.pgReadInto(1000, buffer, digest);
                String expected = io.github.robc.jroot.transfer.Checksum.of("crc32c",
                        new java.io.ByteArrayInputStream(
                                Arrays.copyOfRange(content, 1000, 1000 + 8192)));
                assertEquals(expected, digest.value());
            }
        }
    }

    @Test
    void forEachChunkWalksTheRangeWithoutHoldingItAll() throws IOException {
        byte[] content = content();
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            List<Long> offsets = new ArrayList<>();
            java.io.ByteArrayOutputStream seen = new java.io.ByteArrayOutputStream();
            long read = file.forEachChunk(1000, 20000, 4096, (offset, data) -> {
                offsets.add(offset);
                byte[] copy = new byte[data.remaining()];
                data.get(copy);
                seen.writeBytes(copy);
            });

            assertEquals(20000, read);
            assertEquals(List.of(1000L, 5096L, 9192L, 13288L, 17384L), offsets,
                    "each chunk is named by where it starts in the file");
            assertArrayEquals(Arrays.copyOfRange(content, 1000, 21000), seen.toByteArray());
        }
    }

    @Test
    void forEachChunkStopsWhereTheFileDoes() throws IOException {
        byte[] content = content();
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            long read = file.forEachChunk(content.length - 100, 4096, 1024, (offset, data) -> { });
            assertEquals(100, read, "a range that runs past the end stops at it");
        }
    }

    /** Whether the readv asked for this file offset. */
    private static boolean asksFor(byte[] payload, long offset) {
        for (int at = 0; at + 16 <= payload.length; at += 16) {
            long wanted = 0;
            for (int i = at + 8; i < at + 16; i++) {
                wanted = (wanted << 8) | (payload[i] & 0xFF);
            }
            if (wanted == offset) {
                return true;
            }
        }
        return false;
    }

    @Test
    void aBadElementLosesItsOwnRangeAndNotTheVector() throws IOException {
        byte[] content = content();
        long poison = 9000;
        try (MockXrootd server = new MockXrootd()) {
            server.on(XrdConst.kXR_open, MockXrootd.answering(
                            request -> MockXrootd.Reply.ok(openReply(content.length))))
                    .on(XrdConst.kXR_readv, MockXrootd.answering(request ->
                            asksFor(request.payload(), poison)
                                    // One element the storage will not read fails
                                    // the request it is in, as a real server does.
                                    ? new MockXrootd.Reply(XrdConst.kXR_error,
                                            new WBuf().i32(XrdConst.kXR_FSError)
                                                    .text("cannot read that range", true).bytes())
                                    : MockXrootd.Reply.ok(readvReply(request, content))));
            try (XrdClient client = new XrdClient(config());
                 XrdFile file = client.open(server.url("/data/file"))) {
                List<long[]> ranges = new ArrayList<>();
                List<ByteBuffer> buffers = new ArrayList<>();
                for (int i = 0; i < 8; i++) {
                    ranges.add(new long[] {i * 1000L, 100});
                    buffers.add(ByteBuffer.allocate(100));
                }
                ranges.set(5, new long[] {poison, 100});

                XrdFile.VectorRead read = file.readVIntoBestEffort(ranges, buffers);

                assertEquals(List.of(5), read.failed(), "the index of the range the server refused");
                assertEquals(700, read.placed(), "the other seven should have arrived");
                assertFalse(read.complete());
                long requests = server.requests().stream()
                        .filter(request -> request.opcode() == XrdConst.kXR_readv).count();
                assertTrue(requests < 8,
                        "bisecting one bad element should not mean one request per element: "
                                + requests);
            }
        }
    }

    @Test
    void aVectorThatIsAllReadableComesBackComplete() throws IOException {
        byte[] content = content();
        try (MockXrootd server = serving(content);
             XrdClient client = new XrdClient(config());
             XrdFile file = client.open(server.url("/data/file"))) {
            List<long[]> ranges = List.of(new long[] {0, 64}, new long[] {1000, 64});
            List<ByteBuffer> buffers = new ArrayList<>(List.of(
                    ByteBuffer.allocate(64), ByteBuffer.allocate(64)));

            XrdFile.VectorRead read = file.readVIntoBestEffort(ranges, buffers);

            assertTrue(read.complete());
            assertEquals(128, read.placed());
            assertEquals(List.of(), read.failed());
        }
    }
}
