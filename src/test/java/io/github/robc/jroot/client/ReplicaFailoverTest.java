package io.github.robc.jroot.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.github.robc.jroot.Config;
import io.github.robc.jroot.XrdServerException;
import io.github.robc.jroot.wire.WBuf;
import io.github.robc.jroot.wire.XrdConst;

/**
 * A handle over a replica list: the first place that answers serves the file,
 * and a place that stops answering is replaced by the next one for the request
 * that noticed.
 */
@Timeout(30)
class ReplicaFailoverTest {

    private static final byte[] HANDLE = {1, 1, 1, 1};
    private static final int SIZE = 4096;

    private static byte[] content() {
        byte[] out = new byte[SIZE];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (i % 251);
        }
        return out;
    }

    /** No recovery inside the file: a broken link has to reach this class for
     *  the failover to be the thing under test. */
    private static Config config() {
        return Config.defaults().withTls(Config.Tls.DISABLED).withAllowUnix(true)
                .withRecoveryWindow(Duration.ZERO);
    }

    private static byte[] openReply(byte[] content) {
        return new WBuf().raw(HANDLE)
                .i32(XrdConst.kXR_pgPageSZ).text("adlr", false)
                .raw(MockXrootd.statLine("id", content.length, 0, 7))
                .bytes();
    }

    private static MockXrootd serving(byte[] content) throws IOException {
        MockXrootd server = new MockXrootd();
        server.on(XrdConst.kXR_open, MockXrootd.answering(
                        request -> MockXrootd.Reply.ok(openReply(content))))
                .on(XrdConst.kXR_read, MockXrootd.answering(request -> {
                    int from = (int) Math.min(request.offset(), content.length);
                    int length = Math.max(Math.min(request.length(), content.length - from), 0);
                    return MockXrootd.Reply.ok(Arrays.copyOfRange(content, from, from + length));
                }));
        return server;
    }

    /** A port nothing is listening on: a connection to it is refused at once. */
    private static int deadPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    @Test
    void opensAtTheFirstReplicaThatWillHaveIt() throws Exception {
        byte[] content = content();
        String dead = "root://127.0.0.1:" + deadPort() + "/data/file";
        try (MockXrootd alive = serving(content);
             XrdClient client = new XrdClient(config());
             ReplicaFile file = ReplicaFile.open(client, List.of(dead, alive.url("/data/file")))) {
            // Replicas are reported in the form the URL parser would write
            // them: root://host:port//path.
            assertEquals(XrdUrl.parse(alive.url("/data/file")).toString(), file.replica());
            assertEquals(List.of(XrdUrl.parse(dead).toString()), file.refused());
            assertArrayEquals(Arrays.copyOfRange(content, 32, 96), file.read(32, 64));
        }
    }

    @Test
    void aBrokenReplicaIsReplacedForTheRequestThatNoticed() throws Exception {
        byte[] content = content();
        try (MockXrootd first = serving(content);
             MockXrootd second = serving(content)) {
            // The first server keeps the session up long enough to serve the
            // open, then hangs up on every read.
            first.on(XrdConst.kXR_read, request -> {
                first.dropConnections();
                throw new IOException("gone");
            });
            try (XrdClient client = new XrdClient(config());
                 ReplicaFile file = ReplicaFile.open(client,
                         List.of(first.url("/data/file"), second.url("/data/file")))) {
                assertArrayEquals(Arrays.copyOfRange(content, 0, 128), file.read(0, 128),
                        "the read that met the broken replica should be served elsewhere");
                assertEquals(XrdUrl.parse(second.url("/data/file")).toString(), file.replica());
                assertArrayEquals(Arrays.copyOfRange(content, 512, 640), file.read(512, 128));
            }
        }
    }

    @Test
    void everyReplicaIsAskedBeforeTheFileIsCalledMissing() throws Exception {
        try (MockXrootd first = new MockXrootd(); MockXrootd second = new MockXrootd()) {
            for (MockXrootd server : List.of(first, second)) {
                server.on(XrdConst.kXR_open, MockXrootd.answering(request ->
                        new MockXrootd.Reply(XrdConst.kXR_error,
                                new WBuf().i32(XrdConst.kXR_NotFound).text("no such file", true).bytes())));
            }
            try (XrdClient client = new XrdClient(config())) {
                assertThrows(XrdServerException.class, () -> ReplicaFile.open(client,
                        List.of(first.url("/data/missing"), second.url("/data/missing"))));
            }
            assertTrue(first.opcodes().contains(XrdConst.kXR_open), "the first replica was asked");
            assertTrue(second.opcodes().contains(XrdConst.kXR_open),
                    "a list that has drifted is only worth having if every place in it is tried");
        }
    }

    @Test
    void aRefusalOfTheFileItselfIsNotRetriedOnceAReplicaIsServing() throws Exception {
        byte[] content = content();
        try (MockXrootd first = serving(content); MockXrootd second = serving(content)) {
            first.on(XrdConst.kXR_read, MockXrootd.answering(request ->
                    new MockXrootd.Reply(XrdConst.kXR_error,
                            new WBuf().i32(XrdConst.kXR_NotAuthorized).text("no", true).bytes())));
            try (XrdClient client = new XrdClient(config());
                 ReplicaFile file = ReplicaFile.open(client,
                         List.of(first.url("/data/file"), second.url("/data/file")))) {
                assertThrows(XrdServerException.class, () -> file.read(0, 16));
                assertTrue(second.requests().stream()
                                .noneMatch(request -> request.opcode() == XrdConst.kXR_read),
                        "the file is not authorised here, and the next server holds the same file");
            }
        }
    }

    @Test
    void measuresWhatEachReplicaTakesToAnswer() throws Exception {
        byte[] content = content();
        try (MockXrootd first = serving(content);
             XrdClient client = new XrdClient(config());
             ReplicaFile file = ReplicaFile.open(client, List.of(first.url("/data/file")))) {
            file.read(0, 128);
            file.read(128, 128);

            List<Duration> measured = List.copyOf(file.latencies().values());
            assertEquals(1, measured.size(), "one replica, one measurement: " + file.latencies());
            assertTrue(measured.get(0).toNanos() > 0, "a read takes some time to happen");
            assertTrue(measured.get(0).toMillis() < 10_000, "and not this much");
        }
    }

    @Test
    void theFastestMeasuredReplicaIsPreferredForTheNextOpen() {
        XrdUrl slow = XrdUrl.parse("root://slow.example.org//store/f");
        XrdUrl fast = XrdUrl.parse("root://fast.example.org//store/f");
        XrdUrl unknown = XrdUrl.parse("root://unknown.example.org//store/f");
        java.util.Map<String, Long> answering = new java.util.HashMap<>();
        answering.put(slow.toString(), Duration.ofMillis(400).toNanos());
        answering.put(fast.toString(), Duration.ofMillis(20).toNanos());

        List<XrdUrl> ordered = ReplicaFile.byLatency(List.of(slow, unknown, fast), answering);

        assertEquals(List.of(fast, unknown, slow), ordered,
                "measured and quick first, unmeasured next, measured and slow last");
        assertEquals(List.of(slow, unknown, fast),
                ReplicaFile.byLatency(List.of(slow, unknown, fast), java.util.Map.of()),
                "with nothing measured, the caller's order stands");
    }

    @Test
    void aServerThatCannotProduceTheBytesIsReplaced() throws Exception {
        byte[] content = content();
        try (MockXrootd busy = serving(content); MockXrootd spare = serving(content)) {
            busy.on(XrdConst.kXR_read, MockXrootd.answering(request ->
                    new MockXrootd.Reply(XrdConst.kXR_error,
                            new WBuf().i32(XrdConst.kXR_Overloaded)
                                    .text("too many requests", true).bytes())));
            try (XrdClient client = new XrdClient(config());
                 ReplicaFile file = ReplicaFile.open(client,
                         List.of(busy.url("/data/file"), spare.url("/data/file")))) {
                assertArrayEquals(Arrays.copyOfRange(content, 0, 64), file.read(0, 64),
                        "a server that is too busy is worth leaving");
                assertEquals(XrdUrl.parse(spare.url("/data/file")).toString(), file.replica());
            }
        }
    }

    @Test
    void aHandleCanDoWhatTheFileUnderItCan() throws Exception {
        byte[] content = content();
        try (MockXrootd server = serving(content)) {
            server.on(XrdConst.kXR_stat, MockXrootd.answering(request ->
                            MockXrootd.Reply.ok(MockXrootd.statLine("id", content.length, 0, 7))))
                    .on(XrdConst.kXR_query, MockXrootd.answering(request ->
                            MockXrootd.Reply.ok("adler32 abcd1234")))
                    .on(XrdConst.kXR_pgread, MockXrootd.answering(request -> {
                        int from = (int) Math.min(request.offset(), content.length);
                        int length = Math.max(Math.min(request.length(), content.length - from), 0);
                        return MockXrootd.Reply.status(XrdConst.kXR_pgread,
                                XrdConst.kXR_FinalResult, new byte[0],
                                io.github.robc.jroot.wire.PagedIo.packPages(from,
                                        Arrays.copyOfRange(content, from, from + length)));
                    }));
            try (XrdClient client = new XrdClient(config());
                 ReplicaFile file = ReplicaFile.open(client, List.of(server.url("/data/file")))) {
                assertEquals(content.length, file.stat().size());
                assertEquals("adler32", file.checksum().algorithm());
                assertEquals("abcd1234", file.checksum().value());
                assertArrayEquals(Arrays.copyOfRange(content, 128, 256), file.pgRead(128, 128));
                assertArrayEquals(Arrays.copyOfRange(content, 0, 32),
                        file.readAsync(0, 32).get(20, java.util.concurrent.TimeUnit.SECONDS));
            }
        }
    }
}
