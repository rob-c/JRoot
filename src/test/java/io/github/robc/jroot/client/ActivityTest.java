package io.github.robc.jroot.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.github.robc.jroot.Config;
import io.github.robc.jroot.wire.WBuf;
import io.github.robc.jroot.wire.XrdConst;

/**
 * The listener a service attaches to its own origin traffic: one call per
 * finished request, with what it cost and whether it worked.
 */
@Timeout(30)
class ActivityTest {

    private static final byte[] HANDLE = {5, 5, 5, 5};
    private static final byte[] CONTENT = "the quick brown fox".getBytes();

    /** One finished request, as the listener saw it. */
    record Seen(String serverKey, int opcode, long bytes, Throwable failure) {}

    private static MockXrootd serving(byte[] content) throws IOException {
        MockXrootd server = new MockXrootd();
        server.on(XrdConst.kXR_open, MockXrootd.answering(request ->
                        MockXrootd.Reply.ok(new WBuf().raw(HANDLE)
                                .i32(XrdConst.kXR_pgPageSZ).text("adlr", false)
                                .raw(MockXrootd.statLine("id", content.length, 0, 7))
                                .bytes())))
                .on(XrdConst.kXR_read, MockXrootd.answering(request ->
                        MockXrootd.Reply.ok(content)))
                .on(XrdConst.kXR_stat, MockXrootd.answering(request ->
                        MockXrootd.Reply.ok(MockXrootd.statLine("id", content.length, 0, 7))));
        return server;
    }

    private static List<Seen> recording(List<Seen> into) {
        return into;
    }

    @Test
    void reportsEveryRequestWithWhatItCarried() throws IOException {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        Config config = Config.defaults().withTls(Config.Tls.DISABLED).withAllowUnix(true)
                .withActivity((server, opcode, bytes, elapsed, failure) ->
                        seen.add(new Seen(server, opcode, bytes, failure)));

        try (MockXrootd server = serving(CONTENT);
             XrdClient client = new XrdClient(config);
             XrdFile file = client.open(server.url("/data/f"))) {
            file.read(0, CONTENT.length);
        }

        Seen read = seen.stream().filter(entry -> entry.opcode() == XrdConst.kXR_read)
                .findFirst().orElseThrow(() -> new AssertionError("no read reported: " + seen));
        assertEquals(CONTENT.length, read.bytes(), "the reply's bytes, not the request's");
        assertNull(read.failure());
        assertNotNull(read.serverKey());
        assertTrue(seen.stream().anyMatch(entry -> entry.opcode() == XrdConst.kXR_open),
                "every request is reported, not only the interesting ones");
    }

    @Test
    void reportsAFailureAsTheFailureItWas() throws IOException {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        Config config = Config.defaults().withTls(Config.Tls.DISABLED).withAllowUnix(true)
                .withActivity((server, opcode, bytes, elapsed, failure) ->
                        seen.add(new Seen(server, opcode, bytes, failure)));
        try (MockXrootd server = new MockXrootd()) {
            server.on(XrdConst.kXR_open, MockXrootd.answering(request ->
                            MockXrootd.Reply.ok(new WBuf().raw(HANDLE)
                                    .i32(XrdConst.kXR_pgPageSZ).text("adlr", false)
                                    .raw(MockXrootd.statLine("id", 4096, 0, 7))
                                    .bytes())))
                    .on(XrdConst.kXR_read, MockXrootd.answering(request ->
                            new MockXrootd.Reply(XrdConst.kXR_error,
                                    new WBuf().i32(XrdConst.kXR_IOError).text("bad disk", true)
                                            .bytes())));
            try (XrdClient client = new XrdClient(config);
                 XrdFile file = client.open(server.url("/data/f"))) {
                org.junit.jupiter.api.Assertions.assertThrows(io.github.robc.jroot.XrdException.class,
                        () -> file.read(0, 16));
            }
        }
        Seen failed = seen.stream().filter(entry -> entry.failure() != null)
                .findFirst().orElseThrow(() -> new AssertionError("no failure reported: " + seen));
        assertEquals(XrdConst.kXR_read, failed.opcode());
        assertTrue(failed.failure().getMessage().contains("bad disk"), failed.failure().getMessage());
    }

    @Test
    void aListenerThatThrowsDoesNotBreakTheRead() throws IOException {
        Config config = Config.defaults().withTls(Config.Tls.DISABLED).withAllowUnix(true)
                .withActivity((server, opcode, bytes, elapsed, failure) -> {
                    throw new IllegalStateException("the metrics endpoint is down");
                });
        try (MockXrootd server = serving(CONTENT);
             XrdClient client = new XrdClient(config);
             XrdFile file = client.open(server.url("/data/f"))) {
            assertEquals(CONTENT.length, file.read(0, CONTENT.length).length,
                    "a listener is a bystander, never a participant");
        }
    }

    @Test
    void everyRequestIsCountedPerServer() throws IOException {
        Map<String, Integer> counts = new ConcurrentHashMap<>();
        Config config = Config.defaults().withTls(Config.Tls.DISABLED).withAllowUnix(true)
                .withActivity((server, opcode, bytes, elapsed, failure) ->
                        counts.merge(server, 1, Integer::sum));
        try (MockXrootd server = serving(CONTENT);
             XrdClient client = new XrdClient(config)) {
            client.stat(server.url("/data/f"));
            client.stat(server.url("/data/f"));
        }
        assertEquals(1, counts.size(), "one server was talked to");
        int total = counts.values().stream().mapToInt(Integer::intValue).sum();
        // Two stats and the goodbye. Bring-up is not reported: it happens
        // before there is a session to attribute it to.
        assertEquals(3, total, "two stats and an endsess: " + counts);
    }

    @Test
    void anUnusedListenerIsNotAMeaningfulConfiguration() {
        assertEquals(null, Config.defaults().activity(),
                "no listener by default: a command has nothing to count");
        assertEquals(Duration.ZERO, Config.defaults().idleTimeout());
    }
}
