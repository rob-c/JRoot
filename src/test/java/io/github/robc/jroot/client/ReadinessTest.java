package io.github.robc.jroot.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.github.robc.jroot.Config;
import io.github.robc.jroot.JRoot;
import io.github.robc.jroot.wire.XrdConst;

/**
 * What a service asks before it serves anything: are the places I read from
 * answering, and can I have the sessions up before the first client arrives.
 */
@Timeout(30)
class ReadinessTest {

    private static Config config() {
        return Config.defaults().withTls(Config.Tls.DISABLED).withAllowUnix(true);
    }

    private static MockXrootd serving() throws IOException {
        MockXrootd server = new MockXrootd();
        server.on(XrdConst.kXR_stat, MockXrootd.answering(request ->
                MockXrootd.Reply.ok(MockXrootd.statLine("id", 4096, 0, 7))));
        return server;
    }

    /** A port nothing is listening on: reaching it fails at once. */
    private static int deadPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    @Test
    void saysWhichPlacesAnswerAndWhichDoNot() throws Exception {
        try (MockXrootd alive = serving(); JRoot jroot = JRoot.open(config())) {
            String good = alive.url("/store/one");
            String bad = "root://127.0.0.1:" + deadPort() + "/store/two";

            List<JRoot.Readiness> readiness = jroot.ready(List.of(good, bad),
                    Duration.ofSeconds(10));

            assertEquals(2, readiness.size());
            assertTrue(readiness.get(0).ready(), readiness.get(0).toString());
            assertEquals(good, readiness.get(0).url());
            assertTrue(readiness.get(0).took().toNanos() > 0, "the answer took some time");
            assertEquals("", readiness.get(0).failure());

            assertFalse(readiness.get(1).ready());
            assertFalse(readiness.get(1).failure().isEmpty(),
                    "a place that does not answer should say why");
        }
    }

    @Test
    void aFileThatIsNotThereIsStillAServerThatAnswered() throws Exception {
        try (MockXrootd server = new MockXrootd(); JRoot jroot = JRoot.open(config())) {
            server.on(XrdConst.kXR_stat, MockXrootd.answering(request ->
                    new MockXrootd.Reply(XrdConst.kXR_error,
                            new io.github.robc.jroot.wire.WBuf().i32(XrdConst.kXR_NotFound)
                                    .text("no such file", true).bytes())));

            List<JRoot.Readiness> readiness = jroot.ready(List.of(server.url("/store/gone")));

            assertTrue(readiness.get(0).ready(),
                    "readiness is about the server, not about the file asked for");
        }
    }

    @Test
    void aSweepLeavesItsSessionsUpForTheFirstClient() throws Exception {
        try (MockXrootd server = serving(); JRoot jroot = JRoot.open(config())) {
            String url = server.url("/store/one");
            jroot.ready(List.of(url));
            assertEquals(1, jroot.xrootd().connectionCount(),
                    "the sweep should have left a session behind");
            assertEquals(1, server.accepted());

            jroot.stat(url);
            assertEquals(1, server.accepted(),
                    "the first real request should not pay for another handshake");
        }
    }

    @Test
    void warmsEveryDistinctServerOnceAndSkipsWhatHasNoSession() throws Exception {
        try (MockXrootd first = serving(); MockXrootd second = serving();
             XrdClient client = new XrdClient(config())) {
            List<String> warmed = client.warmUp(List.of(
                    first.url("/store/one"),
                    first.url("/store/two"),
                    second.url("/store/three"),
                    "https://webdav.example.org/store/four"));

            assertEquals(2, warmed.size(), "two servers, warmed once each: " + warmed);
            assertEquals(2, client.connectionCount());
            assertEquals(1, first.accepted());
            assertEquals(1, second.accepted());
        }
    }

    @Test
    void reportsWhatThePoolIsHolding() throws Exception {
        try (MockXrootd server = serving(); XrdClient client = new XrdClient(config())) {
            client.stat(server.url("/store/one"));

            List<XrdClient.ConnectionInfo> connections = client.connections();
            assertEquals(1, connections.size(), connections.toString());
            XrdClient.ConnectionInfo only = connections.get(0);
            assertTrue(only.serverKey().startsWith("root://127.0.0.1:"), only.serverKey());
            assertEquals(0, only.inFlight(), "nothing is outstanding once the stat came back");
            assertEquals(0, only.openFiles(), "and nothing is open: a stat keeps no handle");
            assertTrue(only.idleMillis() >= 0);
        }
    }
}
