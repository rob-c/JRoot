package io.github.robc.jroot.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import io.github.robc.jroot.Config;
import io.github.robc.jroot.wire.WBuf;
import io.github.robc.jroot.wire.XrdConst;

/**
 * Insides of the pool: how many sessions a server sees, and whether one with
 * nothing to do is ever closed.
 *
 * <p>The pool picks a connection when a file is opened, not on every read — a
 * handle belongs to the connection that granted it — so these tests arrange
 * for opens to overlap, which is what a server under load looks like.
 */
@Timeout(30)
class ConnectionPoolTest {

    private static final byte[] HANDLE = {9, 8, 7, 6};

    private static MockXrootd server(CountDownLatch arrived, CountDownLatch release)
            throws IOException {
        MockXrootd server = new MockXrootd();
        server.on(XrdConst.kXR_open, request -> {
            if (arrived != null) {
                arrived.countDown();
                try {
                    release.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return List.of(MockXrootd.Reply.ok(new WBuf().raw(HANDLE)
                    .i32(XrdConst.kXR_pgPageSZ).text("adlr", false)
                    .raw(MockXrootd.statLine("id", 4096, 0, 7))
                    .bytes()));
        });
        return server;
    }

    private static Config config(int maxConnections, int streamsPerConnection) {
        return Config.defaults().withTls(Config.Tls.DISABLED).withAllowUnix(true)
                .withMaxConnectionsPerServer(maxConnections)
                .withStreamsPerConnection(streamsPerConnection);
    }

    @Test
    void oneConnectionIsReusedByEveryFileOpenedInTurn() throws Exception {
        try (MockXrootd server = server(null, null)) {
            try (XrdClient client = new XrdClient(config(4, 64))) {
                for (int i = 0; i < 5; i++) {
                    client.open(server.url("/data/" + i)).close();
                }
            }
            assertEquals(1, server.accepted(),
                    "sequential opens have nothing in flight to spread over");
        }
    }

    @Test
    void opensMoreWhenTheOnesItHasAreBusy() throws Exception {
        CountDownLatch arrived = new CountDownLatch(3);
        CountDownLatch release = new CountDownLatch(1);
        try (MockXrootd server = server(arrived, release)) {
            try (XrdClient client = new XrdClient(config(3, 1))) {
                ExecutorService workers = Executors.newFixedThreadPool(3);
                List<Future<XrdFile>> opened = new ArrayList<>();
                for (int i = 0; i < 3; i++) {
                    int which = i;
                    opened.add(workers.submit(() -> client.open(server.url("/data/" + which))));
                }
                boolean allArrived = arrived.await(20, TimeUnit.SECONDS);
                // Always let the server's handlers finish: a failed await that
                // left three sessions blocked would turn a slow machine into a
                // hang rather than a failure.
                release.countDown();
                for (Future<XrdFile> file : opened) {
                    file.get(30, TimeUnit.SECONDS).close();
                }
                workers.shutdownNow();
                assertTrue(allArrived, "three opens should have reached the server at once");
            }
            assertEquals(3, server.accepted());
        }
    }

    @Test
    void willNotGoPastTheConfiguredLimit() throws Exception {
        CountDownLatch arrived = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (MockXrootd server = server(arrived, release)) {
            try (XrdClient client = new XrdClient(config(1, 1))) {
                ExecutorService workers = Executors.newFixedThreadPool(3);
                List<Future<XrdFile>> opened = new ArrayList<>();
                for (int i = 0; i < 3; i++) {
                    int which = i;
                    opened.add(workers.submit(() -> client.open(server.url("/data/" + which))));
                }
                boolean allArrived = arrived.await(20, TimeUnit.SECONDS);
                // One connection is all the configuration allows, so the other
                // two opens queue behind the first: release it in stages.
                release.countDown();
                for (Future<XrdFile> file : opened) {
                    file.get(30, TimeUnit.SECONDS).close();
                }
                workers.shutdownNow();
                assertTrue(allArrived, "the first open should have reached the server");
            }
            assertEquals(1, server.accepted());
        }
    }

    @Test
    void closesAConnectionThatHasHadNothingToDo() throws Exception {
        try (MockXrootd server = server(null, null)) {
            Config config = config(1, 64).withIdleTimeout(Duration.ofMillis(200));
            ConnectionPool pool = new ConnectionPool(config);
            try {
                XrdConnection connection = pool.acquire(XrdUrl.parse(server.url("/data/file")));
                assertTrue(connection.isOpen());
                assertEquals(1, pool.size());
                long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
                while (pool.size() > 0 && System.nanoTime() < deadline) {
                    Thread.sleep(50);
                }
                assertEquals(0, pool.size(), "an idle connection should not be kept for ever");
            } finally {
                pool.close();
            }
        }
    }

    @Test
    void keepsAConnectionWhenNoIdleTimeoutWasAskedFor() throws Exception {
        try (MockXrootd server = server(null, null)) {
            ConnectionPool pool = new ConnectionPool(config(1, 64));
            try {
                pool.acquire(XrdUrl.parse(server.url("/data/file")));
                Thread.sleep(400);
                assertEquals(1, pool.size(), "zero idle timeout means never");
            } finally {
                pool.close();
            }
        }
    }

    @Test
    void spreadsFilesThatStayOpenOverTheConnectionsItIsAllowed() throws Exception {
        try (MockXrootd server = server(null, null)) {
            try (XrdClient client = new XrdClient(config(3, 64))) {
                // Three handles held at once. A handle belongs to the socket
                // that granted it, so a pool that stacked them all on the
                // first socket would give a cache one connection's worth of
                // throughput for a thousand files.
                List<XrdFile> open = new ArrayList<>();
                for (int i = 0; i < 3; i++) {
                    open.add(client.open(server.url("/data/" + i)));
                }
                assertEquals(3, server.accepted());
                assertEquals(3, client.connectionCount());
                for (XrdFile file : open) {
                    file.close();
                }
            }
        }
    }

    @Test
    void aClosedFileGivesItsSocketBackForTheNextOne() throws Exception {
        try (MockXrootd server = server(null, null)) {
            try (XrdClient client = new XrdClient(config(4, 64))) {
                client.open(server.url("/data/one")).close();
                client.open(server.url("/data/two")).close();
                assertEquals(1, server.accepted(),
                        "with nothing held open there is no reason to open a second socket");
            }
        }
    }

    @Test
    void oneConnectionIsStillTheDefaultWhateverIsHeld() throws Exception {
        try (MockXrootd server = server(null, null)) {
            try (XrdClient client = new XrdClient(config(1, 64))) {
                List<XrdFile> open = new ArrayList<>();
                for (int i = 0; i < 3; i++) {
                    open.add(client.open(server.url("/data/" + i)));
                }
                for (XrdFile file : open) {
                    file.close();
                }
            }
            assertEquals(1, server.accepted(), "a cap of one means one");
        }
    }
}
