package io.github.robc.jroot.client;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import io.github.robc.jroot.Config;
import io.github.robc.jroot.XrdConnectionException;
import io.github.robc.jroot.util.Trace;

/**
 * The connections a client keeps, one server key at a time.
 *
 * <p>One connection per server is enough for a command — it opens a file, it
 * reads it, it exits — and it is what a library first does. It is not enough
 * for a service: a cache with a thousand clients on twenty origins needs more
 * than twenty sockets' worth of requests in flight, and a process that runs
 * for a month must not hold a socket open to every data server it has ever
 * read one block from.
 *
 * <p>So a server key holds up to {@link Config#maxConnectionsPerServer()}
 * connections. A request goes on the connection carrying the fewest others,
 * and a new connection is opened when every one of them is already carrying
 * {@link Config#streamsPerConnection()} — because past that point one socket's
 * worth of serialisation is what the caller is waiting on. When
 * {@link Config#idleTimeout()} is set, connections with nothing in flight are
 * closed after it, which is the difference between a pool and a leak.
 *
 * <p>Nothing here is a queue. A caller is never parked waiting for a
 * connection: either there is one with room, or one more is opened, or the
 * least loaded of a full set is used and the protocol's own multiplexing does
 * the rest. Blocking a thread is the caller's decision to make, not the
 * pool's.
 */
final class ConnectionPool implements AutoCloseable {

    private final Config config;
    private final Map<String, List<XrdConnection>> servers = new ConcurrentHashMap<>();
    private final ScheduledExecutorService reaper;
    private final AtomicInteger opened = new AtomicInteger();
    private volatile boolean closed;

    ConnectionPool(Config config) {
        this.config = config;
        if (config.idleTimeout().isZero()) {
            this.reaper = null;
            return;
        }
        // A quarter of the timeout, floored at a second: often enough that a
        // connection is not kept much past its welcome, rarely enough that the
        // sweep costs nothing.
        long period = Math.max(100, config.idleTimeout().toMillis() / 4);
        AtomicInteger which = new AtomicInteger();
        this.reaper = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "jroot-reaper-" + which.getAndIncrement());
            thread.setDaemon(true);
            return thread;
        });
        reaper.scheduleWithFixedDelay(this::closeIdle, period, period, TimeUnit.MILLISECONDS);
    }

    /** The connection to {@code url}'s server that a request should go on. */
    XrdConnection acquire(XrdUrl url) {
        if (closed) {
            throw new XrdConnectionException("the client is closed");
        }
        String key = url.serverKey();
        List<XrdConnection> pool = servers.computeIfAbsent(key, ignored -> new ArrayList<>());
        synchronized (pool) {
            pool.removeIf(connection -> !connection.isOpen());
            XrdConnection best = null;
            for (XrdConnection connection : pool) {
                if (connection.inFlight() >= config.streamsPerConnection()) {
                    continue;
                }
                if (best == null || load(connection) < load(best)) {
                    best = connection;
                }
            }
            // A file is a lasting load on the socket that granted it, so a
            // pool with room for another connection takes it rather than
            // stacking a second handle on one that already has one — until
            // the cap, where stacking is all there is.
            if (best != null && load(best) == 0) {
                return best;
            }
            if (best != null && pool.size() >= config.maxConnectionsPerServer()) {
                return best;
            }
            if (pool.size() < config.maxConnectionsPerServer()) {
                // Brought up under the lock: two threads that both decided
                // there was room should not open two connections for the room
                // that was there for one. Bring-up is a handshake and a login,
                // not a wait on the peer.
                XrdConnection fresh = XrdConnection.open(url, config);
                pool.add(fresh);
                opened.incrementAndGet();
                Trace.debug(Trace.CONNECTION, "%s: opened connection %d of %d",
                        key, pool.size(), config.maxConnectionsPerServer());
                return fresh;
            }
            // Every slot is at its request limit. The least loaded one still
            // takes the work: the protocol multiplexes, and refusing here
            // would turn a busy minute into an error.
            for (XrdConnection connection : pool) {
                if (best == null || load(connection) < load(best)) {
                    best = connection;
                }
            }
            if (best == null) {
                // The pool was emptied between the sweep and here: one more
                // open is the only way forward.
                XrdConnection fresh = XrdConnection.open(url, config);
                pool.add(fresh);
                opened.incrementAndGet();
                return fresh;
            }
            return best;
        }
    }

    /** What one connection is carrying: requests, and the files that live on
     *  it. A handle outlasts a request, and a pool that ignores that leaves
     *  every file on the first socket. */
    private static int load(XrdConnection connection) {
        return connection.inFlight() + connection.openFiles();
    }

    /**
     * Close every connection that has had nothing in flight for longer than
     * the configured idle timeout. A connection that is closed under a caller
     * that has just picked it is not a problem: the request fails with the
     * same connection error a dropped link gives, and {@link XrdFile} rebuilds
     * the session from it.
     */
    private void closeIdle() {
        long limit = config.idleTimeout().toNanos();
        for (Map.Entry<String, List<XrdConnection>> entry : servers.entrySet()) {
            List<XrdConnection> pool = entry.getValue();
            List<XrdConnection> doomed = new ArrayList<>();
            synchronized (pool) {
                pool.removeIf(connection -> {
                    if (!connection.isOpen()) {
                        return true;
                    }
                    if (connection.idleNanos() > limit) {
                        doomed.add(connection);
                        return true;
                    }
                    return false;
                });
            }
            for (XrdConnection connection : doomed) {
                Trace.debug(Trace.CONNECTION, "%s: closing an idle connection", entry.getKey());
                connection.close();
            }
            if (pool.isEmpty()) {
                servers.remove(entry.getKey(), pool);
            }
        }
    }

    /** Every connection the pool is holding, by server key. */
    Map<String, List<XrdConnection>> snapshot() {
        Map<String, List<XrdConnection>> out = new java.util.LinkedHashMap<>();
        for (Map.Entry<String, List<XrdConnection>> entry : servers.entrySet()) {
            List<XrdConnection> pool = entry.getValue();
            synchronized (pool) {
                out.put(entry.getKey(), List.copyOf(pool));
            }
        }
        return out;
    }

    /** How many connections are pooled right now, for tests and for a report. */
    int size() {
        int total = 0;
        for (List<XrdConnection> pool : servers.values()) {
            synchronized (pool) {
                total += pool.size();
            }
        }
        return total;
    }

    /** How many connections this pool has opened over its life. */
    int opened() {
        return opened.get();
    }

    /** The connections currently pooled for one server key. */
    List<XrdConnection> connections(String serverKey) {
        List<XrdConnection> pool = servers.get(serverKey);
        if (pool == null) {
            return List.of();
        }
        synchronized (pool) {
            return List.copyOf(pool);
        }
    }

    @Override
    public void close() {
        closed = true;
        if (reaper != null) {
            reaper.shutdownNow();
        }
        for (List<XrdConnection> pool : servers.values()) {
            List<XrdConnection> connections;
            synchronized (pool) {
                connections = List.copyOf(pool);
                pool.clear();
            }
            for (XrdConnection connection : connections) {
                connection.close();
            }
        }
        servers.clear();
    }

    @Override
    public String toString() {
        return "ConnectionPool[" + size() + " connections, " + opened.get() + " opened]";
    }
}
