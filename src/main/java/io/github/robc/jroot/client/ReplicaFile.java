package io.github.robc.jroot.client;

import java.io.Closeable;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

import io.github.robc.jroot.XrdConnectionException;
import io.github.robc.jroot.XrdException;
import io.github.robc.jroot.XrdServerException;
import io.github.robc.jroot.transfer.Checksum;
import io.github.robc.jroot.wire.Types;
import io.github.robc.jroot.wire.Types.LocationInfo;
import io.github.robc.jroot.wire.Types.ReadVSegment;
import io.github.robc.jroot.wire.XrdConst;

/**
 * One file, several places it lives.
 *
 * <p>A {@link XrdFile} names one server, because a handle belongs to the
 * server that granted it. A caller that has a replica list — from
 * {@code kXR_locate}, a metalink, a catalogue, or a configuration file — wants
 * the other thing: {@code this file}, wherever it is answering today, with a
 * server that will not answer replaced by one that will.
 *
 * <p>Every request carries its own offsets and reads change nothing anywhere,
 * so a request that failed on one replica can be made again on another and
 * mean exactly the same thing. That is the whole licence for this class: it
 * retries a read, and only a read, and it does so at the granularity the
 * caller asked for. A replica that refuses is dropped for the life of the
 * handle rather than retried on every block, and a refusal the file itself
 * explains — not found, not authorised, a malformed range — ends the attempt
 * rather than starting another, since the next server would say the same.
 *
 * <p>Instances are safe to share: the failover is serialised, the reads are
 * not, and a failure on one thread moves every thread to the replica that
 * answered.
 */
public final class ReplicaFile implements Closeable {

    private final XrdClient client;
    private final List<XrdUrl> replicas;
    private final Object lock = new Object();
    private final Set<String> refused = new LinkedHashSet<>();
    /** What each replica has taken to answer, as a running average. */
    private final Map<String, Long> answeringNanos = new ConcurrentHashMap<>();
    private volatile XrdFile current;
    private volatile boolean closed;

    private ReplicaFile(XrdClient client, List<XrdUrl> replicas) {
        this.client = client;
        this.replicas = List.copyOf(replicas);
    }

    /**
     * Open {@code urls} — the same file at several places — and return the
     * first that will have it.
     *
     * <p>Every URL is a {@code root://} URL naming one server; the path and
     * the opaque data are taken from the first, so a replica list that has
     * drifted apart on either is the caller's problem to notice, not this
     * class's to merge.
     *
     * @throws XrdException when no replica would open the file, carrying the
     *                      last server's reason
     */
    public static ReplicaFile open(XrdClient client, List<String> urls) {
        if (urls == null || urls.isEmpty()) {
            throw new IllegalArgumentException("a replica handle needs at least one place to look");
        }
        List<XrdUrl> replicas = new ArrayList<>(urls.size());
        for (String url : urls) {
            replicas.add(XrdUrl.parse(url));
        }
        ReplicaFile file = new ReplicaFile(client, replicas);
        file.current();
        return file;
    }

    /**
     * The same, for a file named once: ask its redirectors where it lives —
     * {@link XrdClient#deepLocate} — and treat the servers that answer as the
     * replica list. With nothing to ask, the URL itself is the one place.
     */
    public static ReplicaFile resolving(XrdClient client, String url) {
        XrdUrl parsed = XrdUrl.parse(url);
        List<String> places = new ArrayList<>();
        try {
            for (LocationInfo location : client.deepLocate(url)) {
                if (location.isServer()) {
                    places.add(parsed.at(location.address()).toString());
                }
            }
        } catch (XrdException e) {
            // No manager would say; the URL is still worth trying.
        }
        if (places.isEmpty()) {
            places.add(url);
        } else if (!places.contains(url)) {
            // The door itself is the last resort: a locate answer is a list of
            // data servers, and one of them being unreachable from here is not
            // a reason to stop when the manager that named it still answers.
            places.add(url);
        }
        return open(client, places);
    }

    /** Every place this handle will try, in order. */
    public List<String> replicas() {
        List<String> out = new ArrayList<>(replicas.size());
        for (XrdUrl replica : replicas) {
            out.add(replica.toString());
        }
        return out;
    }

    /** The replica currently serving, or {@code ""} when none is open. */
    public String replica() {
        XrdFile on = current;
        return on == null ? "" : on.url().toString();
    }

    /** Replicas this handle has given up on, in the order it did. */
    public List<String> refused() {
        synchronized (lock) {
            return List.copyOf(refused);
        }
    }

    /** The file's size, as the serving replica reported it at open. */
    public long size() {
        return attempt(XrdFile::size);
    }

    /** {@link XrdFile#read}. */
    public byte[] read(long offset, int length) {
        return attempt(on -> on.read(offset, length));
    }

    /** {@link XrdFile#readInto}: a read with no array in the middle of it. */
    public int readInto(long offset, ByteBuffer destination) {
        return attempt(on -> on.readInto(offset, destination));
    }

    /** {@link XrdFile#stat}. */
    public Types.StatInfo stat() {
        return attempt(XrdFile::stat);
    }

    /**
     * The checksum the serving replica computes for this file — the algorithm
     * is the server's to choose, which is what {@code kXR_query kXR_Qcksum}
     * without an argument asks for.
     */
    public Types.ChecksumInfo checksum() {
        return attempt(on -> client.checksum(on.url().toString()));
    }

    /** {@link XrdFile#pgRead}: page-verified, as an array. */
    public byte[] pgRead(long offset, int length) {
        return attempt(on -> on.pgRead(offset, length));
    }

    /**
     * {@link XrdFile#readAsync} on the serving replica. The failover is the
     * opening of the request, not its answer: a future that fails has no
     * replica left to try, because trying another means opening the file
     * there first.
     */
    public java.util.concurrent.CompletableFuture<byte[]> readAsync(long offset, int length) {
        return attempt(on -> on.readAsync(offset, length));
    }

    /** {@link XrdFile#readVAsync}, with the same caveat. */
    public java.util.concurrent.CompletableFuture<List<ReadVSegment>> readVAsync(
            List<long[]> ranges) {
        return attempt(on -> on.readVAsync(ranges));
    }

    /** {@link XrdFile#readInto(long, ByteBuffer, Checksum)}. */
    public int readInto(long offset, ByteBuffer destination, Checksum digest) {
        return attempt(on -> on.readInto(offset, destination, digest));
    }

    /**
     * {@link XrdFile#pgReadInto}: the same, with every page checked against
     * the server's CRC32C on the way in — which is what makes loading a block
     * from a replica both cheap and honest.
     */
    public int pgReadInto(long offset, ByteBuffer destination) {
        return attempt(on -> on.pgReadInto(offset, destination));
    }

    /** {@link XrdFile#pgReadInto(long, ByteBuffer, Checksum)}. */
    public int pgReadInto(long offset, ByteBuffer destination, Checksum digest) {
        return attempt(on -> on.pgReadInto(offset, destination, digest));
    }

    /**
     * {@link XrdFile#readVIntoBestEffort}: a scattered read that reports
     * which elements the server would not deliver instead of losing the rest.
     */
    public XrdFile.VectorRead readVIntoBestEffort(List<long[]> ranges,
            List<ByteBuffer> destinations) {
        return attempt(on -> on.readVIntoBestEffort(ranges, destinations));
    }

    /** {@link XrdFile#forEachChunk(long, long, XrdFile.ChunkHandler)}. */
    public long forEachChunk(long offset, long length, XrdFile.ChunkHandler handler) {
        return attempt(on -> on.forEachChunk(offset, length, handler));
    }

    /** {@link XrdFile#forEachChunk(long, long, int, XrdFile.ChunkHandler)}. */
    public long forEachChunk(long offset, long length, int chunkSize, XrdFile.ChunkHandler handler) {
        return attempt(on -> on.forEachChunk(offset, length, chunkSize, handler));
    }

    /** {@link XrdFile#readV}. */
    public List<ReadVSegment> readV(List<long[]> ranges) {
        return attempt(on -> on.readV(ranges));
    }

    /** {@link XrdFile#readVInto}: a scattered read into the caller's buffers. */
    public int readVInto(List<long[]> ranges, List<ByteBuffer> destinations) {
        return attempt(on -> on.readVInto(ranges, destinations));
    }

    /** Re-open on a replica that is still answering, if the current one is not. */
    public void refresh() {
        synchronized (lock) {
            if (closed) {
                throw new XrdException("this replica handle is closed");
            }
            XrdFile on = current;
            if (on != null && on.isOpen()) {
                return;
            }
            current = null;
        }
        current();
    }

    @Override
    public void close() {
        XrdFile on;
        synchronized (lock) {
            if (closed) {
                return;
            }
            closed = true;
            on = current;
            current = null;
        }
        if (on != null) {
            on.close();
        }
    }

    @Override
    public String toString() {
        return "ReplicaFile[" + replica() + ", " + replicas.size() + " replicas"
                + (refused.isEmpty() ? "" : ", " + refused.size() + " refused") + "]";
    }

    // -----------------------------------------------------------------
    // Failing over
    // -----------------------------------------------------------------

    /**
     * Run {@code operation} against the serving replica, moving to the next
     * one each time a server proves it will not answer.
     *
     * <p>The alternative to a loop per request is a handle that must be
     * re-opened between blocks by whoever is calling, which is the thing a
     * replica list exists to avoid.
     */
    private <T> T attempt(Function<XrdFile, T> operation) {
        XrdException last = null;
        for (int tries = 0; tries < replicas.size(); tries++) {
            XrdFile on = current();
            long started = System.nanoTime();
            try {
                T result = operation.apply(on);
                record(on.url().toString(), System.nanoTime() - started);
                return result;
            } catch (XrdException e) {
                if (!worthAnotherReplica(e)) {
                    throw e;
                }
                last = e;
                retire(on, e);
            }
        }
        throw last != null ? last : new XrdException("no replica of " + replicas.get(0) + " answered");
    }

    /**
     * What each replica has been taking to answer a read, as a running
     * average — the number a cache reports, and the one this handle uses to
     * decide where to re-open.
     */
    public Map<String, Duration> latencies() {
        Map<String, Duration> out = new LinkedHashMap<>();
        for (Map.Entry<String, Long> entry : answeringNanos.entrySet()) {
            out.put(entry.getKey(), Duration.ofNanos(entry.getValue()));
        }
        return out;
    }

    /**
     * The candidates in the order worth trying: the one that has been
     * answering fastest, then any nobody has timed — in the order they were
     * given, since a handle that never tries a new replica never finds a
     * better one — and last the ones measured slow, slowest at the end.
     *
     * <p>With nothing measured at all, which is how every handle starts, the
     * caller's order stands unchanged.
     */
    static List<XrdUrl> byLatency(List<XrdUrl> candidates, Map<String, Long> answering) {
        long fastest = answering.values().stream().mapToLong(Long::longValue)
                .min().orElse(Long.MAX_VALUE);
        record Ranked(XrdUrl url, int tier, long nanos) { }
        List<Ranked> ranked = new ArrayList<>(candidates.size());
        for (XrdUrl candidate : candidates) {
            Long measured = answering.get(candidate.toString());
            if (measured == null) {
                ranked.add(new Ranked(candidate, 1, 0));
            } else if (measured <= fastest) {
                ranked.add(new Ranked(candidate, 0, measured));
            } else {
                ranked.add(new Ranked(candidate, 2, measured));
            }
        }
        // A stable sort, so equal tiers keep the caller's order.
        ranked.sort(java.util.Comparator.comparingInt(Ranked::tier)
                .thenComparingLong(Ranked::nanos));
        List<XrdUrl> ordered = new ArrayList<>(candidates.size());
        for (Ranked entry : ranked) {
            ordered.add(entry.url());
        }
        return ordered;
    }

    /** Four parts old to one part new: enough smoothing that one slow read
     *  does not reorder a handle, and enough movement to follow a server that
     *  has changed its mind. */
    private void record(String replica, long nanos) {
        answeringNanos.merge(replica, nanos, (previous, sample) -> (previous * 3 + sample) / 4);
    }

    /** The open file on the serving replica, opening one if there is none. */
    private XrdFile current() {
        XrdFile on = current;
        if (on != null && on.isOpen()) {
            return on;
        }
        synchronized (lock) {
            if (closed) {
                throw new XrdException("this replica handle is closed");
            }
            if (current != null && current.isOpen()) {
                return current;
            }
            XrdException last = null;
            for (XrdUrl replica : byLatency(replicas, answeringNanos)) {
                String key = replica.toString();
                if (refused.contains(key)) {
                    continue;
                }
                try {
                    XrdFile opened = client.open(replica,
                            XrdConst.kXR_open_read | XrdConst.kXR_retstat, 0);
                    current = opened;
                    return opened;
                } catch (XrdException e) {
                    last = e;
                    refused.add(key);
                }
            }
            throw last != null ? last
                    : new XrdException("every replica of " + replicas.get(0).path()
                            + " has refused this handle: " + refused);
        }
    }

    /**
     * Close {@code failed} and move on, unless another thread has already
     * replaced it — in which case the file that is open now has nothing to do
     * with the one whose request failed.
     */
    private void retire(XrdFile failed, XrdException cause) {
        synchronized (lock) {
            if (current != failed) {
                return;
            }
            refused.add(failed.url().toString());
            current = null;
        }
        try {
            failed.close();
        } catch (XrdException e) {
            // The session it was open on has gone; there is nothing to give
            // back, and the next replica is the answer to this request.
        }
    }

    /**
     * Whether asking somewhere else is worth the round trip. A server that
     * said "no such file" or "not authorised" has told the client something
     * about the file rather than about itself, and the next replica is
     * holding the same file under the same conditions.
     */
    static boolean worthAnotherReplica(XrdException e) {
        if (e instanceof XrdConnectionException) {
            return true;
        }
        // A refusal about the bytes — busy, unwell, a block that failed its
        // checksum — is worth another server. A refusal about the file or the
        // request is not: the next server holds the same file under the same
        // rules.
        return e instanceof XrdServerException server && server.isTransient();
    }
}
