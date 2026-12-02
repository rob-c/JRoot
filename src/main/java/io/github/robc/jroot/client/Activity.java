package io.github.robc.jroot.client;

import java.time.Duration;

/**
 * Every request the client finishes, as it finishes it.
 *
 * <p>A command that prints what it did has no use for this. A service does:
 * the origin traffic it causes is the thing its operators are asked about —
 * how many reads, how many bytes, how long the far end took, which of them
 * failed — and a log line is the wrong shape for a counter that ends up in a
 * metrics endpoint or a UDP record per transfer.
 *
 * <p>It is called once per request, after the reply has been read and before
 * the caller is given it, on whichever thread completed the request: the
 * connection's reader thread for a reply, the closing thread for a request
 * that was still in flight when the link went. Implementations are therefore
 * shared between threads and must be cheap — the reader thread is the one
 * every other request on that connection is waiting behind.
 *
 * <p>What is reported is the traffic of an established session: the
 * handshake, {@code kXR_protocol} and {@code kXR_login} that bring one up are
 * not, because they happen before there is anything to attribute them to.
 * Ending it is: {@code kXR_endsess} is an ordinary request.
 *
 * <p>What counts as bytes is what the reply carried, framed as it was on the
 * wire: the data of a read, the status body of a paged one. A request that
 * failed reports the bytes it managed to read before it did.
 */
@FunctionalInterface
public interface Activity {

    /**
     * One finished request.
     *
     * @param serverKey the server, as {@link XrdUrl#serverKey()} writes it
     * @param opcode    the {@code kXR_*} request code
     * @param bytes     bytes of reply body, or zero when there were none
     * @param elapsed   from the moment the request went out
     * @param failure   what ended it, or {@code null} when it was answered
     */
    void request(String serverKey, int opcode, long bytes, Duration elapsed, Throwable failure);
}
