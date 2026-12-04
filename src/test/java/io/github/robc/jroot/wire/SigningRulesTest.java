package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Which requests must be signed at a security level above {@code compatible}.
 * The rule the protocol states is "anything that changes state"; sign the
 * wrong set and either a server refuses the request or the client spends
 * signature work on a read.
 */
class SigningRulesTest {

    private static final byte[] HANDLE = {1, 2, 3, 4};

    static List<XrdRequest> mustBeSigned() {
        return List.of(
                new Requests.Prepare(List.of("/a"), XrdConst.kXR_stage, 0, 0, 0),
                new Requests.Mkdir("/d", 0755, true),
                new Requests.Mv("/a", "/b"),
                new Requests.Chmod("/a", 0640),
                new Requests.Truncate("/a", 1, new byte[0]),
                new Requests.Open("/f", XrdConst.kXR_open_read, 0),
                new Requests.Write(HANDLE, 0, new byte[1]),
                new Requests.WriteV(List.of(new Requests.WriteSegment(HANDLE, 0, new byte[1])), false),
                new Requests.PgWrite(HANDLE, 0, new byte[4]),
                new Requests.GpFile("/a", 0, 0),
                new Requests.Clone(HANDLE, List.of(new Requests.CloneItem(HANDLE, 0, 1, 0))),
                new Requests.Set("xrd.wantprot=gsi"));
    }

    static List<XrdRequest> needNotBeSigned() {
        return List.of(
                new Requests.Protocol(0),
                new Requests.Login("u", 1, ""),
                new Requests.Auth("gsi", new byte[1]),
                new Requests.Ping(),
                new Requests.EndSession(new byte[16]),
                new Requests.Bind(new byte[16]),
                new Requests.Stat("/f"),
                new Requests.Statx(List.of("/a")),
                new Requests.Dirlist("/d", 0),
                new Requests.Locate("/f", 0),
                new Requests.Query(XrdConst.kXR_Qcksum, "/f"),
                new Requests.Close(HANDLE),
                new Requests.Read(HANDLE, 0, 1),
                new Requests.Sync(HANDLE),
                new Requests.ReadV(List.of(new Requests.Segment(HANDLE, 0, 1))),
                new Requests.PgRead(HANDLE, 0, 4096));
    }

    @ParameterizedTest
    @MethodSource("mustBeSigned")
    void anythingThatChangesStateIsSigned(XrdRequest request) {
        assertTrue(request.signed(), request.getClass().getSimpleName()
                + " changes something a server must be able to prove was asked for");
    }

    @ParameterizedTest
    @MethodSource("needNotBeSigned")
    void anythingThatOnlyAsksIsNot(XrdRequest request) {
        assertFalse(request.signed(), request.getClass().getSimpleName()
                + " only asks, so a signature would be work for nothing");
    }

    @Test
    void aSignatureIsNotItselfSigned() {
        // kXR_sigver carries a signature; signing the signature is nonsense
        // and would recurse if anything ever tried.
        assertFalse(new Requests.Sigver(XrdConst.kXR_read, 1, new byte[8], false).signed());
    }
}
