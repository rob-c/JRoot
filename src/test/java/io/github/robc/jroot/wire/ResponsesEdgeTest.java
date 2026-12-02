package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.robc.jroot.XrdProtocolException;
import io.github.robc.jroot.wire.Types.ChecksumInfo;
import io.github.robc.jroot.wire.Types.DirEntry;
import io.github.robc.jroot.wire.Types.LocationInfo;
import io.github.robc.jroot.wire.Types.OpenInfo;
import io.github.robc.jroot.wire.Types.ReadVSegment;
import io.github.robc.jroot.wire.Types.SpaceInfo;
import io.github.robc.jroot.wire.Types.StatInfo;

/**
 * What the parsers do with the replies a real site produces, and with the
 * replies a broken or hostile one could — the second half being the reason
 * every one of these is defensive.
 */
class ResponsesEdgeTest {

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    // -----------------------------------------------------------------
    // Errors, redirects, waits
    // -----------------------------------------------------------------

    @Test
    void anErrorKeepsItsCodeAndItsMessage() {
        byte[] body = new WBuf().i32(XrdConst.kXR_Overloaded).text("try later", true).bytes();
        Responses.ErrorInfo error = Responses.parseError(body);
        assertEquals(XrdConst.kXR_Overloaded, error.code());
        assertEquals("try later", error.message());
    }

    @Test
    void anErrorWithNoMessageIsStillAnError() {
        Responses.ErrorInfo error = Responses.parseError(new WBuf().i32(XrdConst.kXR_IOError).bytes());
        assertEquals(XrdConst.kXR_IOError, error.code());
        assertEquals("", error.message());
    }

    @Test
    void aMessageThatIsNotTerminatedStopsAtTheEndOfTheBody() {
        byte[] body = new WBuf().i32(XrdConst.kXR_NotFound).text("gone", false).bytes();
        assertEquals("gone", Responses.parseError(body).message());
    }

    @Test
    void aRedirectIsAHostAPortAndTheOpaqueThatGoesWithIt() {
        byte[] body = new WBuf().i32(1095).text("data.example.org?cap.key=abc&cap.sym=AQEBAAC=", false)
                .bytes();
        Types.RedirectInfo redirect = Responses.parseRedirect(body);
        assertEquals("data.example.org", redirect.host());
        assertEquals(1095, redirect.port());
        assertEquals("cap.key=abc&cap.sym=AQEBAAC=", redirect.opaque());
    }

    @Test
    void aRedirectWithNoOpaqueCarriesNone() {
        byte[] body = new WBuf().i32(1094).text("data.example.org", false).bytes();
        assertEquals("", Responses.parseRedirect(body).opaque());
    }

    @Test
    void aRedirectWithNoHostIsRefused() {
        byte[] body = new WBuf().i32(1094).text("", false).bytes();
        assertThrows(XrdProtocolException.class, () -> Responses.parseRedirect(body));
    }

    @Test
    void aWaitNamesItsSecondsAndWhy() {
        byte[] body = new WBuf().i32(30).text("staging", true).bytes();
        Types.WaitInfo wait = Responses.parseWait(body);
        assertEquals(30, wait.seconds());
        assertEquals("staging", wait.message());
    }

    @Test
    void anAsynchronousWaitHasNoMessageOfItsOwn() {
        byte[] body = new WBuf().i32(5).text("ignored", true).bytes();
        assertEquals("", Responses.parseWaitResp(body).message());
        assertEquals(5, Responses.parseWaitResp(body).seconds());
    }

    @Test
    void anAttentionMessageKeepsItsActionAndPayload() {
        byte[] body = new WBuf().i32(XrdConst.kXR_asynresp).zeros(4).raw(new byte[] {1, 2}).bytes();
        Types.AttnInfo attention = Responses.parseAttn(body);
        assertEquals(XrdConst.kXR_asynresp, attention.action());
        assertArrayEquals(new byte[] {0, 0, 0, 0, 1, 2}, attention.params(),
                "everything after the action, reserved bytes included");
    }

    @Test
    void aStatusFrameSaysHowMuchDataFollowsIt() {
        byte[] body = new WBuf().u32(0xDEADBEEFL).u16(7).u8(XrdConst.kXR_pgread - XrdConst.kXR_1stRequest)
                .u8(XrdConst.kXR_FinalResult).zeros(4).i32(4096).raw(new byte[] {9}).bytes();
        Types.StatusInfo status = Responses.parseStatus(body);

        assertEquals(0xDEADBEEFL, status.crc32c());
        assertEquals(7, status.streamId());
        assertEquals(XrdConst.kXR_pgread, status.requestId());
        assertEquals(XrdConst.kXR_FinalResult, status.responseType());
        assertEquals(4096, status.dataLength());
        assertArrayEquals(new byte[] {9}, status.info());
        assertTrue(status.isFinal());
    }

    // -----------------------------------------------------------------
    // Session bring-up
    // -----------------------------------------------------------------

    @Test
    void aProtocolReplyWithNoSecurityBlockAdvertisesNone() {
        byte[] body = new WBuf().i32(XrdConst.kXR_PROTOCOLVERSION).i32(XrdConst.kXR_haveTLS).bytes();
        Types.ProtocolInfo protocol = Responses.parseProtocol(body);

        assertEquals(XrdConst.kXR_PROTOCOLVERSION, protocol.version());
        assertTrue(protocol.hasTls());
        assertFalse(protocol.demandsTls());
        assertTrue(protocol.securityOverrides().isEmpty());
    }

    @Test
    void aProtocolReplyCarriesItsSecurityLevelAndOverrides() {
        byte[] body = new WBuf().i32(XrdConst.kXR_PROTOCOLVERSION).i32(0)
                .raw(ascii("S"), 0, 1).zeros(1)            // 'S' + rsvd
                .u8(1).u8(0).u8(XrdConst.kXR_secStandard)  // secver, secopt, seclvl
                .u8(1)                                     // one override
                .u8(XrdConst.kXR_read - XrdConst.kXR_1stRequest).u8(XrdConst.kXR_secNone)
                .bytes();
        Types.ProtocolInfo protocol = Responses.parseProtocol(body);

        assertEquals(XrdConst.kXR_secStandard, protocol.securityLevel());
        assertEquals(1, protocol.securityOverrides().size());
        assertEquals(XrdConst.kXR_secNone, protocol.securityOverrides().get(XrdConst.kXR_read));
    }

    @Test
    void aLoginReplyIsASessionIdThenWhatTheServerWillAccept() {
        byte[] body = new WBuf().raw(new byte[16]).text("&P=gsi,v:10400&P=unix", true).bytes();
        Types.LoginInfo login = Responses.parseLogin(body);
        assertEquals(16, login.sessionId().length);
        assertEquals("&P=gsi,v:10400&P=unix", login.sec());
    }

    @Test
    void aShortSessionIdIsTakenAsItIs() {
        byte[] body = new byte[] {1, 2, 3};
        assertEquals(3, Responses.parseLogin(body).sessionId().length,
                "a session id shorter than sixteen bytes is taken as it is");
    }

    @Test
    void aBindReplyIsAPathId() {
        assertEquals(3, Responses.parseBind(new byte[] {3}));
    }

    @Test
    void aBindReplyOfZeroIsRefusedBecauseThatIsTheControlLink() {
        assertThrows(XrdProtocolException.class, () -> Responses.parseBind(new byte[] {0}));
    }

    @Test
    void checkpointLimitsComeBackAsTwoCounts() {
        byte[] body = new WBuf().u32(1 << 20).u32(4096).bytes();
        assertEquals(1 << 20, Responses.parseChkpoint(body).maxBytes());
        assertEquals(4096, Responses.parseChkpoint(body).usedBytes());
    }

    @Test
    void aShortCheckpointReplyIsNoLimitsRatherThanAnError() {
        assertEquals(0, Responses.parseChkpoint(new byte[] {1, 2}).maxBytes());
    }

    // -----------------------------------------------------------------
    // Metadata
    // -----------------------------------------------------------------

    @Test
    void aStatLineIsIdSizeFlagsAndModtime() {
        StatInfo stat = Responses.parseStat(ascii("id7 1234 33 1700000000"), "/store/f");
        assertEquals("id7", stat.id());
        assertEquals(1234, stat.size());
        assertEquals(33, stat.flags());
        assertEquals(1700000000, stat.mtime());
        assertEquals("/store/f", stat.path());
    }

    @Test
    void aStatLineWithExtraFieldsIgnoresTheRest() {
        StatInfo stat = Responses.parseStat(ascii("id 10 0 20 something else"), "/f");
        assertEquals(10, stat.size());
        assertEquals(20, stat.mtime());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "id", "id 1", "id 1 2", "id 1 2 3 4 5 6 7 8"})
    void aStatLineTooShortToBeOneIsRefused(String line) {
        if (line.trim().split("\\s+").length >= 4 && !line.isEmpty()) {
            // The eight-field line is fine: extra fields are ignored.
            assertEquals(1, Responses.parseStat(ascii(line), "/f").size());
            return;
        }
        assertThrows(XrdProtocolException.class, () -> Responses.parseStat(ascii(line), "/f"),
                "a line with fewer than four fields says nothing about the file");
    }

    @Test
    void aStatLineWhoseNumbersAreNotNumbersIsRefused() {
        assertThrows(XrdProtocolException.class,
                () -> Responses.parseStat(ascii("id lots 0 20"), "/f"));
        assertThrows(XrdProtocolException.class,
                () -> Responses.parseStat(ascii("id 1 x 20"), "/f"));
        assertThrows(XrdProtocolException.class,
                () -> Responses.parseStat(ascii("id 1 0 soon"), "/f"));
    }

    @Test
    void aVfsReplyIsSixNumbers() {
        Types.VfsInfo vfs = Responses.parseStatVfs(ascii("100 200 30 400 500 60"));
        assertEquals(100, vfs.nodesRw());
        assertEquals(200, vfs.freeRw());
        assertEquals(30, vfs.utilizationRw());
        assertEquals(400, vfs.nodesStaging());
        assertEquals(500, vfs.freeStaging());
        assertEquals(60, vfs.utilizationStaging());
    }

    @Test
    void aVfsReplyWithFewerThanSixNumbersIsRefused() {
        assertThrows(XrdProtocolException.class, () -> Responses.parseStatVfs(ascii("1 2 3")));
    }

    @Test
    void aStatxReplyIsOneFlagsBytePerPath() {
        int[] flags = Responses.parseStatx(new byte[] {1, 0, 5});
        assertArrayEquals(new int[] {1, 0, 5}, flags);
    }

    @Test
    void aPlainListingIsOneNamePerLine() {
        List<DirEntry> entries = Responses.parseDirlist(ascii("a.root\nb.root\nc.root\n"), "/store");
        assertEquals(3, entries.size());
        assertEquals("b.root", entries.get(1).name());
        assertTrue(entries.get(1).stat().isEmpty(), "a plain listing carries no stat");
    }

    @Test
    void aListingWithStatsPairsEachNameWithItsLine() {
        List<DirEntry> entries = Responses.parseDirlist(
                ascii(".\nid 0 2 20\na.root\nid1 100 1 30\nb.root\nid2 200 1 40\n"), "/store");
        assertEquals(2, entries.size(), "the dot entry describes the directory and is dropped");
        assertEquals("a.root", entries.get(0).name());
        assertEquals(100, entries.get(0).stat().orElseThrow().size());
        assertEquals("/store/b.root", entries.get(1).stat().orElseThrow().path());
    }

    @ParameterizedTest
    @ValueSource(strings = {"../escape", "/absolute", ".."})
    void aListingEntryThatIsNotANameIsRefused(String name) {
        assertThrows(XrdProtocolException.class,
                () -> Responses.parseDirlist(ascii(name + "\n"), "/store"),
                "a recursive consumer joins these names onto a directory");
    }

    @Test
    void aLocateReplyIsTypeAccessAndAddress() {
        List<LocationInfo> found = Responses.parseLocate(ascii("Srdata1:1094 Mwdata2:1094"));
        assertEquals(2, found.size());
        assertEquals('S', found.get(0).type());
        assertEquals('r', found.get(0).access());
        assertEquals("data1:1094", found.get(0).address());
        assertTrue(found.get(0).isServer());
        assertTrue(found.get(1).isManager());
    }

    @Test
    void aLocateTokenTooShortToBeAnEntryIsIgnored() {
        assertTrue(Responses.parseLocate(ascii("S")).isEmpty());
    }

    @Test
    void anOpenReplyIsAHandleAnAlgorithmAndAStat() {
        OpenInfo open = Responses.parseOpen(
                new WBuf().raw(new byte[] {1, 2, 3, 4}).i32(XrdConst.kXR_pgPageSZ).text("adlr", false)
                        .raw(ascii("id 900 1 70")).bytes(), "/store/f");

        assertArrayEquals(new byte[] {1, 2, 3, 4}, open.fhandle());
        assertEquals(XrdConst.kXR_pgPageSZ, open.compressionPageSize());
        assertEquals("adlr", open.compressionAlgorithm());
        assertEquals(900, open.stat().orElseThrow().size());
    }

    @Test
    void anOpenReplyWithNothingAfterTheHandleIsStillUsable() {
        OpenInfo open = Responses.parseOpen(new byte[] {1, 2, 3, 4}, "/store/f");
        assertEquals(4, open.fhandle().length);
        assertTrue(open.stat().isEmpty());
        assertEquals(0, open.compressionPageSize());
    }

    @Test
    void aChecksumReplyIsAnAlgorithmAndAValueLowercased() {
        ChecksumInfo checksum = Responses.parseChecksum(ascii("ADLER32 A41DB200"));
        assertEquals("adler32", checksum.algorithm());
        assertEquals("a41db200", checksum.value());
    }

    @ParameterizedTest
    @ValueSource(strings = {"adler32", " adler32 ", "adler32 ", " adler32"})
    void aChecksumReplyWithNoSeparatedValueIsRefused(String text) {
        assertThrows(XrdProtocolException.class, () -> Responses.parseChecksum(ascii(text)));
    }

    @Test
    void aSpaceReplyIsTheOssFieldsAsCgi() {
        SpaceInfo space = Responses.parseSpace(
                ascii("oss.cgroup=public\noss.space=1000\noss.free=400\noss.maxf=50\noss.used=600\n"));
        assertEquals("public", space.name());
        assertEquals(1000, space.total());
        assertEquals(400, space.free());
        assertEquals(50, space.largestFree());
        assertEquals(600, space.used());
    }

    @Test
    void aSpaceReplyThatNamesNoQuotaReportsNone() {
        assertEquals(-1, Responses.parseSpace(ascii("oss.space=1")).quota(),
                "-1 is 'no limit', which is not the same as 'no writes'");
    }

    @Test
    void aVectorReplyIsAnElementHeaderThenItsBytes() {
        byte[] body = new WBuf()
                .raw(new byte[] {1, 2, 3, 4}).i32(3).i64(100).raw(new byte[] {7, 7, 7})
                .raw(new byte[] {1, 2, 3, 4}).i32(2).i64(900).raw(new byte[] {8, 8})
                .bytes();
        List<ReadVSegment> segments = Responses.parseReadV(body);

        assertEquals(2, segments.size());
        assertEquals(100, segments.get(0).offset());
        assertArrayEquals(new byte[] {7, 7, 7}, segments.get(0).data());
        assertEquals(900, segments.get(1).offset());
        assertArrayEquals(new byte[] {8, 8}, segments.get(1).data());
    }

    @Test
    void aVectorReplyWhoseElementIsTruncatedIsRefused() {
        byte[] body = new WBuf().raw(new byte[] {1, 2, 3, 4}).i32(10).i64(0).raw(new byte[] {7})
                .bytes();
        assertThrows(XrdProtocolException.class, () -> Responses.parseReadV(body));
    }

    @Test
    void anEmptyVectorReplyIsNoSegments() {
        assertTrue(Responses.parseReadV(new byte[0]).isEmpty());
    }
}
