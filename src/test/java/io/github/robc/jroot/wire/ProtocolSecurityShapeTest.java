package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.github.robc.jroot.wire.Types.ProtocolInfo;

/**
 * Two on-wire shapes carry a server's security requirements: the spec shape,
 * where the {@code 'S'} record is the whole trailer, and a vendor shape that
 * prefixes a header and per-method entries. Both are in the wild, and a client
 * that only knows one either ignores a server's security level (and gets
 * refused) or misreads a vendor's bytes as a security level (and refuses
 * itself).
 */
class ProtocolSecurityShapeTest {

    private static byte[] secRecord(int seclvl, int overrides, int[][] pairs) {
        WBuf buffer = new WBuf().raw(new byte[] {'S', 0}).u8(1).u8(0).u8(seclvl).u8(overrides);
        for (int[] pair : pairs) {
            buffer.u8(pair[0]).u8(pair[1]);
        }
        return buffer.bytes();
    }

    private static byte[] protocol(byte[] trailer) {
        return new WBuf().i32(XrdConst.kXR_PROTOCOLVERSION).i32(0).raw(trailer).bytes();
    }

    @Test
    void theSpecShapeIsTheSecurityRecordAndNothingElse() {
        ProtocolInfo info = Responses.parseProtocol(
                protocol(secRecord(XrdConst.kXR_secIntense, 0, new int[0][])));

        assertEquals(XrdConst.kXR_secIntense, info.securityLevel());
        assertTrue(info.securityOverrides().isEmpty());
    }

    @Test
    void theSpecShapeCarriesPerRequestOverrides() {
        ProtocolInfo info = Responses.parseProtocol(protocol(secRecord(
                XrdConst.kXR_secStandard, 2,
                new int[][] {
                        {XrdConst.kXR_read - XrdConst.kXR_1stRequest, XrdConst.kXR_secNone},
                        {XrdConst.kXR_dirlist - XrdConst.kXR_1stRequest, XrdConst.kXR_secCompatible}})));

        assertEquals(XrdConst.kXR_secStandard, info.securityLevel());
        assertEquals(2, info.securityOverrides().size());
        assertEquals(XrdConst.kXR_secNone, info.securityOverrides().get(XrdConst.kXR_read));
        assertEquals(XrdConst.kXR_secCompatible,
                info.securityOverrides().get(XrdConst.kXR_dirlist));
    }

    @Test
    void theVendorShapeIsSkippedToTheRecordInsideIt() {
        // Four-byte header whose third byte counts the 8-byte method entries.
        byte[] methods = new byte[2 * 8];
        byte[] record = secRecord(XrdConst.kXR_secStandard, 0, new int[0][]);
        byte[] trailer = new WBuf().zeros(2).u8(2).u8(0).raw(methods).raw(record).bytes();

        ProtocolInfo info = Responses.parseProtocol(protocol(trailer));

        assertEquals(XrdConst.kXR_secStandard, info.securityLevel(),
                "the record was found past the vendor's method list");
    }

    @Test
    void aTrailerThatIsNeitherShapeMeansNoSecurityRequirements() {
        ProtocolInfo info = Responses.parseProtocol(protocol(new byte[] {1, 2, 3, 4, 5, 6, 7, 8}));

        assertEquals(XrdConst.kXR_secNone, info.securityLevel(),
                "what the reference client does with a trailer it cannot read");
        assertTrue(info.securityOverrides().isEmpty());
    }

    @Test
    void aServerThatSaysNothingAfterItsFlagsIsAnAnonymousOne() {
        assertEquals(XrdConst.kXR_secNone, Responses.parseProtocol(protocol(new byte[0])).securityLevel());
    }
}
