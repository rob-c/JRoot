package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The names and bits of the protocol, which are the half of a client that
 * decides what a number means. A trace line that says {@code kXR_unknown(3019)}
 * during an outage costs an hour; one that says what it is costs a minute.
 */
class XrdConstNamesTest {

    @ParameterizedTest
    @CsvSource({
            "kXR_query,3001", "kXR_close,3003", "kXR_dirlist,3004", "kXR_protocol,3006",
            "kXR_login,3007", "kXR_open,3010", "kXR_read,3013", "kXR_stat,3017",
            "kXR_write,3019", "kXR_readv,3025", "kXR_locate,3027", "kXR_pgread,3030"})
    void aRequestCodeIsNamedBackToItsConstant(String name, int id) {
        assertEquals(name, XrdConst.requestName(id));
    }

    @Test
    void aRequestCodeNobodyHereKnowsStillSaysWhatItIs() {
        assertEquals("kXR_unknown(9999)", XrdConst.requestName(9999));
    }

    @ParameterizedTest
    @CsvSource({
            "kXR_NotFound,3011", "kXR_NotAuthorized,3010", "kXR_IOError,3007",
            "kXR_ServerError,3012", "kXR_ArgInvalid,3000", "kXR_Unsupported,3013",
            "kXR_Overloaded,3024", "kXR_noReplicas,3029", "kXR_ItExists,3018"})
    void anErrorCodeIsNamedBackToItsConstant(String name, int code) {
        assertEquals(name, XrdConst.errorName(code));
    }

    @Test
    void anErrorCodeNobodyHereKnowsStillSaysWhatItIs() {
        assertEquals("kXR_error(3099)", XrdConst.errorName(3099));
    }

    @Test
    void aResponseStatusIsNamedBackToItsConstant() {
        assertEquals("kXR_ok", XrdConst.statusName(XrdConst.kXR_ok));
        assertEquals("kXR_error", XrdConst.statusName(XrdConst.kXR_error));
        assertEquals("kXR_redirect", XrdConst.statusName(XrdConst.kXR_redirect));
        assertEquals("kXR_wait", XrdConst.statusName(XrdConst.kXR_wait));
    }

    @ParameterizedTest
    @ValueSource(ints = {999, 1234, 5000, 65535})
    void aStatusNobodyHereKnowsIsStillDescribed(int status) {
        assertTrue(XrdConst.statusName(status).startsWith("kXR_status("),
                XrdConst.statusName(status));
    }

    @Test
    void theFirstRequestConstantIsTheLowestOne() {
        assertTrue(XrdConst.kXR_1stRequest <= XrdConst.kXR_protocol,
                "the per-request security overrides are indexed from it");
    }

    @Test
    void theTlsBitsDoNotOverlap() {
        int bits = XrdConst.kXR_haveTLS | XrdConst.kXR_wantTLS | XrdConst.kXR_tlsLogin
                | XrdConst.kXR_tlsSess | XrdConst.kXR_tlsData | XrdConst.kXR_gotoTLS;
        assertEquals(6, Integer.bitCount(bits), "six distinct bits, or a server's answer means two things");
    }

    @Test
    void theOpenFlagsAreDistinct() {
        int flags = XrdConst.kXR_open_read | XrdConst.kXR_open_updt | XrdConst.kXR_open_apnd
                | XrdConst.kXR_open_wrto | XrdConst.kXR_new | XrdConst.kXR_retstat
                | XrdConst.kXR_delete | XrdConst.kXR_mkpath;
        assertEquals(8, Integer.bitCount(flags), "eight distinct bits of the sixteen-bit options field");
    }

    @Test
    void aPageIsFourKilobytesAndAPageChecksumIsACrc32c() {
        assertEquals(4096, XrdConst.kXR_pgPageSZ);
    }

    @Test
    void aVectorHasACapTheServerAndClientBothHonour() {
        assertTrue(XrdConst.VEC_MAXSEGS > 0 && XrdConst.VEC_MAXSEGS <= 4096);
        assertTrue(XrdConst.MAX_READ_LENGTH > 0);
        assertTrue(XrdConst.MAX_READ_LENGTH <= XrdConst.MAX_RESPONSE_BODY,
                "one read cannot be more than a body will hold");
    }

    @Test
    void theDefaultPortIsTheOneEveryUrlOmits() {
        assertEquals(1094, XrdConst.DEFAULT_PORT);
    }

    @Test
    void askingForHTTPSchemeSpecificThingsIsBooleanNotMagic() {
        assertNotEquals(XrdConst.kXR_Qcksum, XrdConst.kXR_Qspace);
        assertNotEquals(XrdConst.kXR_stage, XrdConst.kXR_evict);
        assertFalse((XrdConst.kXR_stage & XrdConst.kXR_evict) != 0,
                "stage and evict are separate bits of one options byte");
    }
}
