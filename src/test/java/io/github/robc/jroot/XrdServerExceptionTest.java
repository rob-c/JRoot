package io.github.robc.jroot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.github.robc.jroot.wire.XrdConst;

/**
 * What a refusal means to a caller deciding whether to try somewhere else.
 *
 * <p>Two kinds: the server could not produce the bytes it was asked for, or
 * the file is not there / not yours / the request makes no sense. A replica
 * list only helps with the first, and a service that conflates them either
 * gives up on a file that another server holds or hammers four servers with
 * the same impossible request.
 */
class XrdServerExceptionTest {

    @Test
    void aServerThatCouldNotProduceTheBytesIsWorthTryingElsewhere() {
        for (int code : new int[] {
                XrdConst.kXR_ServerError, XrdConst.kXR_Overloaded,
                XrdConst.kXR_TooManyErrs, XrdConst.kXR_IOError,
                XrdConst.kXR_FSError, XrdConst.kXR_ChkSumErr,
                XrdConst.kXR_noserver, XrdConst.kXR_noReplicas}) {
            assertTrue(new XrdServerException(code, "no").isTransient(),
                    XrdConst.errorName(code) + " should be transient");
        }
    }

    @Test
    void anAnswerAboutTheFileOrTheRequestIsNot() {
        for (int code : new int[] {
                XrdConst.kXR_NotFound, XrdConst.kXR_NotAuthorized,
                XrdConst.kXR_AuthFailed, XrdConst.kXR_TLSRequired,
                XrdConst.kXR_Unsupported, XrdConst.kXR_ArgInvalid,
                XrdConst.kXR_ArgMissing, XrdConst.kXR_ArgTooLong,
                XrdConst.kXR_InvalidRequest, XrdConst.kXR_ItExists,
                XrdConst.kXR_FileLocked}) {
            assertFalse(new XrdServerException(code, "no").isTransient(),
                    XrdConst.errorName(code) + " should not be transient");
        }
    }

    @Test
    void theMessageStillNamesTheCode() {
        XrdServerException e = new XrdServerException(XrdConst.kXR_Overloaded, "too busy");
        assertTrue(e.getMessage().contains("kXR_Overloaded"), e.getMessage());
        assertEquals(XrdConst.kXR_Overloaded, e.code());
    }
}
