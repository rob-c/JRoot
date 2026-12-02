package io.github.robc.jroot;

import io.github.robc.jroot.wire.XrdConst;

/** A {@code kXR_error} response: the server understood the request and refused it. */
public class XrdServerException extends XrdException {

    private final int code;

    public XrdServerException(int code, String message) {
        super(XrdConst.errorName(code) + ": " + message);
        this.code = code;
    }

    /** The {@code kXR_*} error code ({@link XrdConst}); HTTP failures are
     *  mapped onto the same table so one catch handles both transports. */
    public int code() {
        return code;
    }

    public boolean isNotFound() {
        return code == XrdConst.kXR_NotFound || code == XrdConst.kXR_noserver
                || code == XrdConst.kXR_noReplicas;
    }

    public boolean isPermissionDenied() {
        return code == XrdConst.kXR_NotAuthorized || code == XrdConst.kXR_AuthFailed
                || code == XrdConst.kXR_TLSRequired;
    }

    /**
     * Whether asking again — of this server later, or of another one now —
     * could succeed.
     *
     * <p>The two kinds of refusal are worth telling apart. "The file is not
     * there", "it is not yours", "that range makes no sense" are answers
     * about the file or the request, and the next server holds the same file
     * under the same rules. A server that could not produce the bytes it was
     * asked for — busy, unwell, or holding a block whose checksum is wrong —
     * is a different matter, and a replica list exists precisely so that
     * another place can be tried.
     */
    public boolean isTransient() {
        return switch (code) {
            case XrdConst.kXR_ServerError, XrdConst.kXR_Overloaded,
                 XrdConst.kXR_TooManyErrs, XrdConst.kXR_IOError,
                 XrdConst.kXR_FSError, XrdConst.kXR_ChkSumErr,
                 XrdConst.kXR_noserver, XrdConst.kXR_noReplicas -> true;
            default -> false;
        };
    }

    public boolean isAlreadyExists() {
        return code == XrdConst.kXR_ItExists;
    }
}
