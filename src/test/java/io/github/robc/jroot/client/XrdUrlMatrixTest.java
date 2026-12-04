package io.github.robc.jroot.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.robc.jroot.XrdException;

/**
 * The URL, in every shape a site hands one out: a redirector with several
 * doors, an EOS path with a capability in the query, a TLS-only scheme, a
 * user, no port. It is the first thing every call touches.
 */
class XrdUrlMatrixTest {

    @ParameterizedTest
    @CsvSource({
            "root://door//f,root,door,1094,/f",
            "roots://door//f,roots,door,1094,/f",
            "xroot://door//f,xroot,door,1094,/f",
            "xroots://door:2094//f,xroots,door,2094,/f",
            "root://door:1//f,root,door,1,/f"})
    void everySchemeAndPortIsRead(String url, String scheme, String host, int port, String path) {
        XrdUrl parsed = XrdUrl.parse(url);
        assertEquals(scheme, parsed.scheme());
        assertEquals(host, parsed.host());
        assertEquals(port, parsed.port());
        assertEquals(path, parsed.path());
    }

    @ParameterizedTest
    @ValueSource(strings = {"roots://door//f", "xroots://door//f"})
    void theRootsSchemesDemandTlsWhateverTheServerSays(String url) {
        assertTrue(XrdUrl.parse(url).requiresTls());
    }

    @ParameterizedTest
    @ValueSource(strings = {"root://door//f", "xroot://door//f"})
    void thePlainSchemesDoNot(String url) {
        assertFalse(XrdUrl.parse(url).requiresTls());
    }

    @Test
    void aPathWithNoLeadingSlashIsStillAbsolute() {
        assertEquals("/f", XrdUrl.parse("root://door/f").path());
    }

    @Test
    void theDoubleSlashSeparatorIsNotPartOfThePath() {
        assertEquals("/store/f", XrdUrl.parse("root://door//store/f").path());
        assertEquals("/store/f", XrdUrl.parse("root://door/store/f").path());
    }

    @Test
    void aUserIsKept() {
        XrdUrl url = XrdUrl.parse("root://analyst@door//f");
        assertEquals("analyst", url.user());
        assertTrue(url.serverKey().contains("analyst@"), url.serverKey());
    }

    @Test
    void severalDoorsAreOneEndpointList() {
        XrdUrl url = XrdUrl.parse("root://one:1094,two:2094,[2001:db8::1]:3094//f");
        assertEquals(3, url.endpoints().size());
        assertEquals("one", url.endpoints().get(0).host());
        assertEquals(2094, url.endpoints().get(1).port());
        assertEquals("2001:db8::1", url.endpoints().get(2).host());
        assertEquals("one:1094", url.endpoint().toString(), "the first is the one dialled");
    }

    @Test
    void aQueryIsTheCgiAndIsKeptApartFromThePath() {
        XrdUrl url = XrdUrl.parse("root://door//store/f?cap.key=abc&cap.sym=AQE=");
        assertEquals("/store/f", url.path());
        assertEquals("cap.key=abc&cap.sym=AQE=", url.cgi());
        assertEquals("/store/f?cap.key=abc&cap.sym=AQE=", url.pathWithCgi());
    }

    @Test
    void aQueryIsAlsoReadableAsPairs() {
        XrdUrl url = XrdUrl.parse("root://door//f?authz=Bearer%20abc&xrd.wantprot=gsi&flag");
        Map<String, String> pairs = url.cgiParameters();
        assertEquals("Bearer%20abc", pairs.get("authz"));
        assertEquals("gsi", pairs.get("xrd.wantprot"));
        assertEquals("", pairs.get("flag"), "a bare flag is a key with no value");
    }

    @Test
    void aUrlWithNoQueryHasAnEmptyCgiAndNoPairs() {
        XrdUrl url = XrdUrl.parse("root://door//f");
        assertEquals("", url.cgi());
        assertTrue(url.cgiParameters().isEmpty());
        assertEquals("/f", url.pathWithCgi());
    }

    @Test
    void theServerKeyIsTheSchemeTheUserAndTheFirstEndpoint() {
        assertEquals("root://one:1094",
                XrdUrl.parse("root://one:1094,two:2094//store/f?x=1").serverKey());
        assertEquals("roots://one:1094",
                XrdUrl.parse("roots://one:1094//f").serverKey(),
                "a TLS scheme is a different key, because it is a different session");
    }

    @Test
    void pointingAtALocateAddressKeepsThePathAndTheCgi() {
        XrdUrl url = XrdUrl.parse("root://redirector:1094//store/f?cap.key=abc");
        XrdUrl at = url.at("data.example:2094");

        assertEquals("data.example", at.host());
        assertEquals(2094, at.port());
        assertEquals("/store/f", at.path());
        assertEquals("cap.key=abc", at.cgi(), "the capability travels to where it points");
        assertEquals("root", at.scheme());
    }

    @Test
    void pointingAtAnAddressWithNoPortUsesTheProtocolDefault() {
        assertEquals(1094, XrdUrl.parse("root://r//f").at("data.example").port());
    }

    @Test
    void pointingAtAnIpv6LiteralKeepsItsBracketsWhenItIsWrittenOut() {
        XrdUrl at = XrdUrl.parse("root://r//f").at("[2001:db8::1]:2094");
        assertEquals("2001:db8::1", at.host());
        assertEquals(2094, at.port());
        assertTrue(at.toString().contains("[2001:db8::1]:2094"), at.toString());
    }

    @Test
    void aNewPathKeepsEverythingElse() {
        XrdUrl url = XrdUrl.parse("root://analyst@door:2094//a?x=1").withPath("/b");
        assertEquals("/b", url.path());
        assertEquals("analyst", url.user());
        assertEquals(2094, url.port());
        assertEquals("x=1", url.cgi());
    }

    @Test
    void newOpaqueDataReplacesTheOld() {
        XrdUrl url = XrdUrl.parse("root://door//f?old=1").withCgi("new=2");
        assertEquals("new=2", url.cgi());
        assertEquals("/f?new=2", url.pathWithCgi());
        assertEquals("", XrdUrl.parse("root://door//f?old=1").withCgi(null).cgi());
    }

    @ParameterizedTest
    @ValueSource(strings = {"door//f", "/store/f", "://door//f", "root:////f", "root://:1094//f"})
    void somethingThatIsNotAUrlIsRefused(String text) {
        assertThrows(XrdException.class, () -> XrdUrl.parse(text), text);
    }

    @Test
    void aSchemeThisClientDoesNotSpeakIsRefused() {
        assertThrows(XrdException.class, () -> XrdUrl.parse("s3://bucket//f"));
        assertThrows(XrdException.class, () -> XrdUrl.parse("file:///tmp/f"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"root://door:0//f", "root://door:99999//f", "root://door:http//f"})
    void aPortThatIsNotOneIsRefused(String text) {
        assertThrows(XrdException.class, () -> XrdUrl.parse(text), text);
    }

    @Test
    void aLongPathWithSpacesAndUnicodeSurvives() {
        XrdUrl url = XrdUrl.parse("root://door//store/a b/üñïcode/f.root");
        assertEquals("/store/a b/üñïcode/f.root", url.path());
    }

    @Test
    void theWrittenFormIsParseableAgainToTheSameThing() {
        XrdUrl first = XrdUrl.parse("root://analyst@one:1094,two:2094//store/f?x=1");
        XrdUrl again = XrdUrl.parse(first.toString());

        assertEquals(first.host(), again.host());
        assertEquals(first.port(), again.port());
        assertEquals(first.path(), again.path());
        assertEquals(first.cgi(), again.cgi());
        assertEquals(first.endpoints().size(), again.endpoints().size());
        assertEquals(List.of("root"), List.of(again.scheme()));
    }
}
