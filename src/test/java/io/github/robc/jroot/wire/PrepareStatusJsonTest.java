package io.github.robc.jroot.wire;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.robc.jroot.wire.Types.PrepareStatus;

/**
 * {@code kXR_query kXR_QPrep} answers JSON, and it is the only query that
 * does. A tape-backed cache lives on this reply: it decides whether a file is
 * worth opening now or has to be staged first.
 */
class PrepareStatusJsonTest {

    private static List<PrepareStatus> parse(String json, String... paths) {
        return Responses.parsePrepareStatus(json.getBytes(StandardCharsets.UTF_8), List.of(paths));
    }

    @Test
    void anOnlineFileSaysSo() {
        List<PrepareStatus> statuses = parse("""
                {"request_id":"7f3a","responses":[
                  {"path":"/store/a","path_exists":1,"on_tape":1,"online":1,
                   "requested":1,"has_reqid":1,"req_time":"1700000000","error_text":"",
                   "state":"online"}]}""", "/store/a");

        assertEquals(1, statuses.size());
        PrepareStatus status = statuses.get(0);
        assertTrue(status.online());
        assertTrue(status.onTape());
        assertTrue(status.exists());
        assertEquals("online", status.state());
        assertEquals(1700000000L, Long.parseLong(status.requestedAt()));
    }

    @Test
    void anOfflineFileIsOnTapeAndNotOnline() {
        PrepareStatus status = parse("""
                {"responses":[{"path":"/a","path_exists":1,"on_tape":1,"online":0,
                  "requested":0,"has_reqid":0,"req_time":"","error_text":"","state":"nearline"}]}""",
                "/a").get(0);

        assertTrue(status.onTape());
        assertFalse(status.online());
        assertFalse(status.requested());
        assertEquals("nearline", status.state());
    }

    @Test
    void anErrorTextComesBackWithTheEntry() {
        PrepareStatus status = parse("""
                {"responses":[{"path":"/a","path_exists":0,"on_tape":0,"online":0,
                  "requested":0,"has_reqid":0,"req_time":"","error_text":"no such file",
                  "state":"error"}]}""", "/a").get(0);

        assertFalse(status.exists());
        assertEquals("no such file", status.error());
    }

    @Test
    void aBareArrayIsAlsoAReply() {
        // Some servers answer the query with the array and no wrapper object.
        List<PrepareStatus> statuses = parse("""
                [{"path":"/a","online":1}]""", "/a");
        assertEquals(1, statuses.size());
        assertTrue(statuses.get(0).online());
    }

    @Test
    void theFilesKeyIsUnderstoodAsWellAsResponses() {
        List<PrepareStatus> statuses = parse("""
                {"files":[{"path":"/a","online":1}]}""", "/a");
        assertTrue(statuses.get(0).online());
    }

    @Test
    void aFileTheReplySaysNothingAboutIsReportedAsUnansweredRatherThanMissing() {
        List<PrepareStatus> statuses = parse("""
                {"responses":[{"path":"/a","online":1}]}""", "/a", "/b");

        assertEquals(2, statuses.size(), "one entry per file asked about, in the order asked");
        assertEquals("/a", statuses.get(0).path());
        assertEquals("/b", statuses.get(1).path());
        assertFalse(statuses.get(1).exists());
        assertEquals("not part of this request", statuses.get(1).error());
    }

    @Test
    void theOrderAskedAboutIsTheOrderAnswered() {
        List<PrepareStatus> statuses = parse("""
                {"responses":[{"path":"/b","online":1},{"path":"/a","online":0}]}""",
                "/a", "/b");

        assertEquals("/a", statuses.get(0).path(), "the server's order is not the caller's");
        assertEquals("/b", statuses.get(1).path());
    }

    @Test
    void anEmptyReplyIsNoStatusesRatherThanAFailure() {
        assertTrue(parse("").isEmpty());
        assertTrue(parse("{}").isEmpty());
        assertTrue(parse("{\"responses\":[]}").isEmpty());
    }

    @Test
    void flagsThatComeAsNumbersOrBooleansAreBothUnderstood() {
        PrepareStatus numeric = parse("{\"responses\":[{\"path\":\"/a\",\"online\":1}]}", "/a").get(0);
        PrepareStatus bool = parse("{\"responses\":[{\"path\":\"/a\",\"online\":true}]}", "/a").get(0);
        assertTrue(numeric.online());
        assertTrue(bool.online());
    }

    @Test
    void aPathWithAQuoteInItSurvives() {
        PrepareStatus status = parse("""
                {"responses":[{"path":"/store/we\\"ird","online":1}]}""", "/store/we\"ird").get(0);
        assertEquals("/store/we\"ird", status.path());
    }
}
